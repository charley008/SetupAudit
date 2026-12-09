package audit

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestDiskRootsIncludeActualWindowsTemp(t *testing.T) {
	t.Setenv("TEMP", filepath.Join(t.TempDir(), "configured"))
	wanted := os.TempDir()
	for _, root := range diskRoots() {
		if strings.EqualFold(filepath.Clean(root.path), filepath.Clean(wanted)) && !root.shallow {
			return
		}
	}
	t.Fatalf("actual Windows temporary directory missing: %q", wanted)
}

func TestFileFootprintAndHighlights(t *testing.T) {
	root := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("deleted.exe", "original")
	write("modified.dll", "original")
	before := captureDisk([]scanRoot{{path: root}})
	if err := os.Remove(filepath.Join(root, "deleted.exe")); err != nil {
		t.Fatal(err)
	}
	write("modified.dll", "changed size")
	write("sample.lnk", "shortcut")
	write("sample.sys", "driver bytes")
	reports := filepath.Join(root, "reports")
	if err := os.Mkdir(reports, 0700); err != nil {
		t.Fatal(err)
	}
	write("reports\\report.md", "audit output")
	after := captureDisk([]scanRoot{{path: root}}, reports)
	result := compareDisk(before, after)
	if result.Counts != (Counts{Added: 2, Removed: 1, Modified: 1}) || len(result.Shortcuts) != 1 || len(result.Drivers) != 1 {
		t.Fatalf("unexpected file footprint: %+v", result)
	}
}

func TestFileCoverageRecordsBothSnapshotsAndSuppressesFalseDeletion(t *testing.T) {
	folder := `C:\ProgramData\Protected`
	blocked := strings.ToLower(folder)
	before := diskSnapshot{
		entries: map[string]fileFact{blocked + `\old.sys`: {path: folder + `\old.sys`, group: folder}},
		skipped: map[string]fileReadFailure{blocked: diskReadFailure(folder, "枚举目录", syscall.ERROR_PATH_NOT_FOUND)},
	}
	after := diskSnapshot{
		skipped: map[string]fileReadFailure{blocked: diskReadFailure(folder, "枚举目录", syscall.ERROR_ACCESS_DENIED)},
	}
	result := compareDisk(before, after)
	if result.Removed != 0 || len(result.Gaps) != 1 || result.Gaps[0].Before.Win32 != 3 || result.Gaps[0].After.Win32 != 5 {
		t.Fatalf("unexpected file coverage: %+v", result)
	}
	markdown := renderReport(Findings{Files: result})
	for _, want := range []string{"文件快照覆盖范围", "Win32 3", "Win32 5"} {
		if !strings.Contains(markdown, want) {
			t.Fatalf("report missing %q", want)
		}
	}
}

func TestTCPObservationRecordsNonLoopbackPeers(t *testing.T) {
	sockets := parseTCP(" TCP 192.0.2.20:51234 203.0.113.5:443 ESTABLISHED 123\n" +
		" TCP 127.0.0.1:1234 127.0.0.1:1235 ESTABLISHED 124\n" +
		" TCP [2001:db8::1]:1040 [2001:db8::2]:443 ESTABLISHED 125\n" +
		" TCP 0.0.0.0:1234 0.0.0.0:0 LISTENING 126")
	if len(sockets) != 2 {
		t.Fatalf("unexpected endpoints: %+v", sockets)
	}
	for conn := range sockets {
		if !strings.HasSuffix(conn.Remote, ":443") {
			t.Fatalf("unexpected destination: %+v", conn)
		}
	}
}
