package audit

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	uitext "setup-audit/internal/text"
)

const sampleHeader = "Time,Entry Location,Entry,Enabled,Category,Profile,Description,Signer,Company,Image Path,Version,Launch String,MD5,SHA-1,PESHA-1,PESHA-256,SHA-256,IMP"

func TestAutorunsc143Snapshot(t *testing.T) {
	section := "2026-12-08,HKLM\\SOFTWARE\\Example,,," + "Logon,LocalSystem,,,,,,,,,,,,"
	item := "2026-12-08,HKLM\\SOFTWARE\\Example,示例,enabled,Logon,LocalSystem,,(Not verified),,C:\\Test\\sample.exe,,\"sample.exe \"\"argument, with comma\"\"\",,,,,,"
	wantLaunch := "sample.exe \"argument, with comma\""
	for name, body := range map[string]string{
		"utf16 with header":    sampleHeader + "\r\n" + section + "\r\n" + item,
		"utf16 without header": section + "\r\n" + item,
	} {
		t.Run(name, func(t *testing.T) {
			raw := []byte{0xff, 0xfe}
			for _, unit := range utf16.Encode([]rune(body)) {
				raw = binary.LittleEndian.AppendUint16(raw, unit)
			}
			entries, err := parseSnapshot(raw)
			if err != nil || len(entries) != 1 {
				t.Fatalf("expected one real entry, got %+v, %v", entries, err)
			}
			if entries[0].Name != "示例" || entries[0].Launch != wantLaunch || len(entries[0].Raw) != 18 {
				t.Fatalf("unexpected record: %+v", entries[0])
			}
		})
	}
	_, err := parseSnapshot([]byte(sampleHeader + "\nlocation,malformed"))
	if err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("expected offending record in diagnostic: %v", err)
	}
}

func TestSnapshotAndReport(t *testing.T) {
	before := []Entry{
		{Location: "HKLM\\Example", Name: "同名", Image: "old.exe"},
		{Location: "HKLM\\Example", Name: "同名", Image: "unchanged.exe"},
		{Location: "HKLM\\Other", Name: "同名", Image: "removed.exe"},
	}
	after := []Entry{
		{Location: "hklm\\example", Name: "同名", Image: "unchanged.exe"},
		{Location: "HKLM\\Example", Name: "同名", Image: "new.exe"},
		{Location: "HKLM\\Added", Name: "<script>alert(1)</script>", Image: "added.exe"},
	}
	diff := compare(before, after)
	if diff.Summary != (Counts{Added: 1, Removed: 1, Modified: 1}) ||
		diff.Modified[0].Before.Image != "old.exe" || diff.Modified[0].After.Image != "new.exe" {
		t.Fatalf("unexpected diff: %+v", diff)
	}
	dir := t.TempDir()
	if err := writeReport(dir, Findings{Diff: diff}); err != nil {
		t.Fatal(err)
	}
	report, err := os.ReadFile(filepath.Join(dir, "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(report), "` <script>alert(1)</script> `") || uitext.Literal("x`y") != "`` x`y ``" {
		t.Fatal("report did not place installer-controlled evidence in literal Markdown spans")
	}
}

func TestRealSnapshotWhenAvailable(t *testing.T) {
	path := os.Getenv("SETUP_INSPECTOR_TEST_CSV")
	if path == "" {
		t.Skip("set SETUP_INSPECTOR_TEST_CSV to a real Autorunsc snapshot")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := parseSnapshot(raw)
	if err != nil || len(entries) == 0 {
		t.Fatalf("snapshot contains %d entries, error: %v", len(entries), err)
	}
	t.Logf("parsed %d Autorunsc entries", len(entries))
}
