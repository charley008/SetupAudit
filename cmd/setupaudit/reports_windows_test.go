package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReportsUsePackageAndTimestamp(t *testing.T) {
	root := t.TempDir()
	at := time.Date(2026, 12, 8, 11, 4, 5, 0, time.Local)
	for _, label := range []string{"2026-12-08_11-04-05", "2026-12-08_11-04-05-02"} {
		pending, stamp, err := prepareReportRun(root, "测试安装包.exe", at)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pending, "report.md"), []byte(label), 0600); err != nil {
			t.Fatal(err)
		}
		done, err := finishReportRun(pending, stamp, false)
		if err != nil || done != filepath.Join(root, "测试安装包.exe", label) {
			t.Fatalf("unexpected report path %q: %v", done, err)
		}
	}
}

func TestReportHistoryDistinguishesOlderETWAndCurrentProcmonRuns(t *testing.T) {
	root := t.TempDir()
	packageDir := filepath.Join(root, "fixture.exe")
	for _, fixture := range []struct{ date, json, artifact string }{
		{"2026-12-08_17-57-40", `{"etw":{"etl_saved":true}}`, "installation.etl"},
		{"2026-12-09_08-52-00", `{"methods":{"autorunsc":false,"etw":false,"procmon":true}}`, "procmon.pml"},
	} {
		dir := filepath.Join(packageDir, fixture.date)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for name, content := range map[string]string{"report.md": "# fixture", "findings.json": fixture.json, fixture.artifact: "fixture"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	entries := reportHistory(root)
	if len(entries) != 2 || entries[0].Methods != "Procmon" || entries[1].Methods != "ETW / WPR" {
		t.Fatalf("unexpected history: %+v", entries)
	}
}

func TestCaptureArchivesSeparateArtifactsAndShareHourlyCollisionSuffix(t *testing.T) {
	root := t.TempDir()
	const hour = "2026-12-09_09"
	for _, suffix := range []string{"", "_02"} {
		staging, err := os.MkdirTemp(root, "pending-")
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"before.csv", "after.csv", "installation.etl", "procmon.pml"} {
			if err := os.WriteFile(filepath.Join(staging, name), []byte(name), 0600); err != nil {
				t.Fatal(err)
			}
		}
		f := Findings{Package: Package{Name: "inst.exe"}, Methods: &captureMethods{true, true, true}, Trace: &traceFindings{}, Procmon: &procmonFindings{}}
		if _, err := archiveCaptureReports(staging, hour, f, map[string]time.Duration{"etw": time.Second}); err != nil {
			t.Fatal(err)
		}
		for _, method := range methodArchives {
			report := filepath.Join(root, hour+"_"+method.id+suffix, "report.md")
			findings, err := loadReport(report)
			if err != nil || findings.Archive == nil || findings.Archive.Group != hour+suffix || findings.Archive.Collector != method.id || len(findings.Methods.names()) != 1 {
				t.Fatalf("%s: archive=%+v err=%v", method.id, findings.Archive, err)
			}
			if reportInputExists(report, "installation.etl") != (method.id == "etw") ||
				reportInputExists(report, "procmon.pml") != (method.id == "procmon") ||
				reportInputExists(report, "before.csv") != (method.id == "autorunsc") ||
				!reportInputExists(report, "details.md") {
				t.Fatalf("artifacts are not isolated in %s", report)
			}
		}
	}
	if entries := reportHistory(root); len(entries) != 6 || entries[0].Group != entries[2].Group || entries[0].Group == entries[3].Group {
		t.Fatalf("unexpected grouped history: %+v", entries)
	}
}
