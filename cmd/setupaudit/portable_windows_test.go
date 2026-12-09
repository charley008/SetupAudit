package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPortablePathsAndInstallerOutsideInput(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	paths, err := portableDirectories(root, portablePaths{reports: filepath.Join(other, "我的报告")})
	expectedInput := filepath.Join(root, "input")
	if setupAudit {
		expectedInput = root
	}
	if err != nil || paths.input != expectedInput || paths.reports != filepath.Join(other, "我的报告") {
		t.Fatalf("unexpected portable paths: %+v, %v", paths, err)
	}
	file := filepath.Join(other, "测试 安装器.exe")
	if err := os.WriteFile(file, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	actual, err := checkedInput(file)
	if err != nil || !filepath.IsAbs(actual) || filepath.Base(actual) != filepath.Base(file) {
		t.Fatalf("package outside input should be accepted: %q, %v", actual, err)
	}
	if _, err := checkedInput(filepath.Join(other, "fixture.zip")); err == nil {
		t.Fatal("unsupported package extension was accepted")
	}
}

func TestDefaultPortableReportsDirectory(t *testing.T) {
	root := t.TempDir()
	paths, err := portableDirectories(root, portablePaths{})
	if err != nil || paths.reports != filepath.Join(root, "reports") {
		t.Fatalf("unexpected default report directory: %q, %v", paths.reports, err)
	}
	if setupAudit && paths.legacyReports != filepath.Join(root, "report") {
		t.Fatalf("unexpected legacy report directory: %q", paths.legacyReports)
	}
}

func TestReviewSetupCollectorSelection(t *testing.T) {
	if !setupAudit {
		t.Skip("reviewsetup only")
	}
	methods, err := parseCaptureMethods("etw,procmon")
	if err != nil || methods.Autorunsc || !methods.ETW || !methods.Procmon {
		t.Fatalf("unexpected ETW and Procmon selection: %+v, %v", methods, err)
	}
	if _, err := parseCaptureMethods("autorunsc"); err == nil {
		t.Fatal("reviewsetup accepted a retired collector")
	}
}
