package audit

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestInstallerCommand(t *testing.T) {
	exe := `D:\测试 文件\setup.exe`
	if file, args := installerCommand(exe); file != exe || args != "" {
		t.Fatalf("unexpected EXE command: %q %q", file, args)
	}
	msi := `D:\测试 文件\setup.MSI`
	if file, args := installerCommand(msi); filepath.Base(file) != "msiexec.exe" ||
		args != `/i "D:\测试 文件\setup.MSI" /norestart` {
		t.Fatalf("unexpected MSI command: %q %q", file, args)
	}
}

func TestOrdinaryInstallerLaunchReturnsElevationRequirement(t *testing.T) {
	target := os.Getenv("REVIEWSETUP_TEST_ADMIN_FIXTURE")
	if !IsSetupAudit || target == "" || windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires a standard-user reviewsetup test and a benign requireAdministrator executable")
	}
	executable, args := installerCommand(target)
	process, err := startWithoutElevation(executable, args, filepath.Dir(target))
	if process != 0 {
		waitForInstaller(process)
	}
	if !errors.Is(err, windows.ERROR_ELEVATION_REQUIRED) {
		t.Fatalf("expected Windows to return ERROR_ELEVATION_REQUIRED, got %v", err)
	}
}

func TestInstallerLaunchAndExit(t *testing.T) {
	target := os.Getenv("SETUP_INSPECTOR_TEST_LAUNCHER")
	if target == "" {
		t.Skip("set SETUP_INSPECTOR_TEST_LAUNCHER to the benign test executable")
	}
	process, err := startInstaller(target)
	if err != nil {
		t.Fatal(err)
	}
	if code := waitForInstaller(process); code == nil || *code != 37 {
		t.Fatalf("expected fixture exit code 37, got %v", code)
	}
	process, err = LaunchShell(target, "", filepath.Dir(target), "")
	if err != nil {
		t.Fatal(err)
	}
	if code := waitForInstaller(process); code == nil || *code != 37 {
		t.Fatalf("expected Shell fallback fixture exit code 37, got %v", code)
	}
}
