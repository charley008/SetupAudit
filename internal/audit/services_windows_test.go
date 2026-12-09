package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestModifiedWindowsServiceGetsHighPriorityAlert(t *testing.T) {
	manual, automatic, delayed := uint32(3), uint32(2), uint32(1)
	before := &serviceDefinition{Name: "BITS", Type: 32, Start: &manual}
	after := &serviceDefinition{Name: "BITS", Type: 32, Start: &automatic, Delayed: &delayed}
	changes := &serviceRegistryChanges{Services: Counts{Modified: 1, Added: 1}, Entries: []serviceDelta{
		{Change: "修改", Before: before, After: after},
		{Change: "新增", After: &serviceDefinition{Name: "ExampleService", Type: 32, Start: &automatic}},
	}}
	report := renderReport(Findings{ServiceRegistry: changes})
	for _, expected := range []string{
		"> [!CAUTION]\n> **红色警告｜Windows 内置服务配置变更**",
		"修改 Windows 内置服务** ` BITS `",
		"按需 → 自动（延迟）",
		"实际发起者需结合过程证据核对",
		"🟡 <mark><strong>新增服务</strong></mark> ` ExampleService `",
	} {
		if !strings.Contains(report, expected) {
			t.Errorf("report missing %q", expected)
		}
	}
}

func TestServiceRegistryChangesAndReport(t *testing.T) {
	auto, demand, boot := uint32(2), uint32(3), uint32(0)
	old := serviceSnapshot{
		entries: map[string]serviceDefinition{
			"example": {Name: "Example", Type: windows.SERVICE_WIN32_OWN_PROCESS, Start: &demand},
			"hidden":  {Name: "Hidden", Type: windows.SERVICE_WIN32_OWN_PROCESS},
		},
	}
	after := serviceSnapshot{
		entries: map[string]serviceDefinition{
			"example":    {Name: "Example", Type: windows.SERVICE_WIN32_OWN_PROCESS, Start: &auto, Image: `C:\Example\service.exe`},
			"kerneltest": {Name: "KernelTest", Type: windows.SERVICE_KERNEL_DRIVER, Start: &boot},
			"ondemand":   {Name: "OnDemand", Type: windows.SERVICE_WIN32_OWN_PROCESS, Start: &demand},
		},
		unreadable: map[string]string{"hidden": "Hidden"},
	}
	delta := compareServices(old, after)
	if delta.Services.Added != 1 || delta.Services.Modified != 1 || delta.Services.Removed != 0 || delta.Drivers.Added != 1 || !delta.Incomplete {
		t.Fatalf("unexpected service delta: %+v", delta)
	}
	sys := filepath.Join(os.Getenv("SystemRoot"), "System32", "drivers", "test.sys")
	f := Findings{Package: Package{Signature: "Valid"}, ServiceRegistry: &delta,
		Files: diskChanges{Drivers: []fileDelta{{Kind: "新增", Path: sys}, {Kind: "新增", Path: `C:\Temp\bundle.sys`}}}}
	report := renderReport(f)
	for _, want := range []string{"自动启动的 Windows 服务新增或修改", "驱动注册配置新增或修改",
		"系统驱动目录写入 1 个", "KernelTest", "修改前启动方式 按需", "服务与驱动注册表",
		"🟡 <mark><strong>新增服务</strong></mark> ` OnDemand `", "🟡 <mark><strong>新增驱动</strong></mark> ` KernelTest `"} {
		if !strings.Contains(report, want) {
			t.Errorf("report missing %q", want)
		}
	}
	if strings.Contains(report, "> [!DANGER]") {
		t.Fatal("registered services or installed drivers alone do not show an integrity failure")
	}
	f.ServiceRegistry = nil
	if !strings.Contains(renderReport(f), "本轮没有服务注册表前后快照") {
		t.Fatal("legacy reports need an explicit coverage note")
	}
}

func TestWindowsServiceInventoryReadOnly(t *testing.T) {
	if os.Getenv("SETUP_INSPECTOR_TEST_SERVICES") == "" {
		t.Skip("set SETUP_INSPECTOR_TEST_SERVICES to verify the local registry reader")
	}
	snapshot := captureServices()
	service, ok := snapshot.entries["eventlog"]
	if snapshot.incomplete || !ok || service.driver() || len(snapshot.entries) == 0 {
		t.Fatalf("service registry snapshot incomplete or missing EventLog: entries=%d", len(snapshot.entries))
	}
	entry := []serviceDelta{{After: &service}}
	queryServiceStates(entry)
	if entry[0].State == "" {
		t.Fatal("could not query EventLog service status")
	}
	t.Logf("read %d service and driver registrations, EventLog: %s", len(snapshot.entries), entry[0].State)
}
