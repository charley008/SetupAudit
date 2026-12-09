package audit

import (
	"slices"
	"strings"
	"testing"
)

func TestPersistenceEvidenceAndPriority(t *testing.T) {
	const temp = `C:\Users\Example\AppData\Local\Temp\fixture.exe`
	const normal = `C:\Program Files\Example\updater.exe`
	const startup = `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\Example.lnk`
	const desktop = `C:\Users\Example\Desktop\Example.lnk`
	f := Findings{
		Diff: Diff{Added: []Entry{
			{Location: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, Name: "Example", Category: "Logon", Image: normal, Signer: "(Verified) Example"},
			{Location: `HKLM\Fixture\Service`, Name: "Fixture", Category: "Services", Image: temp, Signer: "(Not verified) Example"},
			{Location: `WMI fixture`, Name: "Disabled test entry", Category: "WMI", Enabled: "disabled"},
			{Location: `WMI fixture`, Name: "Enabled test entry", Category: "WMI", Enabled: "enabled"},
		}},
		Files: diskChanges{
			Groups:    []directoryDelta{{Entries: []fileDelta{{Path: temp, Kind: "新增"}}}},
			Shortcuts: []fileDelta{{Path: startup, Kind: "新增"}, {Path: desktop, Kind: "新增"}},
		},
	}
	s := inspectPersistence(f)
	if len(s) != 5 {
		t.Fatalf("expected 5 signals, got %+v", s)
	}
	for _, row := range s {
		switch row.Name {
		case "Fixture":
			if row.Level != "WARNING" || !slices.Contains(row.Reasons, "同一次快照观察到目标文件新增") {
				t.Errorf("missing correlation: %+v", row)
			}
		case "Enabled test entry":
			if row.Level != "WARNING" {
				t.Errorf("missing WMI priority: %+v", row)
			}
		default:
			if row.Level != "IMPORTANT" {
				t.Errorf("ordinary or disabled entry was overclassified: %+v", row)
			}
		}
	}
	report := renderReport(f)
	for _, want := range []string{"> [!WARNING]", "持久化风险线索", "启动文件夹快捷方式", "Windows 服务", "目标文件新增"} {
		if !strings.Contains(report, want) {
			t.Errorf("missing %q in report", want)
		}
	}
	if strings.Contains(report, "> [!DANGER]") {
		t.Fatal("heuristic evidence does not establish an integrity failure")
	}
}

func TestPersistenceDiffIncludesEnableAndHash(t *testing.T) {
	old := Entry{Location: "Fixture", Name: "Example", Image: "example.exe", Enabled: "disabled", SHA256: strings.Repeat("a", 64)}
	newer := old
	newer.Enabled = "enabled"
	newer.SHA256 = strings.Repeat("b", 64)
	f := Findings{Diff: compare([]Entry{old}, []Entry{newer})}
	if f.Summary.Modified != 1 || !strings.Contains(renderReport(f), "原先禁用的条目现在显示为启用") {
		t.Fatal("changing the enable state or target hash should be visible")
	}
}
