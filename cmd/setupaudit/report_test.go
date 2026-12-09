package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestRegistryOverviewUsesOperationsWhenAvailable(t *testing.T) {
	f := Findings{
		Applications:  []appDelta{{}},
		StartupConfig: &startupChanges{Registry: Counts{Added: 1}},
	}
	if card := reportOverview(f)[1]; card.number != "2 项快照差异" {
		t.Fatalf("snapshot overview = %+v", card)
	}
	f.Trace = &traceFindings{Timeline: true, Counts: map[string]int{
		"RegistrySetValue": 3321, "RegistryCreateKey": 1654, "RegistryDeleteKey": 40, "RegistryDeleteValue": 9,
	}}
	if card := reportOverview(f)[1]; card.number != "5024 次操作" || !strings.Contains(card.details[1], "登录启动 1") {
		t.Fatalf("ETW overview = %+v", card)
	}
	f.Trace = nil
	f.Procmon = &procmonFindings{RegistryCSV: true, Related: 4932, Unattributed: 1975}
	if card := reportOverview(f)[1]; card.number != "6907 次操作" || !strings.Contains(card.details[0], "安装关联 4932 · 未归属 1975") {
		t.Fatalf("Procmon overview = %+v", card)
	}
	f.Procmon.Related = 0
	if card := reportOverview(f)[1]; card.number != "1975 次操作" {
		t.Fatalf("unattributed writes must stay visible even if no operations are attributed: %+v", card)
	}
}

func TestReportSeverityAndCollapsedDirectories(t *testing.T) {
	exit := 1
	findings := Findings{
		Package:       Package{Signature: "HashMismatch"},
		InstallerExit: &exit,
		Files:         diskChanges{Drivers: []fileDelta{{Path: `"C:\Windows\System32\drivers\sample.sys"`, Kind: "新增"}}},
		Diff:          Diff{Summary: Counts{Added: 1}},
	}
	for i := range 8 {
		path := fmt.Sprintf(`"C:\Example\Folder%d"`, i)
		group := directoryDelta{Path: path, Counts: Counts{Added: 4}}
		for j := range 4 {
			group.Entries = append(group.Entries, fileDelta{Path: fmt.Sprintf(`"%s\sample%d.exe"`, path, j), Kind: "新增"})
		}
		findings.Files.Groups = append(findings.Files.Groups, group)
	}
	report := renderReport(findings)
	for _, want := range []string{
		"> [!DANGER]", "签名哈希不匹配", "> [!WARNING]", "> [!CAUTION]", "> [!IMPORTANT]", "> [!NOTE]",
		"<summary>查看前 5 处目录的文件示例</summary>", "<summary>查看其余 3 处目录</summary>",
		"[查看完整目录与文件变更](details.md#目录与文件变更)", "(details.md#目录-1)", "(details.md#目录-8)",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("report missing %q", want)
		}
	}
	summary, _, ok := strings.Cut(report, "<details>")
	if !ok || strings.Contains(summary, "sample0.exe") || strings.Contains(summary, "Folder5") ||
		!strings.Contains(report, "sample2.exe") || strings.Contains(report, "sample3.exe") {
		t.Fatal("expanded examples or extra directories escaped the intended limits")
	}
	details := renderReportDetails(findings)
	_, lastGroup, found := strings.Cut(details, "### 目录 8\n")
	if !found || !strings.Contains(lastGroup, "Folder7") || !strings.Contains(lastGroup, "sample3.exe") {
		t.Fatal("the last directory anchor should lead to all its entries")
	}
	findings.Package.Signature = "NotSigned"
	normal := renderReport(findings)
	if strings.Contains(normal, "> [!DANGER]") || !strings.Contains(normal, "安装包未签名") {
		t.Fatal("an unsigned package must not be reported as a hash mismatch")
	}
}
