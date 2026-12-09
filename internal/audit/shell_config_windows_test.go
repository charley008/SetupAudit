package audit

import (
	"strings"
	"testing"
)

func TestExplorerMenuAndFileAssociationAppearInReport(t *testing.T) {
	hive := shellHives[0]
	before := shellSnapshot{map[string]shellDefinition{}, map[string]bool{}}
	after := shellSnapshot{map[string]shellDefinition{}, map[string]bool{}}
	choice := userFileExts + `\.xml\UserChoice`
	before.record(hive, fileAssociation, choice, ".xml", map[string]string{"用户默认选择": "OldXMLViewer"})
	after.record(hive, fileAssociation, shellClasses+`\.xml\OpenWithProgids`, ".xml", map[string]string{"打开方式候选": "NewXMLViewer"})
	after.record(hive, contextMenu, shellClasses+`\Directory\shellex\ContextMenuHandlers\FixtureMenu`,
		"FixtureMenu", map[string]string{"位置": "目录", "类型": "动态扩展", "64 位 DLL": `C:\Fixture\menu.dll`})
	config := compareShellConfig(before, after)
	if config.Menus.Added != 1 || config.Associations.Added != 1 || config.Associations.Removed != 1 {
		t.Fatalf("unexpected Explorer changes: %+v", config)
	}
	for _, render := range []func(Findings) string{renderReport, renderReportDetails} {
		text := render(Findings{ShellConfig: &config})
		for _, want := range []string{"FixtureMenu", "目录", "menu.dll", "删除文件关联", "用户默认选择", "打开方式候选"} {
			if !strings.Contains(text, want) {
				t.Errorf("report missing %q", want)
			}
		}
	}
	after.unreadable[strings.ToLower(hive.name+`\`+userFileExts+`\.xml`)] = true
	if got := compareShellConfig(before, after); got.Associations.Removed != 0 {
		t.Fatalf("unreadable choice must not appear removed: %+v", got)
	}
}

func TestExplorerSnapshotReadsWindowsRegistrations(t *testing.T) {
	current := captureShellConfig()
	if len(current.entries) == 0 {
		t.Fatal("expected Explorer and file association configurations on Windows")
	}
}
