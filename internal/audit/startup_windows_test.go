package audit

import (
	"os"
	"strings"
	"testing"
)

func TestTaskDefinitionAndUnavailableScopes(t *testing.T) {
	first := taskDefinition(`\Microsoft\Example\Test`, true, `<?xml version="1.0" encoding="UTF-16"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Triggers><LogonTrigger/></Triggers><Principals><Principal><UserId>TestUser</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Actions><Exec><Command>example.exe</Command><Arguments>/test</Arguments></Exec></Actions></Task>`)
	if first.Value != "example.exe /test" || len(first.Triggers) != 1 || first.Triggers[0] != "LogonTrigger" ||
		first.Account != "TestUser" || first.RunLevel != "HighestAvailable" || len(first.Digest) != 64 {
		t.Fatalf("task definition did not parse: %+v", first)
	}
	old := startupSnapshot{entries: map[string]startupDefinition{first.id(): first}}
	after := startupSnapshot{unreadable: map[string][]string{scheduledTask: {`\Microsoft\Example`}}}
	changes := compareStartup(old, after)
	if changes.Tasks.Removed != 0 || len(changes.Unreadable) != 1 {
		t.Fatalf("unreadable folder counted as deletion: %+v", changes)
	}
	second := first
	second.Digest = "changed"
	changes = compareStartup(old, startupSnapshot{entries: map[string]startupDefinition{second.id(): second}})
	if changes.Tasks.Modified != 1 {
		t.Fatalf("task definition change missed: %+v", changes)
	}
	nextRun := startupDefinition{Source: registryLaunch, Name: "TestRun"}
	changes.Registry.Added = 1
	changes.Entries = append(changes.Entries, startupDelta{Change: "新增", After: &nextRun})
	findings := Findings{StartupConfig: &changes, AutorunscIssue: "未找到 Autorunsc64.exe"}
	out := renderReport(findings)
	if !strings.Contains(out, "<mark><strong>计划任务</strong></mark> · 新增 0，修改 1") ||
		!strings.Contains(out, "无法对比") || strings.Contains(out, "](after.csv)") {
		t.Fatal("native results or partial Autorunsc status missing")
	}
	for _, text := range []string{out, renderReportDetails(findings)} {
		if !strings.Contains(text, "🟡 <mark><strong>修改任务计划程序") || !strings.Contains(text, "🟡 <mark><strong>新增启动注册表") {
			t.Fatal("startup and scheduled task changes should be highlighted")
		}
	}
}

func TestNativeStartupInventoryReadOnly(t *testing.T) {
	if os.Getenv("SETUP_INSPECTOR_TEST_STARTUP") == "" {
		t.Skip("set SETUP_INSPECTOR_TEST_STARTUP to verify local Task Scheduler COM")
	}
	snapshot := captureStartup()
	tasks, run := 0, 0
	for _, entry := range snapshot.entries {
		if entry.Source == scheduledTask {
			tasks++
		} else if entry.Source == registryLaunch {
			run++
		}
	}
	if tasks == 0 {
		t.Fatalf("no scheduled tasks were read: %+v", snapshot.unreadable)
	}
	t.Logf("read %d task registrations and %d startup registry values, %d task scopes unreadable", tasks, run, len(snapshot.unreadable[scheduledTask]))
}
