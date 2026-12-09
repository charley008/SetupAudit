package main

import (
	"encoding/json"
	"strings"
	"testing"

	"setup-audit/internal/audit"
	capture "setup-audit/internal/tool"
)

func TestRegistryOverviewUsesOperationsWhenAvailable(t *testing.T) {
	var f audit.Findings
	if err := json.Unmarshal([]byte(`{"applications":[{}],"startup_config":{"registry":{"added":1}}}`), &f); err != nil {
		t.Fatal(err)
	}
	if card := reportOverview(f)[1]; card.number != "2 项快照差异" {
		t.Fatalf("snapshot overview = %+v", card)
	}
	f.Trace = &capture.TraceFindings{Timeline: true, Counts: map[string]int{
		"RegistrySetValue": 3321, "RegistryCreateKey": 1654, "RegistryDeleteKey": 40, "RegistryDeleteValue": 9,
	}}
	if card := reportOverview(f)[1]; card.number != "5024 次操作" || !strings.Contains(card.details[1], "登录启动 1") {
		t.Fatalf("ETW overview = %+v", card)
	}
	f.Trace = nil
	f.Procmon = &capture.ProcmonFindings{RegistryCSV: true, Related: 4932, Unattributed: 1975}
	if card := reportOverview(f)[1]; card.number != "6907 次操作" || !strings.Contains(card.details[0], "安装关联 4932 · 未归属 1975") {
		t.Fatalf("Procmon overview = %+v", card)
	}
	f.Procmon.Related = 0
	if card := reportOverview(f)[1]; card.number != "1975 次操作" {
		t.Fatalf("unattributed writes must stay visible even if no operations are attributed: %+v", card)
	}
}
