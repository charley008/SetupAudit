package audit

import (
	"encoding/csv"
	"io"
	"os"
	"strings"
	"testing"

	capture "setup-audit/internal/tool"
	"setup-audit/internal/winutil"
)

func TestSystemConfigShowsFirewallAndTaskChanges(t *testing.T) {
	before := shellSnapshot{map[string]shellDefinition{}, map[string]bool{}}
	after := shellSnapshot{map[string]shellDefinition{}, map[string]bool{}}
	name, rule := firewallFields(`v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Public|App=C:\fixture.exe|Name=安装|RA4=LocalSubnet|RA4=192.0.2.1|`)
	if name != "安装" || rule["动作"] != "允许" || rule["网络配置"] != "公用网络" || rule["远端 IPv4"] != "LocalSubnet、192.0.2.1" {
		t.Fatalf("incorrect rule: %q %+v", name, rule)
	}
	after.record(shellHives[1], winutil.FirewallConfig, firewallLocalKey+`\FirewallRules\fixture`, name, rule)
	entries, unreadable := compareRegistryConfig(before, after)
	disabled, enabled := false, true
	report := renderReport(Findings{
		SystemConfig: &systemConfigChanges{Entries: entries, Unreadable: unreadable},
		StartupConfig: &startupChanges{Tasks: Counts{Modified: 1}, Entries: []startupDelta{{
			Change: "修改",
			Before: &startupDefinition{Source: scheduledTask, Name: "FixtureTask", Enabled: &disabled},
			After:  &startupDefinition{Source: scheduledTask, Name: "FixtureTask", Enabled: &enabled, Triggers: []string{"LogonTrigger"}},
		}}},
	})
	for _, word := range []string{"Windows 设置变化", "公用网络", "允许", "fixture.exe", "已禁用 → 已启用", "LogonTrigger"} {
		if !strings.Contains(report, word) {
			t.Errorf("report missing %q", word)
		}
	}
}

func TestSystemConfigSnapshotReadsNativeWindowsSettings(t *testing.T) {
	snapshot := captureSystemConfig()
	if len(snapshot.entries) == 0 {
		t.Fatal("expected to read firewall, certificate or Explorer settings")
	}
}

func TestProcmonPrioritizesSecuritySettingsWithoutChangingAttribution(t *testing.T) {
	var finding capture.ProcmonFindings
	path := firewallLocalKey + `\FirewallRules\fixture`
	finding.RecordRegistryFocus(winutil.RegistryCategory("HKLM\\"+path), capture.ProcmonRegistryEvent{Path: path, Operation: "RegSetValue", Process: "svchost.exe", Detail: "允许入站"}, "同期变更，归属未确认", false)
	path = `HKLM\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\Certificates\fixture\Blob`
	finding.RecordRegistryFocus(winutil.RegistryCategory(path), capture.ProcmonRegistryEvent{Path: path, Operation: "RegSetValue", Detail: "certificate raw bytes"}, "安装进程树", true)
	finding.RegistryCSV = true
	report := renderReport(Findings{Procmon: &finding})
	for _, word := range []string{"防火墙 · Procmon 过程证据", "证书信任 · Procmon 过程证据", "同期未归属 **1** 次", "svchost.exe"} {
		if !strings.Contains(report, word) {
			t.Errorf("report missing %q", word)
		}
	}
	if strings.Contains(report, "certificate raw bytes") || finding.RegistryFocus[winutil.FirewallConfig].Related != 0 {
		t.Fatalf("report included a certificate blob or reassigned the firewall writer")
	}
}

func TestOriginal360ProcmonSample(t *testing.T) {
	path := os.Getenv("REVIEWSETUP_360_REGISTRY_CSV")
	if path == "" {
		t.Skip("requires the original 360 sample")
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader := csv.NewReader(file)
	if _, err := reader.Read(); err != nil {
		t.Fatal(err)
	}
	var finding capture.ProcmonFindings
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if category := winutil.RegistryCategory(row[4]); category != "" {
			event := capture.ProcmonRegistryEvent{
				Time: row[0], Process: row[1], PID: row[2], Operation: row[3], Path: row[4], Detail: row[6],
			}
			finding.RecordRegistryFocus(category, event, row[7], row[7] == "安装进程树")
		}
	}
	if finding.RegistryFocus[winutil.FirewallConfig].Unattributed != 2 ||
		finding.RegistryFocus[winutil.RebootConfig].Related != 15 || finding.RegistryFocus[winutil.OverlayConfig].Related != 2 {
		t.Fatalf("unexpected 360 registry counts: %+v", finding.RegistryFocus)
	}
}
