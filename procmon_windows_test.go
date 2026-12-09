package main

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"
)

func TestProcmonRegistryKeepsNewValueAndAttribution(t *testing.T) {
	input := "\ufeffTime of Day,Process Name,PID,Operation,Path,Result,Detail\n" +
		"23:59:58.2,before.exe,20,RegSetValue,HKCU\\Before,SUCCESS,Data: outside\n" +
		"00:00:00.1,installer.exe,20,Process Create,child.exe,SUCCESS,\"PID: 26, Command line: child.exe\"\n" +
		"00:00:00.2,child.exe,26,RegSetValue,HKCU\\Sample,SUCCESS,\"Type: REG_DWORD, Length: 4, Data: 12\"\n" +
		"00:00:00.3,services.exe,9,RegDeleteValue,HKLM\\Example,SUCCESS,\n" +
		"00:00:00.4,child.exe,26,RegCreateKey,HKCU\\Existing,SUCCESS,\"Disposition: REG_OPENED_EXISTING_KEY\"\n" +
		"00:00:00.5,child.exe,26,RegSetValue,HKLM\\Denied,ACCESS DENIED,\n"
	var out bytes.Buffer
	writer := csv.NewWriter(&out)
	from := time.Date(2026, 12, 8, 23, 59, 59, 0, time.Local)
	var findings procmonFindings
	err := filterProcmonRegistry(strings.NewReader(input), writer, 20, from, from.Add(2*time.Second), &findings, "")
	writer.Flush()
	if err != nil || writer.Error() != nil || findings.Related != 1 || findings.Unattributed != 1 {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	if len(findings.DirectChildren) != 1 || findings.DirectChildren[0].Path != "child.exe" || findings.DirectChildren[0].PID != 26 {
		t.Fatalf("missing child process evidence: %+v", findings.DirectChildren)
	}
	rows, err := csv.NewReader(&out).ReadAll()
	if err != nil || len(rows) != 3 || rows[1][6] != "Type: REG_DWORD, Length: 4, Data: 12" ||
		rows[1][7] != "安装进程树" || rows[2][7] != "同期变更，归属未确认" {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
}

func TestReportHighlightsFileAssociationAndBootTool(t *testing.T) {
	input := "Time of Day,Process Name,PID,Operation,Path,Result,Detail\n" +
		"10:00:00.1,setup.exe,20,RegDeleteKey,HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\.xml\\UserChoice,SUCCESS,\n" +
		"10:00:00.2,setup.exe,20,Process Create,C:\\Windows\\System32\\bcdedit.exe,SUCCESS,\"PID: 26, Command line: bcdedit.exe /enum\"\n"
	var findings procmonFindings
	var buffer bytes.Buffer
	start := time.Date(2026, 12, 9, 10, 0, 0, 0, time.Local)
	err := filterProcmonRegistry(strings.NewReader(input), csv.NewWriter(&buffer), 20, start, start.Add(time.Second), &findings, "")
	if err != nil || findings.FileAssociations[".xml"] != 1 || len(findings.BootTools) != 1 {
		t.Fatalf("missing process or registry evidence: %+v, %v", findings, err)
	}
	findings.RegistryCSV = true
	report := renderReport(Findings{Methods: &captureMethods{Procmon: true}, Procmon: &findings})
	for _, want := range []string{"用户文件关联设置", ".xml", "启动配置工具", "bcdedit.exe /enum"} {
		if !strings.Contains(report, want) {
			t.Fatalf("report missing %q", want)
		}
	}
}

func TestProcmonMatchesManuallyStartedInstallerByFullPath(t *testing.T) {
	input := "Time of Day,Process Name,PID,Operation,Path,Result,Detail\n" +
		"10:00:00.1,setup.exe,20,Process Start,C:\\Other\\setup.exe,SUCCESS,\n" +
		"10:00:00.2,explorer.exe,10,Process Create,C:\\Downloads\\setup.exe,SUCCESS,PID: 21\n" +
		"10:00:00.3,setup.exe,20,RegSetValue,HKCU\\Other,SUCCESS,\n" +
		"10:00:00.4,setup.exe,21,RegSetValue,HKCU\\Target,SUCCESS,\n"
	var finding procmonFindings
	var out bytes.Buffer
	start := time.Date(2026, 12, 9, 10, 0, 0, 0, time.Local)
	err := filterProcmonRegistry(strings.NewReader(input), csv.NewWriter(&out), 0, start, start.Add(time.Second), &finding, `C:\Downloads\setup.exe`)
	if err != nil || finding.RootUnidentified || finding.Related != 1 || finding.Unattributed != 1 ||
		len(finding.Examples) != 1 || finding.Examples[0].PID != "21" {
		t.Fatalf("unexpected process attribution: %+v, %v", finding, err)
	}
}

func TestProcmonFollowsInstallerFileAcrossProcessTrees(t *testing.T) {
	input := "Time of Day,Process Name,PID,Operation,Path,Result,Detail\n" +
		"10:00:00.1,inst.exe,20,Process Start,C:\\Downloads\\inst.exe,SUCCESS,\n" +
		"10:00:00.2,inst.exe,20,WriteFile,C:\\Downloads\\setup.exe.P2P,SUCCESS,\n" +
		"10:00:00.3,inst.exe,20,SetRenameInformationFile,C:\\Downloads\\setup.exe.P2P,SUCCESS,FileName: C:\\Downloads\\setup.exe\n" +
		"10:00:00.4,setup.exe,30,Process Start,C:\\Downloads\\setup.exe,SUCCESS,Parent PID: 99\n" +
		"10:00:00.5,setup.exe,30,RegSetValue,HKCU\\Target,SUCCESS,\n" +
		"10:00:00.6,setup.exe,31,Process Start,C:\\Other\\setup.exe,SUCCESS,Parent PID: 99\n" +
		"10:00:00.7,setup.exe,31,RegSetValue,HKCU\\Other,SUCCESS,\n"
	var finding procmonFindings
	var out bytes.Buffer
	start := time.Date(2026, 12, 9, 10, 0, 0, 0, time.Local)
	writer := csv.NewWriter(&out)
	err := filterProcmonRegistry(strings.NewReader(input), writer, 500, start, start.Add(time.Second), &finding, `C:\Downloads\inst.exe`)
	writer.Flush()
	if err != nil || writer.Error() != nil || finding.Related != 1 || finding.Unattributed != 1 ||
		!strings.Contains(out.String(), "执行了安装相关进程写入的文件") {
		t.Fatalf("unexpected Procmon attribution: %+v, %v", finding, err)
	}
}
