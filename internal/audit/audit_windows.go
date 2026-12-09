package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	uitext "setup-audit/internal/text"
	capture "setup-audit/internal/tool"
	"setup-audit/internal/winutil"
)

type Package struct {
	Name      string `json:"name"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
	Signer    string `json:"signer"`
}

type Findings struct {
	Archive           *reportArchive           `json:"archive,omitempty"`
	Methods           *CaptureMethods          `json:"methods,omitempty"`
	Procmon           *capture.ProcmonFindings `json:"procmon,omitempty"`
	Trace             *capture.TraceFindings   `json:"etw,omitempty"`
	Package           Package                  `json:"package"`
	Before            time.Time                `json:"scan_time_before"`
	After             time.Time                `json:"scan_time_after"`
	Version           string                   `json:"autorunsc_version"`
	AutorunscIssue    string                   `json:"autorunsc_issue,omitempty"`
	InstallerExit     *int                     `json:"installer_exit_code,omitempty"`
	Files             diskChanges              `json:"files"`
	Applications      []appDelta               `json:"applications"`
	AppScanIncomplete bool                     `json:"application_scan_incomplete"`
	ServiceRegistry   *serviceRegistryChanges  `json:"service_registry,omitempty"`
	StartupConfig     *startupChanges          `json:"startup_config,omitempty"`
	ShellConfig       *shellConfigChanges      `json:"shell_config,omitempty"`
	SystemConfig      *systemConfigChanges     `json:"system_config,omitempty"`
	Network           networkChanges           `json:"network"`
	Temporary         []fileDelta              `json:"temporary_files"`
	TemporaryIssue    string                   `json:"temporary_capture_issue,omitempty"`
	RiskSignals       []riskSignal             `json:"risk_signals"`
	Diff
}

type CaptureMethods struct {
	Autorunsc bool `json:"autorunsc"`
	ETW       bool `json:"etw"`
	Procmon   bool `json:"procmon"`
}

func ParseCaptureMethods(value string) (CaptureMethods, error) {
	if value == "" {
		return CaptureMethods{Autorunsc: !IsSetupAudit, ETW: IsSetupAudit}, nil
	}
	var methods CaptureMethods
	for _, name := range strings.Split(value, ",") {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "autorunsc":
			if IsSetupAudit {
				return CaptureMethods{}, errors.New(uitext.Display("SetupAudit 支持的采集方式为 etw、procmon"))
			}
			methods.Autorunsc = true
		case "etw":
			methods.ETW = true
		case "procmon":
			methods.Procmon = true
		default:
			return CaptureMethods{}, fmt.Errorf(uitext.Display("未知的采集方式 %q"), name)
		}
	}
	return methods, nil
}

func (methods CaptureMethods) names() []string {
	var names []string
	if methods.Autorunsc {
		names = append(names, "Autorunsc")
	}
	if methods.ETW {
		names = append(names, "ETW / WPR")
	}
	if methods.Procmon {
		names = append(names, "Procmon")
	}
	return names
}

func Run(paths PortablePaths, path string, methods CaptureMethods, snapshotReady func(), awaitInstallation func(*int) error, progress func(string)) (findings Findings, reportPath string, err error) {
	if IsSetupAudit && methods.Autorunsc {
		return findings, "", errors.New("SetupAudit 支持的采集方式为 ETW 和 Procmon")
	}
	if IsSetupAudit && !windows.GetCurrentProcessToken().IsElevated() {
		return findings, "", errors.New("请以管理员身份启动 SetupAudit")
	}
	if !methods.Autorunsc && !methods.ETW && !methods.Procmon {
		return findings, "", errors.New("请选择至少一种采集方式")
	}
	path, err = checkedInput(path)
	if err != nil {
		return findings, "", err
	}
	tool := ""
	if IsSetupAudit {
		findings.Methods = &methods
	}
	if methods.ETW {
		findings.Trace = &capture.TraceFindings{}
	}
	if !IsSetupAudit && methods.Autorunsc {
		tool = filepath.Join(paths.Tools, "Autorunsc64.exe")
	}
	procmon := ""
	if methods.Procmon {
		procmon = filepath.Join(paths.Tools, "Procmon64.exe")
		findings.Procmon = &capture.ProcmonFindings{}
	}
	findings.Package.Name = filepath.Base(path)
	started := time.Now()
	var runDir, runStamp string
	if IsSetupAudit {
		if err = os.MkdirAll(paths.Reports, 0700); err == nil {
			runDir, err = os.MkdirTemp(paths.Reports, "pending-")
		}
		runStamp = started.Format("2006-01-02_15")
	} else {
		runDir, runStamp, err = prepareReportRun(paths.Reports, findings.Package.Name, started)
	}
	if err != nil {
		return findings, "", fmt.Errorf("无法创建审计记录目录：%w", err)
	}
	defer func() {
		if err == nil {
			return
		}
		if logErr := os.WriteFile(filepath.Join(runDir, "audit.log"), []byte(err.Error()+"\n"), 0600); logErr != nil {
			err = errors.Join(err, fmt.Errorf("无法保存诊断日志：%w", logErr))
		}
		diagnosticDir, renameErr := finishReportRun(runDir, runStamp, true)
		if renameErr != nil {
			diagnosticDir = runDir
		}
		err = fmt.Errorf("%w（诊断：%s）", err, diagnosticDir)
	}()
	processing := make(map[string]time.Duration)
	progress(uitext.Display("正在检查安装包的 SHA-256 和签名"))
	findings.Package.SHA256, err = winutil.FileSHA256(path)
	if err != nil {
		return findings, "", fmt.Errorf("读取安装包哈希失败：%w", err)
	}
	metadata, err := fileMetadata(path, tool, procmon)
	if err != nil {
		return findings, "", err
	}
	findings.Package.Signature, findings.Package.Signer = metadata.Status, metadata.Signer
	findings.Version, findings.AutorunscIssue = metadata.Version, metadata.ToolIssue
	var procmonSession *capture.ProcmonRecording
	if findings.Procmon != nil {
		progress(uitext.Display("正在启动 Procmon 采集"))
		findings.Procmon.Issue = metadata.ProcmonIssue
		if metadata.ProcmonIssue == "" {
			procmonSession, err = capture.StartProcmon(procmon, runDir, metadata.ProcmonSHA256, !IsSetupAudit)
			if err != nil {
				findings.Procmon.Issue = err.Error()
				err = nil
			} else {
				findings.Procmon.Filtered = true
				defer procmonSession.Release()
				defer procmonSession.Stop()
			}
		}
	}
	var finishLegacy func()
	if !IsSetupAudit && methods.Autorunsc {
		finishLegacy = legacySnapshots(tool, runDir, metadata, &findings, processing, progress)
	}

	progress(uitext.Display("正在记录安装前的文件、卸载项和服务注册表"))
	installerDir := filepath.Dir(path)
	roots := append(diskRoots(), scanRoot{path: installerDir, shallow: installerDir == filepath.VolumeName(installerDir)+"\\"})
	filesBefore, appsBefore := captureDisk(roots, paths.Reports), captureApps()
	servicesBefore := captureServices()
	progress(uitext.Display("正在记录登录启动设置和计划任务"))
	startupBefore := captureStartup()
	shellBefore := captureShellConfig()
	systemBefore := captureSystemConfig()
	findings.Before = time.Now()
	registerInstaller, stopObserving := observeInstallation(path, paths.Reports)
	observing := true
	defer func() {
		if observing {
			stopObserving()
		}
	}()
	var recording *capture.TraceRecording
	if findings.Trace != nil {
		progress(uitext.Display("正在启动 WPR 事件采集"))
		recording = capture.BeginTrace(runDir, findings.Trace)
		if recording != nil {
			defer recording.Cancel()
		}
	}
	launchTime := time.Now()
	var installerPID uint32
	snapshotReady()
	process, launchErr := startInstaller(path)
	if launchErr != nil {
		return findings, "", launchErr
	}
	if process != 0 {
		if pid, pidErr := windows.GetProcessId(process); pidErr == nil {
			installerPID = pid
			registerInstaller(pid)
		}
		progress(uitext.Display("已启动安装程序，请在安装窗口完成操作。"))
	}
	findings.InstallerExit = waitForInstaller(process)
	if err := awaitInstallation(findings.InstallerExit); err != nil {
		return findings, "", err
	}
	endTime := time.Now()
	var selection capture.TraceSelection
	if recording != nil {
		selection = capture.TraceSelection{Installer: path, Reports: paths.Reports, PID: installerPID, From: launchTime, Until: endTime, Drives: capture.TraceDrives()}
		capture.SaveTraceSelection(runDir, selection)
		progress(uitext.Display("正在停止 WPR 采集并保存 ETL"))
		begin := time.Now()
		recording.Stop(findings.Trace)
		processing["etw"] += time.Since(begin)
	}
	observations := stopObserving()
	findings.Network, findings.Temporary = observations.Network, observations.Temporary
	findings.TemporaryIssue = observations.TemporaryIssue
	observing = false
	progress(uitext.Display("正在对比安装前后的文件、卸载项和服务注册表"))
	serviceChanges := compareServices(servicesBefore, captureServices())
	queryServiceStates(serviceChanges.Entries)
	findings.ServiceRegistry = &serviceChanges
	startup := compareStartup(startupBefore, captureStartup())
	findings.StartupConfig = &startup
	shell := compareShellConfig(shellBefore, captureShellConfig())
	findings.ShellConfig = &shell
	systemEntries, systemUnreadable := compareRegistryConfig(systemBefore, captureSystemConfig())
	findings.SystemConfig = &systemConfigChanges{Entries: systemEntries, Unreadable: systemUnreadable}
	findings.Files = compareDisk(filesBefore, captureDisk(roots, paths.Reports))
	findings.Applications, findings.AppScanIncomplete = compareApps(appsBefore, captureApps())
	findings.After = time.Now()

	if finishLegacy != nil {
		finishLegacy()
	}

	if procmonSession != nil {
		begin := time.Now()
		// Keep the collector's own driver in both snapshots.
		progress(uitext.Display("正在停止 Procmon 并保存 PML"))
		stopErr := procmonSession.Stop()
		if stopErr != nil {
			findings.Procmon.Issue = stopErr.Error()
		}
		findings.Procmon.PML = procmonSession.Saved()
		if findings.Procmon.PML && stopErr == nil {
			progress(uitext.Display("正在整理 Procmon 注册表事件"))
			procmonSession.Export(installerPID, path, launchTime, endTime, findings.Procmon)
		}
		processing["procmon"] = time.Since(begin)
	}
	if findings.Trace != nil && findings.Trace.ETL {
		begin := time.Now()
		progress(uitext.Display("正在解码 ETL 并关联安装活动"))
		capture.DecodeTraceFile(filepath.Join(runDir, "installation.etl"), runDir, selection, findings.Trace, func(total int) {
			progress(fmt.Sprintf(uitext.Display("正在解码 ETL，已读取 %d 条事件"), total))
		})
		processing["etw"] += time.Since(begin)
	}

	progress(uitext.Display("正在生成 Markdown 报告和 JSON"))
	if IsSetupAudit {
		reportPath, err = archiveCaptureReports(runDir, runStamp, findings, processing)
		return findings, reportPath, err
	}
	if err := writeReport(runDir, findings); err != nil {
		return findings, "", fmt.Errorf("无法生成报告：%w", err)
	}
	resultDir, err := finishReportRun(runDir, runStamp, false)
	if err != nil {
		return findings, "", fmt.Errorf("无法提交报告目录：%w", err)
	}
	return findings, filepath.Join(resultDir, "report.md"), nil
}

func checkedInput(path string) (string, error) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".exe" && ext != ".msi" {
		return "", errors.New("请选择 .exe 或 .msi 安装包")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("无法解析安装包路径：%w", err)
	}
	real, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", fmt.Errorf("无法读取安装包：%w", err)
	}
	if !strings.EqualFold(filepath.Ext(real), ext) || strings.Contains(filepath.Base(real), ":") {
		return "", errors.New("安装包目标必须是 .exe 或 .msi 文件")
	}
	info, err := os.Stat(real)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("所选路径不是可读取的安装文件")
	}
	return real, nil
}

type auditMetadata struct{ Status, Signer, Version, ToolSHA256, ToolIssue, ProcmonSHA256, ProcmonIssue string }

func fileMetadata(installer, tool, procmon string) (auditMetadata, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, winutil.SystemTool("WindowsPowerShell\\v1.0\\powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$s = Get-AuthenticodeSignature -LiteralPath $env:SETUP_INSPECTOR_PACKAGE
$report = @{Status=[string]$s.Status; Signer=[string]$s.SignerCertificate.Subject; Version=''; ToolSHA256=''; ToolIssue=''}
`+legacyMetadataScript+`
if ($env:REVIEWSETUP_PROCMON) { try {
    $tool = $env:REVIEWSETUP_PROCMON
    if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) { throw '未找到 tools\Procmon64.exe' }
    $t = Get-AuthenticodeSignature -LiteralPath $tool
    if ($t.Status -ne 'Valid' -or $t.SignerCertificate.Subject -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)') { throw 'Procmon 未通过微软签名校验' }
    $report.ProcmonSHA256 = [string](Get-FileHash -LiteralPath $tool -Algorithm SHA256).Hash
} catch {
    $report.ProcmonIssue = $_.Exception.Message
} }
$report | ConvertTo-Json -Compress
`)
	cmd.Env = append(os.Environ(), "SETUP_INSPECTOR_PACKAGE="+installer, "REVIEWSETUP_PROCMON="+procmon)
	if !IsSetupAudit {
		cmd.Env = append(cmd.Env, "SETUP_INSPECTOR_AUTORUNSC="+tool)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	data, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return auditMetadata{}, fmt.Errorf("签名检查失败：%w：%s", err, strings.TrimSpace(string(exit.Stderr)))
		}
		return auditMetadata{}, fmt.Errorf("无法启动签名检查：%w", err)
	}
	var result auditMetadata
	if err := json.Unmarshal(data, &result); err != nil || result.Status == "" {
		return auditMetadata{}, errors.New("无法识别签名检查返回的数据")
	}
	if !IsSetupAudit && tool != "" && result.ToolIssue == "" && result.ToolSHA256 == "" {
		result.ToolIssue = "未取得 Autorunsc 的校验信息"
	}
	return result, nil
}
