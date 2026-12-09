package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	uitext "setup-audit/internal/text"
	capture "setup-audit/internal/tool"
	"setup-audit/internal/winutil"
)

var registryCategories = [...]string{
	winutil.FirewallConfig, winutil.CertificateConfig, winutil.BootConfig,
	winutil.ProxyConfig, winutil.RebootConfig, winutil.OverlayConfig,
}

func signatureLabel(value string) string {
	switch value {
	case "Valid":
		return "签名有效"
	case "NotSigned":
		return "未签名"
	case "HashMismatch":
		return "签名哈希不匹配"
	case "NotTrusted":
		return "签名不受信任"
	default:
		return "未验证"
	}
}

func renderReport(f Findings) string {
	if f.RiskSignals == nil {
		f.RiskSignals = inspectPersistence(f)
	}
	var out strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&out, format+"\n", args...) }
	callout := func(kind, title string, items []string) {
		if len(items) == 0 {
			return
		}
		line("> [!%s]", kind)
		line("> **%s**", title)
		line(">")
		for _, item := range items {
			line("> - %s", item)
		}
		line("")
	}
	usedAutorunsc := f.Trace == nil
	if f.Methods != nil {
		usedAutorunsc = f.Methods.Autorunsc
	}
	if f.Methods != nil || f.Trace != nil {
		line("# SetupAudit 安装行为报告")
	} else {
		line("# Setup Inspector 安装行为报告")
	}
	line("")
	line("- 安装包 %s", uitext.Literal(f.Package.Name))
	line("- 签名 %s · %s", signatureLabel(f.Package.Signature), uitext.Literal(f.Package.Signer))
	line("- SHA-256 %s", uitext.Literal(f.Package.SHA256))
	if f.InstallerExit != nil {
		line("- 安装退出码 %d", *f.InstallerExit)
	} else {
		line("- 安装退出码 未取得进程退出码")
	}
	line("- 快照时间 %s 至 %s", f.Before.Format("2006-01-02 15:04:05 MST"), f.After.Format("15:04:05 MST"))
	line("")
	if f.Package.Signature == "HashMismatch" {
		callout("DANGER", "危险｜安装包签名校验失败", []string{"**签名哈希不匹配**，安装包内容与签名记录不一致。"})
	}
	var warnings, cautions, systemServiceAlerts []string
	if f.Package.Signature == "NotTrusted" {
		warnings = append(warnings, "安装包签名未通过信任验证。")
	}
	if len(f.Files.Drivers) > 0 {
		warnings = append(warnings, fmt.Sprintf("发现 **%d 项驱动文件变化**，可在下方核对路径和操作。文件变化本身无法确认驱动是否加载。", len(f.Files.Drivers)))
	}
	var systemDrivers []string
	for _, file := range f.Files.Drivers {
		if (file.Kind == "新增" || file.Kind == "修改") && inSystemDriverDirectory(file.Path) {
			systemDrivers = append(systemDrivers, uitext.Literal(filepath.Base(file.Path)))
		}
	}
	if len(systemDrivers) > 0 {
		warnings = append(warnings, fmt.Sprintf("🟡 **向 Windows 系统驱动目录写入 %d 个新增或修改的驱动文件**。%s。", len(systemDrivers), strings.Join(systemDrivers[:min(8, len(systemDrivers))], "、")))
	}
	if registry := f.ServiceRegistry; registry != nil {
		if registry.Services.Added > 0 {
			warnings = append(warnings, fmt.Sprintf("🟡 **新增 %d 项 Windows 服务注册**，详见「服务与驱动注册表」。", registry.Services.Added))
		}
		if changed := registry.Drivers.Added + registry.Drivers.Modified; changed > 0 {
			warnings = append(warnings, fmt.Sprintf("🟡 **%d 项驱动注册配置新增或修改**，详见「服务与驱动注册表」。", changed))
		}
		var automatic, bootDrivers []string
		for _, entry := range registry.Entries {
			if changedWindowsService(entry) {
				name := uitext.Literal(entry.Before.Name)
				if old, current := entry.Before.startMode(), entry.After.startMode(); old != current {
					systemServiceAlerts = append(systemServiceAlerts, fmt.Sprintf("🟥 **修改 Windows 内置服务** %s · 启动方式 **%s → %s**。", name, old, current))
				} else {
					systemServiceAlerts = append(systemServiceAlerts, fmt.Sprintf("🟥 **修改 Windows 内置服务** %s · 见「服务与驱动注册表」。", name))
				}
				continue
			}
			if service := entry.After; service != nil && service.Start != nil {
				switch {
				case !service.driver() && *service.Start == 2:
					automatic = append(automatic, uitext.Literal(service.Name))
				case service.driver() && *service.Start == 0:
					bootDrivers = append(bootDrivers, uitext.Literal(service.Name))
				}
			}
		}
		if len(automatic) > 0 {
			warnings = append(warnings, fmt.Sprintf("🟡 **%d 项自动启动的 Windows 服务新增或修改** · %s。", len(automatic), strings.Join(automatic[:min(5, len(automatic))], "、")))
		}
		if len(bootDrivers) > 0 {
			warnings = append(warnings, fmt.Sprintf("🟡 **%d 项引导启动驱动注册新增或修改** · %s。", len(bootDrivers), strings.Join(bootDrivers[:min(5, len(bootDrivers))], "、")))
		}
	}
	loginHooks := 0
	if f.StartupConfig != nil {
		for _, change := range f.StartupConfig.Entries {
			entry := change.After
			if entry == nil {
				entry = change.Before
			}
			if entry != nil && entry.Source == registryLaunch && strings.Contains(strings.ToLower(entry.Location), `\winlogon`) {
				loginHooks++
			}
		}
	}
	if loginHooks > 0 {
		warnings = append(warnings, fmt.Sprintf("🟡 **%d 个 Winlogon 登录配置值发生变化**，详见「原生启动项和计划任务」。", loginHooks))
	}
	priority := 0
	for _, item := range f.RiskSignals {
		if item.Level == "WARNING" {
			priority++
		}
	}
	if priority > 0 {
		warnings = append(warnings, fmt.Sprintf("发现 **%d 条需要优先复核的持久化线索**，详见「持久化风险线索」。", priority))
	}
	if len(systemServiceAlerts) > 0 {
		systemServiceAlerts = append(systemServiceAlerts, "前后快照确认了配置变化，实际发起者需结合过程证据核对。")
		callout("CAUTION", "红色警告｜Windows 内置服务配置变更", systemServiceAlerts)
	}
	callout("WARNING", "警告｜优先核对", warnings)
	if f.Package.Signature == "NotSigned" {
		cautions = append(cautions, "安装包未签名，发布者身份无法通过签名核实。")
	} else if sig := f.Package.Signature; sig != "Valid" && sig != "NotTrusted" && sig != "HashMismatch" {
		cautions = append(cautions, "未能确认安装包签名状态。")
	}
	if f.InstallerExit != nil && *f.InstallerExit != 0 {
		cautions = append(cautions, fmt.Sprintf("安装程序退出码为 **%d**，本报告可能只反映部分安装过程。", *f.InstallerExit))
	}
	if count := max(len(f.Files.Gaps), len(f.Files.Excluded)); count > 0 {
		cautions = append(cautions, fmt.Sprintf("文件快照有 **%d 处读取缺口**，详见「文件快照覆盖范围」。", count))
	}
	if f.AppScanIncomplete {
		cautions = append(cautions, "部分应用卸载注册表位置无法读取。")
	}
	if f.Network.FailedSamples > 0 {
		cautions = append(cautions, fmt.Sprintf("有 **%d 次** TCP 连接采样未完整获取数据。", f.Network.FailedSamples))
	}
	if f.ServiceRegistry == nil {
		cautions = append(cautions, "本轮没有服务注册表前后快照，旧报告无法复核服务或驱动是否注册。")
	} else if f.ServiceRegistry.Incomplete {
		cautions = append(cautions, "服务注册表有部分记录无法读取，详见「服务与驱动注册表」。")
	}
	if f.StartupConfig != nil && len(f.StartupConfig.Unreadable) > 0 {
		cautions = append(cautions, "部分登录启动设置或任务文件夹无法读取，未将无法读取项算作删除。")
	}
	if f.ShellConfig != nil && len(f.ShellConfig.Unreadable) > 0 {
		cautions = append(cautions, "部分右键菜单或文件关联配置无法读取。")
	}
	if f.SystemConfig != nil && len(f.SystemConfig.Unreadable) > 0 {
		cautions = append(cautions, "部分 Windows 系统设置无法读取，详见「Windows 设置变化」。")
	}
	if f.AutorunscIssue != "" {
		cautions = append(cautions, "Autorunsc 未完成，本报告仍包含独立采集的数据。")
	}
	if f.Trace != nil && f.Trace.Issue != "" {
		cautions = append(cautions, "ETW 有采集缺失，详见「ETW 安装活动」。")
	}
	if f.Procmon != nil && f.Procmon.Issue != "" {
		cautions = append(cautions, "Procmon 采集有缺失，详见「Procmon 注册表活动」。")
	}
	if f.TemporaryIssue != "" {
		cautions = append(cautions, "临时目录事件监测不完整，报告保留可用的事件和定时采样结果。")
	}
	callout("CAUTION", "注意｜影响结果判断的情况", cautions)
	var activity []string
	if f.SystemConfig != nil {
		for _, kind := range registryCategories {
			count := 0
			for _, change := range f.SystemConfig.Entries {
				if change.entry().Kind == kind {
					count++
				}
			}
			if count > 0 {
				activity = append(activity, fmt.Sprintf("%s前后有 **%d 项变化**，详见「Windows 设置变化」。", kind, count))
			}
		}
	}
	if f.ShellConfig != nil {
		if c := f.ShellConfig.Menus; c.Added+c.Modified+c.Removed > 0 {
			activity = append(activity, fmt.Sprintf("资源管理器右键菜单注册发生变化（新增 **%d**、修改 **%d**、删除 **%d**）。详见「右键菜单与文件关联」。", c.Added, c.Modified, c.Removed))
		}
		if c := f.ShellConfig.Associations; c.Added+c.Modified+c.Removed > 0 {
			activity = append(activity, fmt.Sprintf("文件关联配置发生变化（新增 **%d**、修改 **%d**、删除 **%d**）。详见「右键菜单与文件关联」。", c.Added, c.Modified, c.Removed))
		}
	}
	if f.StartupConfig != nil && f.StartupConfig.Registry.Added > 0 {
		var added []string
		for _, change := range f.StartupConfig.Entries {
			if change.Change == "新增" && change.After != nil && change.After.Source == registryLaunch && len(added) < 5 {
				added = append(added, uitext.Literal(change.After.Name))
			}
		}
		detail := ""
		if len(added) > 0 {
			detail = " · " + strings.Join(added, "、")
		}
		activity = append(activity, fmt.Sprintf("新增 **%d 项登录启动注册表配置**%s。", f.StartupConfig.Registry.Added, detail))
	}
	var associations map[string]int
	var bootToolCount int
	if f.Trace != nil {
		associations, bootToolCount = f.Trace.FileAssociations, len(f.Trace.BootTools)
		for _, event := range f.Trace.StagedPrograms {
			activity = append(activity, fmt.Sprintf("**二阶段执行** · %s → %s（PID %d，父 PID %d）。", uitext.Literal(filepath.Base(event.Related)), uitext.Literal(filepath.Base(event.Target)), event.PID, event.Parent))
		}
	}
	if f.Procmon != nil {
		associations, bootToolCount = f.Procmon.FileAssociations, len(f.Procmon.BootTools)
		if len(f.Procmon.DirectChildren) > 0 {
			var names []string
			for _, event := range f.Procmon.DirectChildren {
				names = append(names, uitext.Literal(filepath.Base(event.Path)))
			}
			activity = append(activity, "安装包直接启动的进程（样例） · "+strings.Join(names, "、")+"。")
		}
	}
	if len(associations) > 0 {
		var extensions []string
		for ext := range associations {
			extensions = append(extensions, ext)
		}
		slices.Sort(extensions)
		for i := range extensions {
			extensions[i] = uitext.Literal(extensions[i])
		}
		activity = append(activity, fmt.Sprintf("安装相关进程删除了 **%d 种扩展名的用户文件关联设置** · %s。安装后的默认关联需单独核对。", len(extensions), strings.Join(extensions[:min(8, len(extensions))], "、")))
	}
	if bootToolCount > 0 {
		activity = append(activity, "安装相关进程启动了 `bcdedit.exe`。请核对采集明细，进程启动记录无法确认启动配置是否改变。")
	}
	callout("IMPORTANT", "重点｜安装行为", activity)
	if f.Summary.Added+f.Summary.Modified > 0 {
		callout("IMPORTANT", "重点｜持久化项有变化", []string{fmt.Sprintf("安装前后观测到 **新增 %d 项、修改 %d 项**，详见「持久化差异」。", f.Summary.Added, f.Summary.Modified)})
	}
	line("## 安装概况")
	line("")
	if f.Methods != nil {
		line("- 选择的采集方式 **%s**", strings.Join(f.Methods.names(), "、"))
	}
	if f.Archive != nil {
		line("- 审计轮次 **%s**", f.Archive.Group)
		if f.Archive.Processing > 0 {
			line("- 本方式处理耗时 **%s**（不含等待安装和共用快照）", f.Archive.Processing.Round(time.Millisecond))
		}
		line("- 应用、服务、驱动、启动配置和文件变化来自同轮共用的原生快照。")
	}
	line("- 文件新增 **%d**、修改 **%d**、删除 **%d**", f.Files.Added, f.Files.Modified, f.Files.Removed)
	line("- 目录位置 **%d** 处、快捷方式 **%d** 项、`.sys` 驱动文件 **%d** 项发生变化", len(f.Files.Groups), len(f.Files.Shortcuts), len(f.Files.Drivers))
	line("- 卸载注册表记录 **%d** 项发生变化", len(f.Applications))
	if f.Trace != nil {
		line("- ETW 时间线记录进程启动 **%d** 次、文件操作 **%d** 次、注册表操作 **%d** 次（注册表含同期未归属事件）", f.Trace.Counts["ProcessStart"], f.Trace.Counts["FileCreate"]+f.Trace.Counts["FileWrite"]+f.Trace.Counts["FileRename"]+f.Trace.Counts["FileDelete"], f.Trace.RegistryOperations())
	}
	if f.Procmon != nil && f.Procmon.RegistryCSV {
		line("- Procmon 注册表操作共 **%d** 次 · 安装关联 **%d** 次，同期未归属 **%d** 次", f.Procmon.Related+f.Procmon.Unattributed, f.Procmon.Related, f.Procmon.Unattributed)
	}
	if usedAutorunsc && f.AutorunscIssue == "" {
		line("- 持久化项新增 **%d**、修改 **%d**、删除 **%d**（Autorunsc %s）", f.Summary.Added, f.Summary.Modified, f.Summary.Removed, uitext.Literal(f.Version))
	} else if usedAutorunsc {
		line("- Autorunsc 持久化快照 **无法对比**")
	}
	line("- 观察到 **%d** 个新的 TCP 远端端点与进程的组合", len(f.Network.Connections))
	line("- 在用户临时目录观察到 **%d** 个出现后又消失的文件", len(f.Temporary))
	if f.Trace != nil {
		writeTraceSummary(line, f.Trace)
	}
	if f.Procmon != nil {
		writeProcmonSummary(line, f.Procmon)
	}
	line("")
	line("## 持久化风险线索")
	line("")
	if len(f.RiskSignals) == 0 && !usedAutorunsc {
		line("可在下方复核原生启动项、计划任务、服务和驱动变化。")
	} else if len(f.RiskSignals) == 0 && f.AutorunscIssue != "" {
		line("Autorunsc 未完成。可对照原生启动项、计划任务及服务注册章节。")
	} else if len(f.RiskSignals) == 0 {
		line("Autorunsc 和启动文件夹快照未匹配到新增或修改的线索。服务注册与系统驱动文件证据见下方对应章节。")
	} else {
		line("以下线索供人工复核。位置和签名状态本身无法判定恶意行为。")
		line("")
	}
	for _, item := range f.RiskSignals[:min(12, len(f.RiskSignals))] {
		writeRiskSignal(line, item)
	}
	if len(f.RiskSignals) > 12 {
		line("\n其余 %d 条见 [完整风险线索](details.md#持久化风险线索)。", len(f.RiskSignals)-12)
	}
	line("")
	line("## 服务与驱动注册表")
	line("")
	writeServiceSummary(line, f.ServiceRegistry, false)
	line("")
	line("## 原生启动项和计划任务")
	line("")
	writeStartupSummary(line, f.StartupConfig, false)
	if f.ShellConfig != nil {
		line("\n## 右键菜单与文件关联\n")
		writeShellConfig(line, f.ShellConfig, false)
	}
	if f.SystemConfig != nil {
		line("\n## Windows 设置变化\n")
		writeSystemConfig(line, f.SystemConfig, false)
	}
	line("")
	line("## 应用与卸载注册表")
	line("")
	if len(f.Applications) == 0 {
		line("所选卸载注册表位置没有观测到应用记录变化。")
	}
	for _, app := range f.Applications {
		line("- **%s** %s · 版本 %s · 发布者 %s", app.Kind, uitext.Literal(app.Name), uitext.Literal(app.Version), uitext.Literal(app.Publisher))
		line("  - 注册表键 %s", uitext.Literal(app.Key))
		if app.Location != "" {
			line("  - 安装位置 %s", uitext.Literal(app.Location))
		}
	}
	if f.AppScanIncomplete {
		line("\n部分卸载注册表位置无法读取，应用列表可能有遗漏。")
	}
	writeFileList := func(heading string, entries []fileDelta) {
		line("")
		line("## %s", heading)
		line("")
		if len(entries) == 0 {
			line("扫描范围内未观测到变化。")
		}
		for _, entry := range entries[:min(25, len(entries))] {
			line("- %s %s", entry.Kind, uitext.Literal(entry.Path))
		}
		if len(entries) > 25 {
			line("- 另有 %d 项，见 [完整列表](details.md#%s)。", len(entries)-25, heading)
		}
	}
	writeFileList("快捷方式", f.Files.Shortcuts)
	var systemFiles, otherDrivers []fileDelta
	for _, file := range f.Files.Drivers {
		if inSystemDriverDirectory(file.Path) {
			systemFiles = append(systemFiles, file)
		} else {
			otherDrivers = append(otherDrivers, file)
		}
	}
	writeFileList("系统目录的驱动文件", systemFiles)
	if len(otherDrivers) > 0 {
		line("\n<details>\n<summary>查看其他位置的 %d 个驱动文件变化</summary>", len(otherDrivers))
		writeFileList("其他位置的驱动文件", otherDrivers)
		line("\n</details>")
	}
	line("")
	line("## 发生变化的目录")
	line("")
	if len(f.Files.Groups) == 0 {
		line("扫描范围内未观测到变化。")
	}
	if len(f.Files.Groups) > 0 {
		writeDirectorySummary(line, f.Files.Groups)
	}
	writeFileCoverage(line, f.Files)
	line("")
	line("## 安装期间的网络连接")
	line("")
	if len(f.Network.Connections) == 0 {
		line("采样期间未看到新的非回环 TCP 远端连接。")
	}
	for _, conn := range f.Network.Connections[:min(35, len(f.Network.Connections))] {
		writeNetworkConnection(line, conn)
	}
	if len(f.Network.Connections) > 35 {
		line("- 另有 %d 项，见 [完整网络连接](details.md#安装期间的网络连接)。", len(f.Network.Connections)-35)
	}
	if f.Network.FailedSamples > 0 {
		line("\n有 %d 次网络采样未完整获取数据。", f.Network.FailedSamples)
	}
	if len(f.Temporary) > 0 {
		line("\n### 安装期间短暂出现的文件\n")
		for _, file := range f.Temporary[:min(20, len(f.Temporary))] {
			writeTemporaryFile(line, file)
		}
		if len(f.Temporary) > 20 {
			line("- 另有 %d 项，见 [完整临时文件列表](details.md#安装期间短暂出现的文件)。", len(f.Temporary)-20)
		}
	}
	if f.TemporaryIssue != "" {
		line("\n临时目录监测状态 · %s", uitext.Literal(f.TemporaryIssue))
	}
	if usedAutorunsc {
		writeAutorunscDiff(line, f)
	}
	line("")
	line("## 范围")
	line("")
	callout("NOTE", "普通信息｜如何解读变化", []string{"快照记录的是当前 Windows 环境在采集期间出现的变化，也可能包含后台组件的活动。"})
	line("- 文件比较使用安装前后的路径、大小和修改时间，覆盖常见应用目录、用户资料、驱动目录和安装包所在目录。当前临时目录额外采集文件创建和移除通知。目录通知不提供进程身份或传输来源，且繁忙时可能丢失事件。")
	line("- 原生采集应用卸载项、服务和驱动注册、常见登录启动键及计划任务。运行状态来自后快照期间的只读查询。")
	if usedAutorunsc {
		line("- Autorunsc 使用 `-m` 过滤微软条目。被过滤的位置、在后快照前消失的变化和重启后行为可能没有进入此报告。")
	}
	line("- 网络采样按秒读取 TCP 远端连接，可能漏掉短连接、UDP 和已存在连接上的传输。ETW 可额外识别已关联进程的 TCP 和 UDP 事件。")
	line("")
	if usedAutorunsc && f.AutorunscIssue == "" {
		line("原始数据：[完整 JSON](findings.json) · [安装前 Autorunsc CSV](before.csv) · [安装后 Autorunsc CSV](after.csv)")
	} else {
		line("原始数据：[完整 JSON](findings.json)")
	}
	return out.String()
}

func writeRiskSignal(line func(string, ...any), item riskSignal) {
	level := "重点"
	if item.Level == "WARNING" {
		level = "警告"
	}
	line("- **%s｜%s %s** · %s", level, item.Change, item.Kind, uitext.Literal(item.Name))
	line("  - 位置 %s", uitext.Literal(item.Location))
	if item.Target != "" {
		line("  - 目标 %s · 签名 %s", uitext.Literal(item.Target), uitext.Literal(item.Signer))
	}
	if len(item.Reasons) > 0 {
		line("  - 依据 %s", strings.Join(item.Reasons, "；"))
	}
}

func renderReportDetails(f Findings) string {
	var out strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&out, format+"\n", args...) }
	line("# 安装行为明细\n")
	line("[返回报告](report.md) · [原始 JSON](findings.json)\n")
	line("## 目录与文件变更\n")
	for index, group := range f.Files.Groups {
		line("### 目录 %d\n", index+1)
		line("%s · 新增 %d，修改 %d，删除 %d\n", uitext.Literal(group.Path), group.Added, group.Modified, group.Removed)
		for _, entry := range group.Entries {
			kind := ""
			if entry.Directory {
				kind = "目录 "
			}
			line("- %s%s %s", kind, entry.Kind, uitext.Literal(entry.Path))
		}
		line("")
	}
	line("## 持久化风险线索\n")
	for _, item := range f.RiskSignals {
		writeRiskSignal(line, item)
	}
	line("\n## 服务与驱动注册表\n")
	writeServiceSummary(line, f.ServiceRegistry, true)
	line("\n## 原生启动项和计划任务\n")
	writeStartupSummary(line, f.StartupConfig, true)
	if f.ShellConfig != nil {
		line("\n## 右键菜单与文件关联\n")
		writeShellConfig(line, f.ShellConfig, true)
	}
	if f.SystemConfig != nil {
		line("\n## Windows 设置变化\n")
		writeSystemConfig(line, f.SystemConfig, true)
	}
	line("\n## 快捷方式\n")
	for _, file := range f.Files.Shortcuts {
		line("- %s %s", file.Kind, uitext.Literal(file.Path))
	}
	for _, list := range []struct {
		heading string
		system  bool
	}{{"系统目录的驱动文件", true}, {"其他位置的驱动文件", false}} {
		line("\n## %s\n", list.heading)
		for _, file := range f.Files.Drivers {
			if inSystemDriverDirectory(file.Path) == list.system {
				line("- %s %s", file.Kind, uitext.Literal(file.Path))
			}
		}
	}
	line("\n## 安装期间的网络连接\n")
	for _, conn := range f.Network.Connections {
		writeNetworkConnection(line, conn)
	}
	line("\n## 安装期间短暂出现的文件\n")
	for _, file := range f.Temporary {
		writeTemporaryFile(line, file)
	}
	return out.String()
}

func writeShellConfig(line func(string, ...any), config *shellConfigChanges, full bool) {
	line("- **右键菜单注册** · 新增 %d，修改 %d，删除 %d", config.Menus.Added, config.Menus.Modified, config.Menus.Removed)
	line("- **文件关联配置** · 新增 %d，修改 %d，删除 %d", config.Associations.Added, config.Associations.Modified, config.Associations.Removed)
	line("- 一个动态扩展可以生成多条菜单，菜单文字以实际界面为准。「打开方式」候选变化只表示可选程序变了。")
	if full {
		for _, path := range config.Unreadable {
			line("- 无法读取 %s", uitext.Literal(path))
		}
	}
	for _, kind := range []string{contextMenu, fileAssociation} {
		var entries []shellDelta
		for _, change := range config.Entries {
			if change.entry().Kind == kind {
				entries = append(entries, change)
			}
		}
		limit := len(entries)
		if !full {
			limit = min(limit, 8)
		}
		for _, change := range entries[:limit] {
			entry := change.entry()
			location := entry.Scope
			if target := entry.Values["位置"]; target != "" {
				location += " · " + target
			}
			line("- **%s%s** %s · %s", change.Change, entry.Kind, uitext.Literal(entry.Name), location)
			line("  - 注册表 %s", uitext.Literal(entry.Path))
			var fields []string
			for field := range entry.Values {
				fields = append(fields, field)
			}
			if change.Change == "修改" {
				for field := range change.Before.Values {
					if _, present := entry.Values[field]; !present {
						fields = append(fields, field)
					}
				}
			}
			slices.Sort(fields)
			for _, field := range fields {
				value := entry.Values[field]
				if change.Change == "修改" && change.Before.Values[field] != value {
					line("  - %s %s → %s", field, uitext.Literal(change.Before.Values[field]), uitext.Literal(value))
				} else if full || field != "位置" {
					line("  - %s %s", field, uitext.Literal(value))
				}
			}
		}
		if limit < len(entries) {
			line("- 其余 %d 条见 [右键菜单与文件关联明细](details.md#右键菜单与文件关联)。", len(entries)-limit)
		}
	}
}

func writeSystemConfig(line func(string, ...any), config *systemConfigChanges, full bool) {
	line("以下是安装前后读到的设置差异。变更可能由安装包、Windows 或其他进程造成，实际生效状态需结合过程证据核对。")
	if len(config.Entries) == 0 {
		line("\n已读取的位置未观测到变化。")
	}
	if full {
		for _, path := range config.Unreadable {
			line("- 无法读取 %s", uitext.Literal(path))
		}
	}
	for _, category := range registryCategories {
		var changes []shellDelta
		for _, change := range config.Entries {
			if change.entry().Kind == category {
				changes = append(changes, change)
			}
		}
		if len(changes) == 0 {
			continue
		}
		line("\n### %s\n", category)
		writeRegistryMeaning(line, category)
		limit := len(changes)
		if !full {
			limit = min(limit, 8)
		}
		for _, change := range changes[:limit] {
			entry := change.entry()
			line("- **%s** %s · %s", change.Change, uitext.Literal(entry.Name), entry.Scope)
			line("  - 位置 %s", uitext.Literal(entry.Path))
			var fields []string
			for field := range entry.Values {
				fields = append(fields, field)
			}
			if change.Before != nil && change.After != nil {
				for field := range change.Before.Values {
					if _, exists := entry.Values[field]; !exists {
						fields = append(fields, field)
					}
				}
			}
			slices.Sort(fields)
			for i, field := range fields {
				if !full && (field == "规则原文" || field == "证书记录 SHA-256") {
					continue
				}
				if !full && i == 8 && category == winutil.RebootConfig {
					line("  - 另有 %d 个队列位置见明细。", len(fields)-i)
					break
				}
				value := entry.Values[field]
				if change.Before != nil && change.After != nil && change.Before.Values[field] != value {
					line("  - %s %s → %s", field, uitext.Literal(change.Before.Values[field]), uitext.Literal(value))
				} else {
					line("  - %s %s", field, uitext.Literal(value))
				}
			}
		}
		if limit < len(changes) || (!full && category == winutil.RebootConfig) {
			line("\n[查看 Windows 设置明细](details.md#windows-设置变化)")
		}
	}
}

func writeRegistryMeaning(line func(string, ...any), category string) {
	switch category {
	case winutil.FirewallConfig:
		line("防火墙规则决定哪些程序、方向和网络下的连接可被允许或阻止。单条配置不能说明有效策略。 [Microsoft 防火墙说明](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/tools)\n")
	case winutil.CertificateConfig:
		line("证书库参与判断哪些签名或身份可信。AuthRoot 是 Windows 根证书体系的一部分，记录写入也可能来自系统更新或签名验证。 [Microsoft 证书存储说明](https://learn.microsoft.com/en-us/windows/win32/seccrypto/system-store-locations)\n")
	case winutil.RebootConfig:
		line("此队列用于安排重启后的文件改名、替换或删除。队列变化只说明系统记录了待办操作。 [Microsoft 重启待处理操作说明](https://learn.microsoft.com/en-us/sysinternals/downloads/pendmoves)\n")
	case winutil.OverlayConfig:
		line("图标扩展可给资源管理器里的文件、文件夹或驱动器加标记。 [Microsoft Shell 扩展说明](https://learn.microsoft.com/en-us/windows/win32/shell/handlers)\n")
	case winutil.ProxyConfig:
		line("代理地址和网络区域分类属于不同设置。区域分类写入本身无法确认代理地址发生变化。 [Microsoft Internet 设置说明](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gppref/3fb5c89d-d9c2-41e2-9749-f5cac492121e)\n")
	case winutil.BootConfig:
		line("启动配置决定 Windows 引导时采用哪些选项。调用启动配置工具后，仍需验证具体改动是否成功。 [Microsoft BCDEdit 说明](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/bcdedit)\n")
	}
}

func writeNetworkConnection(line func(string, ...any), conn connection) {
	family := "其他或未识别的进程"
	if conn.InstallerFamily {
		family = "安装进程树"
	}
	line("- %s（%s，PID %d）→ %s", uitext.Literal(conn.Process), family, conn.PID, uitext.Literal(conn.Remote))
}

func writeTemporaryFile(line func(string, ...any), file fileDelta) {
	if file.Evidence != "" && file.AfterBytes == 0 {
		line("- %s · %s观测到出现及移除，大小未取得", uitext.Literal(file.Path), file.Evidence)
	} else {
		line("- %s · 最后记录 %d 字节", uitext.Literal(file.Path), file.AfterBytes)
	}
}

func writeFileCoverage(line func(string, ...any), files diskChanges) {
	if len(files.Gaps) == 0 && len(files.Excluded) == 0 {
		return
	}
	line("\n## 文件快照覆盖范围\n")
	line("读取失败的路径及其子项可能缺少前后快照。对侧缺少可比较数据时，程序不会把文件计作新增或删除。")
	line("\n<details>\n<summary>查看 %d 处路径和原因</summary>\n", max(len(files.Gaps), len(files.Excluded)))
	if len(files.Gaps) == 0 {
		line("此报告只保存了路径，未记录 Windows 错误。\n")
		for _, path := range files.Excluded {
			line("- %s", uitext.Literal(path))
		}
	}
	for _, gap := range files.Gaps {
		line("- %s", uitext.Literal(gap.Path))
		for _, stage := range []struct {
			name    string
			failure *fileReadFailure
		}{{"安装前", gap.Before}, {"安装后", gap.After}} {
			if failure := stage.failure; failure != nil {
				code := ""
				if failure.Win32 != 0 {
					code = fmt.Sprintf(" · Win32 %d", failure.Win32)
				}
				line("  - %s · %s · %s%s · %s", stage.name, failure.Operation, failure.Reason, code, uitext.Literal(failure.Message))
			}
		}
	}
	line("\n</details>")
}

func writeProcmonSummary(line func(string, ...any), finding *capture.ProcmonFindings) {
	line("\n## Procmon 注册表活动\n")
	if finding.Issue != "" {
		line("> [!CAUTION]")
		line("> %s\n", uitext.Literal(finding.Issue))
	}
	if finding.PML {
		line("- [原始 Procmon PML](procmon.pml) 包含前后快照期间的事件，可查看文件与进程等活动。")
	}
	if finding.Filtered {
		line("- 录制时保留注册表变更、进程启停、文件写入与改名删除、TCP 连接等操作。普通读取、枚举、线程活动和已知采集工具噪声已从这份 PML 的录制范围排除。")
	}
	if !finding.RegistryCSV {
		return
	}
	line("- [安装期间的注册表写入与删除 CSV](procmon-registry.csv) · 安装关联 **%d** 次、同期未归属 **%d** 次。", finding.Related, finding.Unattributed)
	if finding.RootUnidentified {
		line("- 未能定位安装主进程。注册表写入仍保存在 CSV，归属需复核。")
	}
	line("- 详细字段记录 Procmon 返回的写入数据。旧值及大数据的完整内容可能缺失。")
	for _, event := range finding.BootTools {
		line("- **启动配置工具** %s（PID %d）· 父进程 %s · %s", uitext.Literal(event.Path), event.PID, uitext.Literal(event.Parent), uitext.Literal(event.Detail))
	}
	for _, category := range registryCategories {
		group, ok := finding.RegistryFocus[category]
		if !ok {
			continue
		}
		line("\n### %s · Procmon 过程证据\n", category)
		writeRegistryMeaning(line, category)
		line("- 安装关联 **%d** 次 · 同期未归属 **%d** 次。", group.Related, group.Unattributed)
		for _, evidence := range group.Examples {
			line("- %s · %s · %s · %s", uitext.Literal(evidence.Process), uitext.Literal(evidence.Operation), uitext.Literal(evidence.Path), evidence.Attribution)
			if category == winutil.FirewallConfig {
				if _, raw, ok := strings.Cut(evidence.Detail, "Data: "); ok {
					name, fields := firewallFields(raw)
					if fields["动作"] != "" {
						line("  - 规则 %s · %s%s · %s · %s · 程序 %s", uitext.Literal(name), fields["动作"], fields["方向"],
							uitext.Literal(fields["协议"]), uitext.Literal(fields["网络配置"]), uitext.Literal(fields["程序"]))
						continue
					}
				}
			}
			if evidence.Detail != "" {
				line("  - %s", uitext.Literal(evidence.Detail))
			}
		}
	}
	if len(finding.Examples) > 0 {
		line("\n<details>\n<summary>查看安装进程树事件样例</summary>\n")
		for _, event := range finding.Examples {
			line("- %s · %s（PID %s）· %s · %s", uitext.Literal(event.Operation), uitext.Literal(event.Process), uitext.Literal(event.PID), uitext.Literal(event.Path), uitext.Literal(event.Detail))
		}
		line("\n</details>")
	}
}

func writeAutorunscDiff(line func(string, ...any), f Findings) {
	line("")
	line("## 持久化差异")
	line("")
	if f.AutorunscIssue != "" {
		line("Autorunsc 未能完成前后比较 · %s", uitext.Literal(f.AutorunscIssue))
	} else if f.Summary.Added+f.Summary.Modified+f.Summary.Removed == 0 {
		line("Autorunsc 扫描范围内未观测到差异。")
	}
	for _, group := range []struct {
		kind    string
		entries []Entry
	}{{"新增", f.Added}, {"删除", f.Removed}} {
		for _, entry := range group.entries[:min(25, len(group.entries))] {
			line("- %s %s · 位置 %s · 映像 %s · 签名 %s", group.kind, uitext.Literal(entry.Name), uitext.Literal(entry.Location), uitext.Literal(entry.Image), uitext.Literal(entry.Signer))
		}
	}
	for _, entry := range f.Modified[:min(25, len(f.Modified))] {
		line("- 修改 %s · 位置 %s", uitext.Literal(entry.Name), uitext.Literal(entry.Location))
		line("  - 修改前 %s · 启动命令 %s · 签名 %s", uitext.Literal(entry.Before.Image), uitext.Literal(entry.Before.Launch), uitext.Literal(entry.Before.Signer))
		line("  - 修改后 %s · 启动命令 %s · 签名 %s", uitext.Literal(entry.After.Image), uitext.Literal(entry.After.Launch), uitext.Literal(entry.After.Signer))
		if entry.Before.Enabled != entry.After.Enabled {
			line("  - 启用状态 %s → %s", uitext.Literal(entry.Before.Enabled), uitext.Literal(entry.After.Enabled))
		}
		if entry.Before.SHA256 != entry.After.SHA256 {
			line("  - 目标文件 SHA-256 %s → %s", uitext.Literal(entry.Before.SHA256), uitext.Literal(entry.After.SHA256))
		}
	}
}

func writeTraceSummary(line func(string, ...any), trace *capture.TraceFindings) {
	line("\n## ETW 安装活动\n")
	if trace.Issue != "" {
		line("> [!WARNING]")
		line("> %s\n", uitext.Literal(trace.Issue))
	}
	if trace.ETL {
		if trace.ETLBytes > 0 {
			label := "原始 ETL"
			if trace.ETLCompressed {
				label = "原始 ETL（WPR 无损压缩）"
			}
			line("- [%s](installation.etl) · %.1f MB", label, float64(trace.ETLBytes)/1e6)
		} else {
			line("- [原始 ETL](installation.etl)")
		}
	}
	if trace.Timeline {
		line("- [关联活动时间线 CSV](etw-timeline.csv)")
		line("- 参与分析的内核事件　进程 **%d**、文件 **%d**、注册表 **%d**、网络 **%d**", trace.Providers["Process"], trace.Providers["File"], trace.Providers["Registry"], trace.Providers["Network"])
	}
	if trace.UnresolvedFiles != 0 {
		line("- 有 **%d** 个关联的文件操作无法解析到路径。", trace.UnresolvedFiles)
	}
	for _, event := range trace.BootTools {
		line("- **启动配置工具** %s · PID %d · 父 PID %d · %s", uitext.Literal(event.Target), event.PID, event.Parent, event.At.Local().Format("15:04:05.000"))
	}
	for _, group := range []struct {
		title string
		kinds []string
	}{
		{"进程启动与 MSI 打开", []string{"ProcessStart", "MSIPackageOpen"}},
		{"文件创建、写入、改名和删除", []string{"FileCreate", "FileWrite", "FileRename", "FileDelete"}},
		{"注册表变更", []string{"RegistryCreateKey", "RegistrySetValue", "RegistryDeleteValue", "RegistryDeleteKey"}},
		{"TCP 连接和 UDP 发送", []string{"TCPConnect", "UDPSend"}},
	} {
		var total int
		for _, kind := range group.kinds {
			total += trace.Counts[kind]
		}
		if total == 0 {
			continue
		}
		line("\n<details>\n<summary>%s（%d 个事件，附样例）</summary>\n", group.title, total)
		for _, event := range trace.Examples {
			if !slices.Contains(group.kinds, event.Kind) {
				continue
			}
			detail := ""
			if event.Related != "" {
				detail = " · " + uitext.Literal(event.Related)
			}
			line("- `%s` %s%s · PID %d · %s", event.Kind, uitext.Literal(event.Target), detail, event.PID, event.Basis)
		}
		line("\n</details>")
	}
	if received := trace.Counts["TCPReceive"]; received > 0 {
		line("\n- 另记录 **%d** 个 TCP 接收事件，详见时间线 CSV。", received)
	}
	if trace.ETL {
		line("\nETW 可关联进程树和已写入的可执行文件。经系统服务接手且缺少关联证据的活动可能只出现在原始 ETL 或快照中。网络端点和文件操作只提供下载线索，无法给出下载 URL 或证明某条连接传输了特定文件。")
	}
}

func writeStartupSummary(line func(string, ...any), changes *startupChanges, full bool) {
	if changes == nil {
		line("这份历史报告没有独立的启动注册表和计划任务快照。")
		return
	}
	for _, item := range []struct {
		label string
		count Counts
	}{{"启动注册表", changes.Registry}, {"计划任务", changes.Tasks}} {
		if item.count.Added+item.count.Modified+item.count.Removed > 0 {
			line("- 🟡 <mark><strong>%s</strong></mark> · 新增 %d，修改 %d，删除 %d", item.label, item.count.Added, item.count.Modified, item.count.Removed)
		} else {
			line("- **%s** · 新增 0，修改 0，删除 0", item.label)
		}
	}
	if changes.Tasks.Added+changes.Tasks.Modified+changes.Tasks.Removed > 0 {
		line("- 计划任务由 Windows 在指定时间或事件发生时自动运行，以下状态来自任务计划程序。 [Microsoft 任务触发器说明](https://learn.microsoft.com/en-us/windows/win32/taskschd/taskschedulerschema-triggers-tasktype-element)")
	}
	if len(changes.Unreadable) > 0 {
		if full {
			for _, path := range changes.Unreadable {
				line("- 无法读取 %s", uitext.Literal(path))
			}
		} else {
			line("- %d 处不可读，详见 [启动项和计划任务](details.md#原生启动项和计划任务)。", len(changes.Unreadable))
		}
	}
	line("")
	shown := len(changes.Entries)
	if !full {
		shown = min(18, shown)
	}
	for _, change := range changes.Entries[:shown] {
		entry := change.After
		if entry == nil {
			entry = change.Before
		}
		if entry == nil {
			continue
		}
		line("- 🟡 <mark><strong>%s%s</strong></mark> %s", change.Change, entry.Source, uitext.Literal(entry.Name))
		line("  - 位置 %s", uitext.Literal(entry.Location))
		if entry.Value != "" {
			line("  - 目标或命令 %s", uitext.Literal(entry.Value))
		}
		if entry.Enabled != nil {
			state := taskEnabledLabel(*entry.Enabled)
			if change.Before != nil && change.After != nil && change.Before.Enabled != nil && *change.Before.Enabled != *entry.Enabled {
				line("  - 状态 %s → %s", taskEnabledLabel(*change.Before.Enabled), state)
			} else {
				line("  - 状态 %s", state)
			}
		}
		if entry.Account != "" || entry.RunLevel != "" {
			line("  - 运行账户 %s · 运行级别 %s", uitext.Literal(entry.Account), uitext.Literal(entry.RunLevel))
		}
		if len(entry.Triggers) > 0 {
			line("  - 触发条件类型 %s", uitext.Literal(strings.Join(entry.Triggers, "、")))
		}
		if change.Before != nil && change.After != nil {
			if change.Before.Value != entry.Value {
				line("  - 原目标或命令 %s", uitext.Literal(change.Before.Value))
			}
			if !slices.Equal(change.Before.Triggers, entry.Triggers) {
				line("  - 原触发条件类型 %s", uitext.Literal(strings.Join(change.Before.Triggers, "、")))
			}
			if change.Before.Account != entry.Account || change.Before.RunLevel != entry.RunLevel {
				line("  - 原运行账户 %s · 原运行级别 %s", uitext.Literal(change.Before.Account), uitext.Literal(change.Before.RunLevel))
			}
		}
	}
	if shown < len(changes.Entries) {
		line("\n其余 %d 项见 [完整启动项和计划任务](details.md#原生启动项和计划任务)。", len(changes.Entries)-shown)
	}
}

func taskEnabledLabel(enabled bool) string {
	if enabled {
		return "已启用"
	}
	return "已禁用"
}

func writeServiceSummary(line func(string, ...any), changes *serviceRegistryChanges, full bool) {
	if changes == nil {
		line("本轮未单独采集 `HKLM\\SYSTEM\\CurrentControlSet\\Services`，现有数据无法复核服务注册。")
		return
	}
	line("- **Windows 服务**：新增 **%d**，修改 **%d**，删除 **%d**", changes.Services.Added, changes.Services.Modified, changes.Services.Removed)
	line("- **驱动注册**：新增 **%d**，修改 **%d**，删除 **%d**", changes.Drivers.Added, changes.Drivers.Modified, changes.Drivers.Removed)
	if changes.Incomplete {
		if full {
			line("- 部分服务或驱动配置无法读取。")
			for _, path := range changes.Unreadable {
				line("  - %s", uitext.Literal(path))
			}
		} else {
			line("- 部分配置无法读取，详见 [服务与驱动注册表](details.md#服务与驱动注册表)。")
		}
	}
	if len(changes.Entries) == 0 {
		return
	}
	line("")
	shown := len(changes.Entries)
	if !full {
		shown = min(18, shown)
	}
	for _, item := range changes.Entries[:shown] {
		if item.Before == nil && item.After == nil {
			continue
		}
		config := item.After
		if config == nil {
			config = item.Before
		}
		kind := "服务"
		if config.driver() {
			kind = "驱动"
		}
		if changedWindowsService(item) {
			line("- 🟥 **修改 Windows 内置服务** %s", uitext.Literal(config.Name))
		} else if item.Change == "新增" {
			line("- 🟡 <mark><strong>新增%s</strong></mark> %s", kind, uitext.Literal(config.Name))
		} else {
			line("- **%s%s** %s", item.Change, kind, uitext.Literal(config.Name))
		}
		if config.DisplayName != "" && config.DisplayName != config.Name {
			line("  - 显示名称 %s", uitext.Literal(config.DisplayName))
		}
		line("  - 注册表 %s", uitext.Literal(item.RegistryKey))
		line("  - 启动方式 **%s**", config.startMode())
		if config.Image != "" {
			line("  - 映像 %s", uitext.Literal(config.Image))
		}
		if config.DLL != "" {
			line("  - 服务 DLL %s", uitext.Literal(config.DLL))
		}
		if config.Account != "" {
			line("  - 账户 %s", uitext.Literal(config.Account))
		}
		if item.After != nil {
			state := item.State
			if state == "" {
				state = "未读到"
			}
			line("  - 后快照状态 %s", state)
		}
		if item.Change == "修改" && item.Before != nil {
			line("  - 修改前启动方式 %s，映像 %s", item.Before.startMode(), uitext.Literal(item.Before.Image))
		}
	}
	if shown < len(changes.Entries) {
		line("\n其余 %d 项见 [完整服务与驱动注册表](details.md#服务与驱动注册表)。", len(changes.Entries)-shown)
	}
}

func writeDirectorySummary(line func(string, ...any), groups []directoryDelta) {
	visible := min(5, len(groups))
	line("共 **%d 处**。下方列出变化较多的 **%d 处**。", len(groups), visible)
	line("")
	writeCount := func(index int, group directoryDelta) {
		if group.Added+group.Modified+group.Removed == 0 {
			line("- [%s](details.md#目录-%d) · 目录结构变化", uitext.Literal(group.Path), index+1)
			return
		}
		line("- [%s](details.md#目录-%d) · 新增 **%d**，修改 **%d**，删除 **%d**", uitext.Literal(group.Path), index+1, group.Added, group.Modified, group.Removed)
	}
	for i, group := range groups[:visible] {
		writeCount(i, group)
	}
	line("\n<details>")
	line("<summary>查看前 %d 处目录的文件示例</summary>\n", visible)
	for i, group := range groups[:visible] {
		line("- %s", uitext.Literal(group.Path))
		shown := min(3, len(group.Entries))
		for _, entry := range group.Entries[:shown] {
			relative, err := filepath.Rel(group.Path, entry.Path)
			if err != nil || relative == "." {
				relative = entry.Path
			}
			line("  - %s %s", entry.Kind, uitext.Literal(relative))
		}
		if extra := len(group.Entries) - shown; extra > 0 {
			line("  - 另有 %d 项，见 [该目录的完整变化](details.md#目录-%d)。", extra, i+1)
		}
	}
	line("\n</details>\n")
	if len(groups) > visible {
		line("<details>")
		line("<summary>查看其余 %d 处目录</summary>\n", len(groups)-visible)
		for i, group := range groups[visible:] {
			writeCount(visible+i, group)
		}
		line("\n</details>\n")
	}
	line("[查看完整目录与文件变更](details.md#目录与文件变更)")
}

func writeReport(dir string, findings Findings) error {
	findings.RiskSignals = inspectPersistence(findings)
	data, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "findings.json"), append(data, '\n'), 0600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "details.md"), []byte(renderReportDetails(findings)), 0600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "report.md"), []byte(renderReport(findings)), 0600)
}
