package audit

import (
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

type riskSignal struct {
	Level    string   `json:"level"`
	Kind     string   `json:"kind"`
	Change   string   `json:"change"`
	Name     string   `json:"name"`
	Location string   `json:"location"`
	Target   string   `json:"target,omitempty"`
	Signer   string   `json:"signer,omitempty"`
	Reasons  []string `json:"reasons,omitempty"`
}

type autostartClass struct {
	title     string
	sensitive bool
}

func classifyAutostart(entry Entry) autostartClass {
	key := strings.ToLower(strings.ReplaceAll(entry.Location, "/", "\\"))
	category := strings.ToLower(strings.TrimSpace(entry.Category))
	switch {
	case category == "drivers":
		return autostartClass{"驱动注册", true}
	case category == "boot execute":
		return autostartClass{"系统启动执行项", true}
	case category == "winlogon" || strings.Contains(key, "\\winlogon"):
		return autostartClass{"Winlogon 登录钩子", true}
	case category == "lsa providers":
		return autostartClass{"LSA 认证扩展", true}
	case category == "image hijacks" || strings.Contains(key, "\\image file execution options\\"):
		return autostartClass{"程序执行重定向", true}
	case category == "wmi" || category == "wmi entries" || category == "wmi subscriptions" || strings.Contains(key, "root\\subscription"):
		return autostartClass{"WMI 事件订阅", true}
	case category == "appinit" || category == "known dlls" || strings.Contains(key, "\\appinit_dlls"):
		return autostartClass{"系统组件加载配置", true}
	case category == "services":
		return autostartClass{"Windows 服务", false}
	case category == "scheduled tasks":
		return autostartClass{"计划任务", false}
	case startupPath(key):
		return autostartClass{"启动文件夹", false}
	case category == "logon" && (strings.HasSuffix(key, "\\run") || strings.HasSuffix(key, "\\runonce") || strings.Contains(key, "\\policies\\explorer\\run")):
		return autostartClass{"Run / RunOnce 自启动", false}
	case category == "explorer":
		return autostartClass{"Explorer / Shell 扩展", false}
	case category == "logon":
		return autostartClass{"登录自启动", false}
	default:
		return autostartClass{"其他 Autorunsc 持久化项", false}
	}
}

func startupPath(path string) bool {
	lower := strings.ToLower(strings.ReplaceAll(path, "/", "\\"))
	return strings.Contains(lower, "\\start menu\\programs\\startup\\") ||
		strings.HasSuffix(lower, "\\start menu\\programs\\startup")
}

func normalizeTarget(path string) string {
	path = strings.Trim(strings.TrimSpace(path), "\"")
	if path == "" {
		return ""
	}
	return strings.ToLower(filepath.Clean(path))
}

func userWritableTarget(target string) bool {
	return strings.Contains(target, "\\appdata\\") ||
		strings.Contains(target, "\\downloads\\") ||
		strings.Contains(target, "\\users\\public\\") ||
		strings.HasPrefix(target, "%localappdata%\\") || strings.HasPrefix(target, "%appdata%\\") ||
		strings.HasPrefix(target, "%temp%\\") || strings.HasPrefix(target, "%tmp%\\")
}

func transientTarget(target string) bool {
	return strings.Contains(target, "\\appdata\\local\\temp\\") ||
		strings.Contains(target, "\\windows\\temp\\") || strings.HasPrefix(target, "%windir%\\temp\\") ||
		strings.Contains(target, "\\downloads\\") || strings.HasPrefix(target, "%temp%\\") ||
		strings.HasPrefix(target, "%tmp%\\")
}

func disabledEntry(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "disabled", "false", "no", "0":
		return true
	default:
		return false
	}
}

func inspectPersistence(f Findings) []riskSignal {
	written := make(map[string]string)
	for _, group := range f.Files.Groups {
		for _, file := range group.Entries {
			if !file.Directory && (file.Kind == "新增" || file.Kind == "修改") {
				written[normalizeTarget(file.Path)] = file.Kind
			}
		}
	}
	signals := []riskSignal{}
	read := func(after Entry, before *Entry) {
		class := classifyAutostart(after)
		target := normalizeTarget(after.Image)
		row := riskSignal{
			Level: "IMPORTANT", Kind: class.title, Change: "新增", Name: after.Name,
			Location: after.Location, Target: after.Image, Signer: after.Signer,
		}
		if before != nil {
			row.Change = "修改"
			if normalizeTarget(before.Image) != "" && target != "" && normalizeTarget(before.Image) != target {
				row.Reasons = append(row.Reasons, "现有条目的映像路径被替换")
				if userWritableTarget(target) && !userWritableTarget(normalizeTarget(before.Image)) {
					row.Level = "WARNING"
					row.Reasons = append(row.Reasons, "新目标从一般位置移到用户可写位置")
				}
			}
			if disabledEntry(before.Enabled) && !disabledEntry(after.Enabled) && strings.TrimSpace(after.Enabled) != "" {
				row.Reasons = append(row.Reasons, "原先禁用的条目现在显示为启用")
			}
		}
		if action, ok := written[target]; ok {
			row.Reasons = append(row.Reasons, "同一次快照观察到目标文件"+action)
		}
		if class.sensitive {
			row.Level = "WARNING"
			row.Reasons = append(row.Reasons, "属于需要核对的系统执行位置")
		}
		if transientTarget(target) {
			row.Level = "WARNING"
			row.Reasons = append(row.Reasons, "自动执行目标位于临时目录或下载目录")
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(after.Signer)), "(not verified)") {
			row.Reasons = append(row.Reasons, "Autorunsc 未验证目标文件签名")
			if _, changed := written[target]; changed && userWritableTarget(target) {
				row.Level = "WARNING"
			}
		}
		if disabledEntry(after.Enabled) {
			row.Level = "IMPORTANT"
			row.Reasons = append(row.Reasons, "采集记录显示该条目处于禁用状态")
		}
		signals = append(signals, row)
	}
	for _, entry := range f.Added {
		read(entry, nil)
	}
	for _, entry := range f.Modified {
		read(entry.After, &entry.Before)
	}
	for _, shortcut := range f.Files.Shortcuts {
		if (shortcut.Kind != "新增" && shortcut.Kind != "修改") || !startupPath(shortcut.Path) {
			continue
		}
		if slices.ContainsFunc(signals, func(row riskSignal) bool { return normalizeTarget(row.Target) == normalizeTarget(shortcut.Path) }) {
			continue
		}
		signals = append(signals, riskSignal{
			Level: "IMPORTANT", Kind: "启动文件夹快捷方式", Change: shortcut.Kind, Name: filepath.Base(shortcut.Path), Location: shortcut.Path,
			Reasons: []string{"文件快照观察到启动文件夹中的快捷方式变化，快捷方式目标尚未解析"},
		})
	}
	sort.SliceStable(signals, func(i, j int) bool {
		if signals[i].Level != signals[j].Level {
			return signals[i].Level == "WARNING"
		}
		return signals[i].Location < signals[j].Location
	})
	return signals
}
