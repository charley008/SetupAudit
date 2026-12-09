package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const (
	firewallConfig    = "防火墙"
	certificateConfig = "证书信任"
	rebootConfig      = "重启待处理文件"
	overlayConfig     = "资源管理器图标扩展"
	proxyConfig       = "代理与网络区域"
	bootConfig        = "启动配置"
	sessionManagerKey = `SYSTEM\CurrentControlSet\Control\Session Manager`
	firewallLocalKey  = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy`
	firewallPolicyKey = `Software\Policies\Microsoft\WindowsFirewall`
)

var keyRegistryCategories = []string{
	firewallConfig, certificateConfig, bootConfig, proxyConfig, rebootConfig, overlayConfig,
}

type systemConfigChanges struct {
	Entries    []shellDelta `json:"entries,omitempty"`
	Unreadable []string     `json:"unreadable,omitempty"`
}

func captureSystemConfig() shellSnapshot {
	s := shellSnapshot{map[string]shellDefinition{}, map[string]bool{}}
	machine := shellHives[1]
	for _, path := range []string{firewallLocalKey, firewallPolicyKey} {
		readFirewall(&s, machine, path)
	}
	for _, hive := range shellHives {
		readTrustStores(&s, hive)
		readIconOverlays(&s, hive)
	}
	readRebootQueue(&s, machine)
	return s
}

func readFirewall(s *shellSnapshot, hive shellHive, base string) {
	path := base + `\FirewallRules`
	for _, id := range s.names(hive, path, true) {
		raw := s.value(hive, path, id, registry.WOW64_64KEY)
		if raw == "" {
			continue
		}
		name, fields := firewallFields(raw)
		if name == "" {
			name = id
		}
		fields["规则原文"] = raw
		s.record(hive, firewallConfig, path+`\`+id, name, fields)
	}
	for _, profile := range []string{"DomainProfile", "StandardProfile", "PublicProfile", "PrivateProfile"} {
		path := base + `\` + profile
		key, ok := s.open(hive, path, registry.WOW64_64KEY)
		if !ok {
			continue
		}
		for _, field := range []string{"EnableFirewall", "DefaultInboundAction", "DefaultOutboundAction"} {
			value, _, err := key.GetIntegerValue(field)
			if err == nil {
				display := strconv.FormatUint(value, 10)
				if field == "EnableFirewall" && value <= 1 {
					display = "关闭"
					if value == 1 {
						display = "开启"
					}
				}
				s.record(hive, firewallConfig, path+`\`+field, profile+" · "+field, map[string]string{"配置值": display})
			} else if !errors.Is(err, registry.ErrNotExist) {
				s.unreadable[strings.ToLower(hive.name+`\`+path+`\`+field)] = true
			}
		}
		key.Close()
	}
}

func firewallFields(raw string) (string, map[string]string) {
	labels := map[string]string{
		"action": "动作", "dir": "方向", "active": "已启用", "protocol": "协议",
		"profile": "网络配置", "app": "程序", "svc": "服务",
		"lport": "本地端口", "rport": "远端端口", "ra4": "远端 IPv4", "ra6": "远端 IPv6",
	}
	var name string
	fields := make(map[string]string)
	for _, token := range strings.Split(raw, "|") {
		key, value, ok := strings.Cut(token, "=")
		if !ok || value == "" {
			continue
		}
		key = strings.ToLower(key)
		if key == "name" {
			name = value
		}
		label := labels[key]
		if label == "" {
			continue
		}
		switch key + ":" + strings.ToLower(value) {
		case "action:allow":
			value = "允许"
		case "action:block":
			value = "阻止"
		case "dir:in":
			value = "入站"
		case "dir:out":
			value = "出站"
		case "protocol:6":
			value = "TCP"
		case "protocol:17":
			value = "UDP"
		case "profile:public":
			value = "公用网络"
		case "profile:private":
			value = "专用网络"
		case "profile:domain":
			value = "域网络"
		case "active:true":
			value = "是"
		case "active:false":
			value = "否"
		}
		if previous := fields[label]; previous != "" {
			value = previous + "、" + value
		}
		fields[label] = value
	}
	return name, fields
}

func readTrustStores(s *shellSnapshot, hive shellHive) {
	for _, base := range []string{`Software\Microsoft\SystemCertificates`, `Software\Policies\Microsoft\SystemCertificates`} {
		for _, store := range []string{"Root", "AuthRoot", "CA", "TrustedPublisher", "TrustedPeople", "Disallowed", "Trust"} {
			path := base + `\` + store + `\Certificates`
			for _, thumbprint := range s.names(hive, path, false) {
				entry := path + `\` + thumbprint
				key, ok := s.open(hive, entry, registry.WOW64_64KEY)
				if !ok {
					continue
				}
				fingerprint, err := certificateBlobDigest(key)
				key.Close()
				if err != nil {
					s.unreadable[strings.ToLower(hive.name+`\`+entry)] = true
					continue
				}
				s.record(hive, certificateConfig, entry, thumbprint, map[string]string{"证书库": store, "证书记录 SHA-256": fingerprint})
			}
		}
	}
}

func certificateBlobDigest(key registry.Key) (string, error) {
	n, typ, err := key.GetValue("Blob", nil)
	if !errors.Is(err, registry.ErrShortBuffer) && err != nil {
		return "", err
	}
	if typ != registry.BINARY || n == 0 || n > 1<<20 {
		return "", errors.New("unexpected certificate record format or size")
	}
	blob := make([]byte, n)
	size, _, err := key.GetValue("Blob", blob)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(blob[:size])
	return hex.EncodeToString(sum[:]), nil
}

func readRebootQueue(s *shellSnapshot, machine shellHive) {
	key, ok := s.open(machine, sessionManagerKey, registry.WOW64_64KEY)
	if !ok {
		return
	}
	defer key.Close()
	for _, name := range []string{"PendingFileRenameOperations", "PendingFileRenameOperations2"} {
		queue, _, err := key.GetStringsValue(name)
		path := sessionManagerKey + `\` + name
		if err != nil && !errors.Is(err, registry.ErrNotExist) {
			s.unreadable[strings.ToLower(machine.name+`\`+path)] = true
		}
		if err != nil || len(queue) == 0 {
			continue
		}
		fields := map[string]string{}
		for i := 0; i+1 < len(queue); i += 2 {
			if queue[i] == "" {
				continue
			}
			label := fmt.Sprintf("队列 %04d", i/2+1)
			if queue[i+1] == "" {
				fields[label] = "删除 " + queue[i]
			} else {
				fields[label] = queue[i] + " → " + queue[i+1]
			}
		}
		if len(fields) != 0 {
			s.record(machine, rebootConfig, path, name, fields)
		}
	}
}

func readIconOverlays(s *shellSnapshot, hive shellHive) {
	const base = `Software\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers`
	for _, name := range s.names(hive, base, false) {
		path := base + `\` + name
		clsid := s.value(hive, path, "", registry.WOW64_64KEY)
		fields := map[string]string{"CLSID": clsid}
		if strings.HasPrefix(clsid, "{") && strings.HasSuffix(clsid, "}") && !strings.ContainsAny(clsid, `\/`) {
			fields["64 位 DLL"] = s.classValue(`CLSID\`+clsid+`\InprocServer32`, registry.WOW64_64KEY)
		}
		s.record(hive, overlayConfig, path, strings.TrimSpace(name), fields)
	}
}

func keyRegistryCategory(path string) string {
	path = strings.ToLower(path)
	switch {
	case strings.Contains(path, `\firewallpolicy\`) || strings.Contains(path, `\policies\microsoft\windowsfirewall\`):
		return firewallConfig
	case strings.Contains(path, `\systemcertificates\`) && (strings.Contains(path, `\certificates\`) || strings.Contains(path, `\authroot\autoupdate\`)):
		return certificateConfig
	case strings.Contains(path, `\bcd00000000\`):
		return bootConfig
	case strings.Contains(path, `\internet settings\zonemap\`) || strings.HasSuffix(path, `\winhttpproxysettings`) || strings.HasSuffix(path, `\winhttpsettings`) ||
		(strings.Contains(path, `\internet settings\`) && (strings.HasSuffix(path, `\proxyenable`) ||
			strings.HasSuffix(path, `\proxyserver`) || strings.HasSuffix(path, `\proxyoverride`) || strings.HasSuffix(path, `\autoconfigurl`))):
		return proxyConfig
	case strings.Contains(path, `\session manager\pendingfilerenameoperations`):
		return rebootConfig
	case strings.Contains(path, `\shelliconoverlayidentifiers\`):
		return overlayConfig
	}
	return ""
}
