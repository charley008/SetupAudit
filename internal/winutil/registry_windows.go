package winutil

import "strings"

const (
	FirewallConfig    = "防火墙"
	CertificateConfig = "证书信任"
	RebootConfig      = "重启待处理文件"
	OverlayConfig     = "资源管理器图标扩展"
	ProxyConfig       = "代理与网络区域"
	BootConfig        = "启动配置"
)

func RegistryCategory(path string) string {
	path = strings.ToLower(path)
	switch {
	case strings.Contains(path, `\firewallpolicy\`) || strings.Contains(path, `\policies\microsoft\windowsfirewall\`):
		return FirewallConfig
	case strings.Contains(path, `\systemcertificates\`) && (strings.Contains(path, `\certificates\`) || strings.Contains(path, `\authroot\autoupdate\`)):
		return CertificateConfig
	case strings.Contains(path, `\bcd00000000\`):
		return BootConfig
	case strings.Contains(path, `\internet settings\zonemap\`) || strings.HasSuffix(path, `\winhttpproxysettings`) || strings.HasSuffix(path, `\winhttpsettings`) ||
		(strings.Contains(path, `\internet settings\`) && (strings.HasSuffix(path, `\proxyenable`) ||
			strings.HasSuffix(path, `\proxyserver`) || strings.HasSuffix(path, `\proxyoverride`) || strings.HasSuffix(path, `\autoconfigurl`))):
		return ProxyConfig
	case strings.Contains(path, `\session manager\pendingfilerenameoperations`):
		return RebootConfig
	case strings.Contains(path, `\shelliconoverlayidentifiers\`):
		return OverlayConfig
	}
	return ""
}
