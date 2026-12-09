package audit

import (
	capture "setup-audit/internal/tool"
	"strings"
	"testing"
)

func TestReportHighlightsFileAssociationAndBootTool(t *testing.T) {
	findings := capture.ProcmonFindings{FileAssociations: map[string]int{".xml": 1}, BootTools: []capture.ProcmonProcessEvent{{Path: "bcdedit.exe", Detail: "bcdedit.exe /enum"}}}
	findings.RegistryCSV = true
	report := renderReport(Findings{Methods: &CaptureMethods{Procmon: true}, Procmon: &findings})
	for _, want := range []string{"用户文件关联设置", ".xml", "启动配置工具", "bcdedit.exe /enum"} {
		if !strings.Contains(report, want) {
			t.Fatalf("report missing %q", want)
		}
	}
}
