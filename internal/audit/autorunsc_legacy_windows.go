//go:build !setupaudit && !reviewsetup

package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	capture "setup-audit/internal/tool"
	"setup-audit/internal/winutil"
)

const legacyMetadataScript = `if ($env:SETUP_INSPECTOR_AUTORUNSC) { try {
    $tool = $env:SETUP_INSPECTOR_AUTORUNSC
    if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) { throw '未找到 Autorunsc64.exe' }
    $t = Get-AuthenticodeSignature -LiteralPath $tool
    if ($t.Status -ne 'Valid' -or $t.SignerCertificate.Subject -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)') { throw 'Autorunsc 未通过微软签名校验' }
    $report.Version = [string](Get-Item -LiteralPath $tool).VersionInfo.FileVersion
    $report.ToolSHA256 = [string](Get-FileHash -LiteralPath $tool -Algorithm SHA256).Hash
} catch {
    $report.ToolIssue = $_.Exception.Message
} }
`

func legacySnapshots(tool, runDir string, metadata auditMetadata, findings *Findings, processing map[string]time.Duration, progress func(string)) func() {
	var before []Entry
	if findings.AutorunscIssue == "" {
		begin := time.Now()
		progress("正在采集 Autorunsc 安装前快照")
		if _, scanErr := capture.ScanAutorunsc(tool, runDir, "before"); scanErr != nil {
			findings.AutorunscIssue = scanErr.Error()
		} else {
			var err error
			before, err = readSnapshot(runDir, "before")
			if err != nil {
				findings.AutorunscIssue = err.Error()
			}
		}
		processing["autorunsc"] += time.Since(begin)
	}

	return func() {
		if findings.AutorunscIssue == "" {
			begin := time.Now()
			progress("正在采集 Autorunsc 安装后快照")
			hash, hashErr := winutil.FileSHA256(tool)
			if hashErr != nil || !strings.EqualFold(hash, metadata.ToolSHA256) {
				findings.AutorunscIssue = "采集后快照前，Autorunsc 文件已改变或无法读取"
			} else if _, scanErr := capture.ScanAutorunsc(tool, runDir, "after"); scanErr != nil {
				findings.AutorunscIssue = scanErr.Error()
			} else if after, parseErr := readSnapshot(runDir, "after"); parseErr != nil {
				findings.AutorunscIssue = parseErr.Error()
			} else {
				findings.Diff = compare(before, after)
			}
			processing["autorunsc"] += time.Since(begin)
			findings.After = time.Now()
		}
	}
}

func readSnapshot(dir, name string) ([]Entry, error) {
	raw, err := os.ReadFile(filepath.Join(dir, name+".csv"))
	if err != nil {
		return nil, fmt.Errorf("无法读取 %s.csv：%w", name, err)
	}
	entries, err := parseSnapshot(raw)
	if err != nil {
		return nil, fmt.Errorf("%s.csv：%w", name, err)
	}
	return entries, nil
}
