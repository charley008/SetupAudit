//go:build !setupaudit && !reviewsetup

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var snapshotArgs = []string{"-accepteula", "-nobanner", "-a", "*", "-c", "-h", "-s", "-m"}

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
		if _, scanErr := scan(tool, runDir, "before"); scanErr != nil {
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
			hash, hashErr := installerSHA256(tool)
			if hashErr != nil || !strings.EqualFold(hash, metadata.ToolSHA256) {
				findings.AutorunscIssue = "采集后快照前，Autorunsc 文件已改变或无法读取"
			} else if _, scanErr := scan(tool, runDir, "after"); scanErr != nil {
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

func scan(tool, dir, name string) (time.Time, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	csvPath := filepath.Join(dir, name+".csv")
	out, err := os.Create(csvPath)
	if err != nil {
		return time.Time{}, fmt.Errorf("无法创建 %s.csv：%w", name, err)
	}
	stderrPath := filepath.Join(dir, name+".stderr.txt")
	stderr, err := os.Create(stderrPath)
	if err != nil {
		out.Close()
		return time.Time{}, fmt.Errorf("无法创建 %s 的错误日志：%w", name, err)
	}
	cmd := exec.CommandContext(ctx, tool, snapshotArgs...)
	cmd.Dir = filepath.Dir(tool)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Stdout, cmd.Stderr = out, stderr
	runErr := cmd.Run()
	if err := errors.Join(runErr, out.Close(), stderr.Close(), ctx.Err()); err != nil {
		return time.Time{}, fmt.Errorf("Autorunsc 采集 %s 失败：%w", name, err)
	}
	if info, statErr := os.Stat(stderrPath); statErr == nil && info.Size() == 0 {
		_ = os.Remove(stderrPath)
	}
	return time.Now(), nil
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
