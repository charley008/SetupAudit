//go:build !setupaudit && !reviewsetup

package tool

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

var snapshotArgs = []string{"-accepteula", "-nobanner", "-a", "*", "-c", "-h", "-s", "-m"}

func ScanAutorunsc(tool, dir, name string) (time.Time, error) {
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
