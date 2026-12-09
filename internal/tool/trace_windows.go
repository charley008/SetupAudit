package tool

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/csv"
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

	"setup-audit/internal/winutil"
)

//go:embed assets/SetupAudit.wprp
var traceProfile []byte

type TraceSelection struct {
	Installer string            `json:"installer"`
	Reports   string            `json:"reports"`
	PID       uint32            `json:"pid"`
	From      time.Time         `json:"from"`
	Until     time.Time         `json:"until"`
	Drives    map[string]string `json:"drives,omitempty"`
}

func SaveTraceSelection(dir string, selection TraceSelection) {
	if data, err := json.Marshal(selection); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "etw-selection.json"), data, 0600)
	}
}

type TraceFindings struct {
	Issue            string         `json:"issue,omitempty"`
	ETL              bool           `json:"etl_saved"`
	ETLBytes         int64          `json:"etl_bytes,omitempty"`
	ETLCompressed    bool           `json:"etl_compressed,omitempty"`
	Timeline         bool           `json:"timeline_saved"`
	Providers        map[string]int `json:"provider_counts,omitempty"`
	Counts           map[string]int `json:"related_counts,omitempty"`
	Examples         []traceEvent   `json:"examples,omitempty"`
	StagedPrograms   []traceEvent   `json:"staged_programs,omitempty"`
	BootTools        []traceEvent   `json:"boot_tool_starts,omitempty"`
	FileAssociations map[string]int `json:"file_association_removals,omitempty"`
	UnresolvedFiles  int            `json:"related_file_operations_without_path,omitempty"`
	RootFound        bool           `json:"installer_process_matched"`
}

func (f *TraceFindings) RegistryOperations() int {
	return f.Counts["RegistryCreateKey"] + f.Counts["RegistrySetValue"] +
		f.Counts["RegistryDeleteKey"] + f.Counts["RegistryDeleteValue"]
}

type TraceRecording struct {
	dir, instance string
	active        bool
}

func BeginTrace(dir string, finding *TraceFindings) *TraceRecording {
	if !windows.GetCurrentProcessToken().IsElevated() {
		finding.Issue = "WPR 需要管理员权限，本轮仅记录原生快照和采样。"
		return nil
	}
	profile := filepath.Join(dir, "SetupAudit.wprp")
	if err := os.WriteFile(profile, traceProfile, 0600); err != nil {
		finding.Issue = err.Error()
		return nil
	}
	instance := fmt.Sprintf("SetupAudit%x", rand.Text()[:12])
	r := &TraceRecording{dir: dir, instance: instance}
	if err := r.run("start", time.Minute, "-start", profile+"!SetupAudit", "-filemode", "-recordtempto", dir); err != nil {
		finding.Issue = err.Error()
		return nil
	}
	r.active = true
	return r
}

func (r *TraceRecording) run(step string, timeout time.Duration, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	args = append(args, "-instancename", r.instance)
	cmd := exec.CommandContext(ctx, winutil.SystemTool("wpr.exe"), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	output, err := cmd.CombinedOutput()
	if len(output) != 0 {
		_ = os.WriteFile(filepath.Join(r.dir, "wpr-"+step+".log"), output, 0600)
	}
	if err != nil {
		return fmt.Errorf("WPR %s 失败（实例 %s）：%w", step, r.instance, err)
	}
	return nil
}

func (r *TraceRecording) Cancel() {
	if r.active {
		_ = r.run("cancel", 30*time.Second, "-cancel")
		r.active = false
	}
}

func (r *TraceRecording) Stop(finding *TraceFindings) {
	target := filepath.Join(r.dir, "installation.etl")
	args := []string{"-stop", target, "-skipPdbGen"}
	compression := wprSupportsCompression()
	if compression {
		args = append(args, "-compress")
	}
	if err := r.run("stop", 5*time.Minute, args...); err != nil {
		finding.Issue = err.Error()
		r.Cancel()
		return
	}
	r.active = false
	if info, err := os.Stat(target); err == nil && info.Size() > 0 {
		finding.ETL = true
		finding.ETLBytes = info.Size()
		finding.ETLCompressed = compression
	} else {
		finding.Issue = "WPR 没有生成可读取的 ETL。"
	}
}

func wprSupportsCompression() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, winutil.SystemTool("wpr.exe"), "-help", "stop")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	output, err := cmd.CombinedOutput()
	// Console output can use UTF-16 when the native tool runs with redirected handles.
	return err == nil && bytes.Contains(bytes.ReplaceAll(output, []byte{0}, nil), []byte("-compress"))
}

func DecodeTraceFile(path, dir string, selection TraceSelection, finding *TraceFindings, progress func(int)) {
	output, err := os.Create(filepath.Join(dir, "etw-timeline.csv"))
	if err != nil {
		finding.Issue = err.Error()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	writer := csv.NewWriter(output)
	_, _ = output.WriteString("\ufeff")
	_ = writer.Write([]string{"TimeUTC", "Operation", "PID", "ParentPID", "Image", "Target", "RelatedPath", "Attribution", "Bytes"})
	skipped, err := streamNativeTrace(ctx, path, traceConsumer(writer, selection, finding), progress)
	writer.Flush()
	saveErr := errors.Join(writer.Error(), output.Close())
	finding.Timeline = saveErr == nil
	var issues []string
	if failure := errors.Join(err, saveErr); failure != nil {
		issues = append(issues, fmt.Sprintf("事件时间线不完整：%v", failure))
	}
	if skipped > 0 {
		issues = append(issues, fmt.Sprintf("%d 条事件无法解码", skipped))
	}
	if len(finding.Providers) == 0 {
		issues = append(issues, "ETL 未返回所需的 Windows 内核事件")
	}
	if !finding.RootFound {
		issues = append(issues, "未能在 ETW 中确认安装主进程")
	}
	finding.Issue = strings.Join(issues, "。")
}
