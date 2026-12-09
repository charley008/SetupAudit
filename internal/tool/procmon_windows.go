package tool

import (
	"bufio"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"setup-audit/internal/winutil"
)

type ProcmonFindings struct {
	Filtered         bool                            `json:"capture_filter_enabled,omitempty"`
	Issue            string                          `json:"issue,omitempty"`
	PML              bool                            `json:"pml_saved"`
	RegistryCSV      bool                            `json:"registry_csv_saved"`
	Related          int                             `json:"related_registry_operations"`
	Unattributed     int                             `json:"unattributed_registry_operations"`
	RootUnidentified bool                            `json:"installer_process_unidentified,omitempty"`
	Examples         []ProcmonRegistryEvent          `json:"examples,omitempty"`
	FileAssociations map[string]int                  `json:"file_association_removals,omitempty"`
	BootTools        []ProcmonProcessEvent           `json:"boot_tool_starts,omitempty"`
	DirectChildren   []ProcmonProcessEvent           `json:"installer_children,omitempty"`
	RegistryFocus    map[string]ProcmonRegistryFocus `json:"key_registry_activity,omitempty"`
}

type ProcmonRegistryFocus struct {
	Related      int                   `json:"related"`
	Unattributed int                   `json:"unattributed"`
	Examples     []ProcmonFocusExample `json:"examples,omitempty"`
}

type ProcmonFocusExample struct {
	ProcmonRegistryEvent
	Attribution string `json:"attribution"`
	Related     bool   `json:"installation_related"`
}

type ProcmonRegistryEvent struct {
	Time, Process, PID, Operation, Path, Detail string
}

type ProcmonProcessEvent struct {
	Parent string `json:"parent_image"`
	PID    uint32 `json:"pid"`
	Path   string `json:"path"`
	Detail string `json:"detail,omitempty"`
}

type ProcmonRecording struct {
	tool, dir string
	pid       uint32
	done      chan error
	active    bool
	lock      windows.Handle
}

func procmonProcesses() []uint32 {
	var pids []uint32
	for pid, process := range winutil.RunningProcesses() {
		switch strings.ToLower(windows.UTF16ToString(process.ExeFile[:])) {
		case "procmon.exe", "procmon64.exe", "procmon64a.exe":
			pids = append(pids, pid)
		}
	}
	return pids
}

func StartProcmon(tool, dir, digest string, legacyAutorunsc bool) (*ProcmonRecording, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil, errors.New("Procmon 采集需要管理员权限")
	}
	if hash, err := winutil.FileSHA256(tool); err != nil || digest == "" || !strings.EqualFold(hash, digest) {
		return nil, errors.New("Procmon 文件无法读取或与签名校验时不一致")
	}
	mutexName, _ := windows.UTF16PtrFromString("Local\\reviewsetup-procmon")
	mutex, err := windows.CreateMutex(nil, false, mutexName)
	if err == windows.ERROR_ALREADY_EXISTS {
		windows.CloseHandle(mutex)
		return nil, errors.New("另一轮 SetupAudit 正在使用 Procmon")
	}
	if err != nil {
		return nil, err
	}
	recording := &ProcmonRecording{tool: tool, dir: dir, lock: mutex, done: make(chan error, 1)}
	if len(procmonProcesses()) != 0 {
		recording.Release()
		return nil, errors.New("已有 Procmon 实例正在运行，已跳过本轮 Procmon 采集")
	}
	profile := filepath.Join(dir, "procmon-capture.pmc")
	if err := os.WriteFile(profile, procmonCaptureProfile(dir, legacyAutorunsc), 0600); err != nil {
		recording.Release()
		return nil, fmt.Errorf("保存 Procmon 录制过滤规则：%w", err)
	}
	cmd := exec.Command(tool, "/AcceptEula", "/Quiet", "/Minimized", "/LoadConfig", profile, "/BackingFile", recording.pmlPath())
	cmd.Dir = filepath.Dir(tool)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		recording.Release()
		return nil, err
	}
	recording.pid = uint32(cmd.Process.Pid)
	recording.active = true
	go func() { recording.done <- cmd.Wait() }()
	timeout := time.NewTimer(20 * time.Second)
	defer timeout.Stop()
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-recording.done:
			recording.active = false
			recording.Release()
			return nil, errors.New("Procmon 在采集就绪前退出")
		case <-timeout.C:
			err := recording.Stop()
			recording.Release()
			return nil, errors.Join(errors.New("等待 Procmon 创建跟踪文件超时"), err)
		case <-tick.C:
			if recording.Saved() {
				return recording, nil
			}
		}
	}
}

func (r *ProcmonRecording) Release() {
	if r.lock != 0 {
		windows.CloseHandle(r.lock)
		r.lock = 0
	}
}

func (r *ProcmonRecording) pmlPath() string {
	return filepath.Join(r.dir, "procmon.pml")
}

func (r *ProcmonRecording) Saved() bool {
	info, err := os.Stat(r.pmlPath())
	return err == nil && info.Size() > 0
}

func (r *ProcmonRecording) Stop() error {
	if !r.active {
		return nil
	}
	r.active = false
	select {
	case err := <-r.done:
		return fmt.Errorf("Procmon 在确认安装结束前退出（%v）", err)
	default:
	}
	pids := procmonProcesses()
	if len(pids) != 1 || pids[0] != r.pid {
		return errors.New("无法确认当前 Procmon 实例仅属于本轮审计，未发送全局退出命令")
	}
	if err := r.command(30*time.Second, "/Terminate", "/Quiet"); err != nil {
		return fmt.Errorf("停止 Procmon：%w", err)
	}
	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	select {
	case err := <-r.done:
		// Procmon may exit with code 1 after a successful /Terminate.
		// The export stage validates that its backing file can be opened.
		if r.Saved() {
			return nil
		}
		if err == nil {
			return errors.New("Procmon 停止后没有生成可读取的 PML")
		}
		return err
	case <-timer.C:
		return errors.New("等待 Procmon 保存跟踪文件超时")
	}
}

func (r *ProcmonRecording) command(timeout time.Duration, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.tool, args...)
	cmd.Dir = filepath.Dir(r.tool)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return errors.Join(cmd.Run(), ctx.Err())
}

func (r *ProcmonRecording) Export(root uint32, installer string, from, until time.Time, finding *ProcmonFindings) {
	if len(procmonProcesses()) != 0 {
		finding.Issue = "已有 Procmon 实例正在运行，保留 PML 供手动打开"
		return
	}
	rawPath := filepath.Join(r.dir, "procmon-export.tmp.csv")
	if err := r.command(5*time.Minute, "/Quiet", "/Minimized", "/NoFilter", "/OpenLog", r.pmlPath(), "/SaveAs", rawPath); err != nil {
		finding.Issue = "Procmon CSV 导出失败：" + err.Error()
		return
	}
	raw, err := os.Open(rawPath)
	if err != nil {
		finding.Issue = err.Error()
		return
	}
	out, err := os.Create(filepath.Join(r.dir, "procmon-registry.csv"))
	if err != nil {
		raw.Close()
		finding.Issue = err.Error()
		return
	}
	_, _ = out.WriteString("\ufeff")
	writer := csv.NewWriter(out)
	err = filterProcmonRegistry(raw, writer, root, from, until, finding, installer)
	writer.Flush()
	if err = errors.Join(err, writer.Error(), out.Close(), raw.Close()); err != nil {
		finding.Issue = "Procmon 注册表整理不完整：" + err.Error()
		return
	}
	_ = os.Remove(rawPath)
	finding.RegistryCSV = true
}

func filterProcmonRegistry(input io.Reader, output *csv.Writer, root uint32, from, until time.Time, finding *ProcmonFindings, installer string) error {
	stream := bufio.NewReader(input)
	if head, _ := stream.Peek(3); string(head) == "\ufeff" {
		_, _ = stream.Discard(3)
	}
	reader := csv.NewReader(stream)
	reader.ReuseRecord = true
	header, err := reader.Read()
	if err != nil {
		return err
	}
	fields := []string{"Time of Day", "Process Name", "PID", "Operation", "Path", "Result", "Detail"}
	index := make(map[string]int, len(header))
	for i, name := range header {
		index[name] = i
	}
	for _, name := range fields {
		if _, ok := index[name]; !ok {
			return fmt.Errorf("Procmon CSV 缺少 %s 列", name)
		}
	}
	if err := output.Write(append(fields, "Attribution")); err != nil {
		return err
	}
	const tree = "安装进程树"
	const stagedImage = "执行了安装相关进程写入的文件"
	family := make(map[uint32]string)
	if root != 0 {
		family[root] = tree
	}
	staged := make(map[string]bool)
	selected := procmonImagePath(installer)
	finding.RootUnidentified = root == 0
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		value := func(name string) string { return row[index[name]] }
		operation, result := value("Operation"), value("Result")
		fileChange := operation == "WriteFile" || operation == "WriteFile2" || strings.HasPrefix(operation, "SetRenameInformation") || strings.HasPrefix(operation, "SetDispositionInformation")
		if !fileChange && operation != "Process Create" && operation != "Process Start" && operation != "Process Exit" && !slices.Contains(procmonRegistryMutations, operation) {
			continue
		}
		if !procmonTimeInRange(value("Time of Day"), from, until) {
			continue
		}
		pid := traceNumber(value("PID"))
		if fileChange {
			if result == "SUCCESS" {
				trackProcmonImage(staged, family[pid] != "", operation, value("Path"), value("Detail"))
			}
			continue
		}
		switch operation {
		case "Process Create":
			detail, path := value("Detail"), value("Path")
			child := procmonDetailPID(detail, "PID: ")
			if result != "SUCCESS" {
				continue
			}
			image := procmonImagePath(path)
			if selected != "" && child != 0 && image == selected {
				if root == 0 {
					root = child
				}
				family[child] = tree
				finding.RootUnidentified = false
			} else if child != 0 && staged[image] && strings.HasSuffix(image, ".exe") {
				family[child] = stagedImage
			}
			if basis := family[pid]; basis != "" {
				if child != 0 {
					family[child] = basis
				}
				if path != "" && pid == root && len(finding.DirectChildren) < 8 {
					finding.DirectChildren = append(finding.DirectChildren, ProcmonProcessEvent{Parent: value("Process Name"), PID: child, Path: path})
				}
				if strings.EqualFold(filepath.Base(path), "bcdedit.exe") && len(finding.BootTools) < 8 {
					finding.BootTools = append(finding.BootTools, ProcmonProcessEvent{Parent: value("Process Name"), PID: child, Path: path, Detail: detail})
				}
			}
			continue
		case "Process Start":
			image := procmonImagePath(value("Path"))
			if selected != "" && pid != 0 && image == selected {
				if root == 0 {
					root = pid
				}
				family[pid] = tree
				finding.RootUnidentified = false
			} else if parent := procmonDetailPID(value("Detail"), "Parent PID: "); parent != 0 && family[parent] != "" {
				family[pid] = family[parent]
			} else if pid != 0 && staged[image] && strings.HasSuffix(image, ".exe") {
				family[pid] = stagedImage
			}
			continue
		case "Process Exit":
			delete(family, pid)
			continue
		}
		if result != "SUCCESS" {
			continue
		}
		if operation == "RegCreateKey" && strings.Contains(value("Detail"), "REG_OPENED_EXISTING_KEY") {
			continue
		}
		basis := "同期变更，归属未确认"
		related := family[pid] != ""
		if source := family[pid]; source != "" {
			basis = source
			finding.Related++
			if operation == "RegDeleteKey" || operation == "RegDeleteValue" {
				recordAssociationRemoval(&finding.FileAssociations, value("Path"))
			}
			if len(finding.Examples) < 16 {
				finding.Examples = append(finding.Examples, ProcmonRegistryEvent{value("Time of Day"), value("Process Name"), value("PID"), operation, value("Path"), value("Detail")})
			}
		} else {
			finding.Unattributed++
		}
		path := value("Path")
		if category := winutil.RegistryCategory(path); category != "" {
			event := ProcmonRegistryEvent{value("Time of Day"), value("Process Name"), value("PID"), operation, path, value("Detail")}
			finding.RecordRegistryFocus(category, event, basis, related)
		}
		record := make([]string, 0, 8)
		for _, name := range fields {
			record = append(record, csvText(value(name)))
		}
		if err := output.Write(append(record, basis)); err != nil {
			return err
		}
	}
}

func (f *ProcmonFindings) RecordRegistryFocus(category string, event ProcmonRegistryEvent, basis string, related bool) {
	if f.RegistryFocus == nil {
		f.RegistryFocus = make(map[string]ProcmonRegistryFocus)
	}
	group := f.RegistryFocus[category]
	if related {
		group.Related++
	} else {
		group.Unattributed++
	}
	// These categories can carry certificate binary or credentials in URL parameters.
	if category == winutil.CertificateConfig || category == winutil.ProxyConfig {
		event.Detail = ""
	}
	example := ProcmonFocusExample{ProcmonRegistryEvent: event, Attribution: basis, Related: related}
	index := slices.IndexFunc(group.Examples, func(previous ProcmonFocusExample) bool {
		return previous.Attribution == basis && previous.Operation == event.Operation && strings.EqualFold(previous.Path, event.Path)
	})
	if index >= 0 {
		group.Examples[index] = example
	} else {
		count := 0
		for _, previous := range group.Examples {
			if previous.Related == related {
				count++
			}
		}
		if count < 3 {
			group.Examples = append(group.Examples, example)
		}
	}
	f.RegistryFocus[category] = group
}

func procmonImagePath(path string) string {
	path = strings.TrimPrefix(strings.TrimPrefix(path, `\\?\`), `\??\`)
	if !filepath.IsAbs(path) {
		return ""
	}
	return strings.ToLower(filepath.Clean(path))
}

func trackProcmonImage(staged map[string]bool, related bool, operation, path, detail string) {
	image := procmonImagePath(path)
	switch {
	case operation == "WriteFile" || operation == "WriteFile2":
		if !related {
			delete(staged, image)
		} else if slices.Contains([]string{".exe", ".p2p", ".tmp", ".part", ".download"}, filepath.Ext(image)) && len(staged) < 4096 {
			staged[image] = true
		}
	case strings.HasPrefix(operation, "SetRenameInformation"):
		_, target, _ := strings.Cut(detail, "FileName: ")
		next := procmonImagePath(target)
		if next != "" {
			if staged[image] {
				staged[next] = true
			} else {
				delete(staged, next)
			}
		}
		delete(staged, image)
	case strings.HasPrefix(operation, "SetDispositionInformation"):
		if strings.Contains(detail, "Delete: True") {
			delete(staged, image)
		}
	}
}

func procmonDetailPID(detail, marker string) uint32 {
	_, field, found := strings.Cut(detail, marker)
	if !found {
		return 0
	}
	field, _, _ = strings.Cut(field, ",")
	pid, _ := strconv.ParseUint(strings.TrimSpace(field), 10, 32)
	return uint32(pid)
}

func procmonTimeInRange(value string, from, until time.Time) bool {
	for _, layout := range []string{"15:04:05", "3:04:05 PM"} {
		clock, err := time.Parse(layout, strings.TrimSpace(value))
		if err == nil {
			at := time.Date(from.Year(), from.Month(), from.Day(), clock.Hour(), clock.Minute(), clock.Second(), clock.Nanosecond(), from.Location())
			if at.Before(from) && until.Day() != from.Day() {
				at = at.AddDate(0, 0, 1)
			}
			return !at.Before(from) && !at.After(until)
		}
	}
	return false
}
