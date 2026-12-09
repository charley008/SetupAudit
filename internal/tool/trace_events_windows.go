package tool

import (
	"encoding/csv"
	"encoding/hex"
	"math/bits"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

type traceEvent struct {
	At      time.Time `json:"time"`
	Kind    string    `json:"operation"`
	PID     uint32    `json:"pid"`
	Parent  uint32    `json:"parent_pid,omitempty"`
	Image   string    `json:"image,omitempty"`
	Target  string    `json:"target"`
	Related string    `json:"related_path,omitempty"`
	Basis   string    `json:"attribution,omitempty"`
	Bytes   string    `json:"bytes,omitempty"`
}

type traceProcess struct {
	image, basis, sequence string
}

type traceIndex struct {
	installer, reports    string
	matchName             bool
	root                  uint32
	rootMatched           bool
	dos                   map[string]string
	processes             map[uint32]traceProcess
	objects, keys, staged map[string]string
	registryKeys          map[string]string
	pending               map[string]traceEvent
}

func traceConsumer(output *csv.Writer, selection TraceSelection, finding *TraceFindings) func(string, int, time.Time, uint32, map[string]string) error {
	finding.Counts = make(map[string]int)
	finding.Providers = make(map[string]int)
	installer := selection.Installer
	index := traceIndex{
		installer: strings.ToLower(installer), reports: strings.ToLower(filepath.Clean(selection.Reports)) + "\\",
		matchName: installer != "" && filepath.Base(installer) == installer,
		root:      selection.PID, dos: selection.Drives, processes: make(map[uint32]traceProcess),
		objects: make(map[string]string), keys: make(map[string]string), staged: make(map[string]string),
		registryKeys: make(map[string]string),
		pending:      make(map[string]traceEvent),
	}
	sampled := make(map[string]int)
	seenExamples := make(map[string]bool)
	return func(provider string, id int, at time.Time, pid uint32, data map[string]string) error {
		finding.Providers[provider]++
		if !selection.Until.IsZero() && at.After(selection.Until) {
			return nil
		}
		event := index.event(provider, id, at, pid, data)
		if event.Kind == "" || event.At.Before(selection.From) || event.Target == "" || strings.HasPrefix(strings.ToLower(event.Target), index.reports) {
			if event.Kind != "" && event.Basis != "" && event.Target == "" {
				finding.UnresolvedFiles++
			}
			return nil
		}
		if event.Basis == "所选安装包" || event.Basis == "安装包文件名匹配" {
			finding.RootFound = true
		}
		if event.Basis == "" {
			return nil
		}
		finding.Counts[event.Kind]++
		if event.Kind == "ProcessStart" && event.Related != "" && !strings.EqualFold(event.Target, event.Related) && len(finding.StagedPrograms) < 8 {
			finding.StagedPrograms = append(finding.StagedPrograms, event)
		}
		if event.Kind == "ProcessStart" && strings.EqualFold(filepath.Base(event.Target), "bcdedit.exe") && len(finding.BootTools) < 8 {
			finding.BootTools = append(finding.BootTools, event)
		}
		if event.Kind == "RegistryDeleteKey" || event.Kind == "RegistryDeleteValue" {
			recordAssociationRemoval(&finding.FileAssociations, event.Target)
		}
		if err := output.Write([]string{event.At.UTC().Format(time.RFC3339Nano), event.Kind, strconv.FormatUint(uint64(event.PID), 10), strconv.FormatUint(uint64(event.Parent), 10), csvText(event.Image), csvText(event.Target), csvText(event.Related), event.Basis, event.Bytes}); err != nil {
			return err
		}
		key := event.Kind + "\x00" + strings.ToLower(event.Target)
		if sampled[event.Kind] < 8 && !seenExamples[key] {
			seenExamples[key] = true
			sampled[event.Kind]++
			finding.Examples = append(finding.Examples, event)
		}
		return nil
	}
}

func csvText(value string) string {
	first := strings.TrimLeft(value, " \t\r\n")
	if first != "" && strings.ContainsRune("=+-@", rune(first[0])) {
		return "'" + value
	}
	return value
}

func (i *traceIndex) event(provider string, id int, at time.Time, pid uint32, d map[string]string) traceEvent {
	process := i.processes[pid]
	e := traceEvent{At: at, PID: pid, Image: process.image, Basis: process.basis}
	switch provider {
	case "Process":
		e.PID = traceNumber(d["ProcessID"])
		if id == 2 {
			previous := i.processes[e.PID]
			if d["ProcessSequenceNumber"] == "" || previous.sequence == d["ProcessSequenceNumber"] {
				delete(i.processes, e.PID)
			}
			return traceEvent{}
		}
		if id != 1 || e.PID == 0 {
			return traceEvent{}
		}
		e.Parent, e.Image = traceNumber(d["ParentProcessID"]), i.path(d["ImageName"])
		e.Kind, e.Target, e.Basis = "ProcessStart", e.Image, ""
		parent := i.processes[e.Parent]
		key := strings.ToLower(e.Image)
		selected := key == i.installer || (i.matchName && filepath.Base(key) == i.installer)
		switch {
		case !i.rootMatched && ((i.root != 0 && e.PID == i.root) || (i.root == 0 && i.installer != "" && selected)):
			e.Basis = "所选安装包"
			if i.root == 0 && i.matchName {
				e.Basis = "安装包文件名匹配"
			}
			i.rootMatched = true
		case i.staged[key] != "":
			e.Basis, e.Related = "执行了关联进程写入的文件", i.staged[key]
		case parent.basis != "" && (d["ParentProcessSequenceNumber"] == "" || parent.sequence == d["ParentProcessSequenceNumber"]):
			e.Basis = "安装进程树"
		}
		i.processes[e.PID] = traceProcess{e.Image, e.Basis, d["ProcessSequenceNumber"]}
	case "File":
		return i.fileEvent(e, id, d)
	case "Registry":
		if d["Status"] != "0" && d["Status"] != "0x0" {
			return traceEvent{}
		}
		key := d["KeyObject"]
		e.Target = d["KeyName"]
		if e.Target == "" {
			e.Target = i.registryKeys[key]
		}
		switch id {
		case 1, 2:
			base, name := d["BaseName"], d["RelativeName"]
			if base == "" {
				base = i.registryKeys[d["BaseObject"]]
			}
			if strings.HasPrefix(name, "\\") {
				base = ""
			}
			e.Target = joinRegistryName(base, name)
			if e.Target != "" && key != "" && key != "0x0" {
				i.registryKeys[key] = e.Target
			}
			if id == 2 || d["Disposition"] != "1" {
				return traceEvent{}
			}
			e.Kind = "RegistryCreateKey"
		case 3:
			e.Kind = "RegistryDeleteKey"
		case 5:
			e.Kind, e.Related = "RegistrySetValue", d["ValueName"]
		case 6:
			e.Kind, e.Related = "RegistryDeleteValue", d["ValueName"]
		case 13:
			delete(i.registryKeys, key)
		}
		if e.Kind != "" && e.Target == "" && e.Basis != "" {
			e.Target = "注册表键路径未解析（" + key + "）"
		}
		lower := strings.ToLower(e.Target)
		if e.Basis == "" && (strings.Contains(lower, "\\services\\") || strings.Contains(lower, "\\schedule\\taskcache\\")) {
			e.Basis = "系统配置同期变更，归属未确认"
		}
	case "Network":
		address, port := d["daddr"], d["dport"]
		switch id {
		case 12, 16, 28, 32:
			e.Kind = "TCPConnect"
		case 42, 58:
			e.Kind = "UDPSend"
		case 11, 27:
			// Kernel-Network reports the peer in daddr/dport for TCP receive too.
			e.Kind = "TCPReceive"
		}
		if address, port := traceEndpoint(address, port); address != "" {
			e.Target = net.JoinHostPort(address, port)
		}
		e.PID, e.Bytes = traceNumber(d["PID"]), d["size"]
		process := i.processes[e.PID]
		e.Image, e.Basis = process.image, process.basis
	}
	return e
}

func joinRegistryName(base, name string) string {
	if base == "" || name == "" {
		return base + name
	}
	return strings.TrimRight(base, "\\") + "\\" + strings.TrimLeft(name, "\\")
}

func (i *traceIndex) fileEvent(e traceEvent, id int, d map[string]string) traceEvent {
	object, key, irp := d["FileObject"], d["FileKey"], d["Irp"]
	path := i.path(d["FileName"])
	e.Target = i.objects[object]
	if e.Target == "" {
		e.Target = i.keys[key]
	}
	switch id {
	case 10:
		i.keys[key] = path
	case 11:
		delete(i.keys, key)
	case 12:
		i.objects[object] = path
		lower := strings.ToLower(path)
		if strings.HasSuffix(lower, ".msi") && strings.EqualFold(filepath.Base(e.Image), "msiexec.exe") &&
			(i.staged[lower] != "" || lower == i.installer) {
			e.Kind, e.Target, e.Related = "MSIPackageOpen", path, i.staged[lower]
			if e.Basis == "" {
				e.Basis = "Windows Installer 打开了关联包，后续操作归属未确认"
			}
		}
	case 14:
		delete(i.objects, object)
	case 16:
		e.Kind, e.Bytes = "FileWrite", d["IOSize"]
	case 26:
		e.Kind, e.Target = "FileDelete", i.path(d["FilePath"])
	case 27:
		e.Kind, e.Target, e.Related = "FileRename", i.path(d["FilePath"]), e.Target
	case 30:
		e.Kind, e.Target = "FileCreate", path
		// CreateNewFile is emitted after the successful create completion.
		i.recordTraceWrite(e)
		return e
	case 24:
		e = i.pending[irp]
		delete(i.pending, irp)
		if code, err := strconv.ParseUint(d["Status"], 0, 32); err != nil || code >= 0x80000000 || code == 0x103 {
			return traceEvent{}
		}
		name := strings.ToLower(e.Target)
		switch e.Kind {
		case "FileWrite":
			i.recordTraceWrite(e)
		case "FileRename":
			old := strings.ToLower(e.Related)
			if name != "" && i.staged[old] != "" {
				i.staged[name] = i.staged[old]
			} else {
				delete(i.staged, name)
			}
			delete(i.staged, old)
		case "FileDelete":
			delete(i.staged, name)
		}
		return e
	}
	if e.Kind != "" && irp != "" && irp != "0x0" {
		i.pending[irp] = e
	}
	return traceEvent{}
}

func (i *traceIndex) recordTraceWrite(e traceEvent) {
	name := strings.ToLower(e.Target)
	if name != "" && e.Basis != "" && !strings.HasPrefix(name, i.reports) {
		i.staged[name] = e.Target
	} else if e.Basis == "" {
		delete(i.staged, name)
	}
}

func traceNumber(value string) uint32 {
	n, _ := strconv.ParseUint(value, 0, 32)
	return uint32(n)
}

func traceEndpoint(address, port string) (string, string) {
	number, err := strconv.ParseUint(port, 0, 16)
	if err != nil {
		return "", ""
	}
	ip := net.ParseIP(address)
	if ip == nil {
		if raw, err := hex.DecodeString(address); err == nil && len(raw) == net.IPv6len {
			ip = net.IP(raw)
		} else if n, err := strconv.ParseUint(address, 0, 32); err == nil {
			ip = net.IPv4(byte(n), byte(n>>8), byte(n>>16), byte(n>>24))
		}
	}
	if ip == nil {
		return "", ""
	}
	return ip.String(), strconv.Itoa(int(bits.ReverseBytes16(uint16(number))))
}

func TraceDrives() map[string]string {
	drives := make(map[string]string)
	buf := make([]uint16, 32768)
	for c := 'A'; c <= 'Z'; c++ {
		drive := string(c) + ":"
		name, _ := windows.UTF16PtrFromString(drive)
		if n, err := windows.QueryDosDevice(name, &buf[0], uint32(len(buf))); err == nil && n > 0 {
			drives[strings.ToLower(windows.UTF16ToString(buf[:n]))] = drive
		}
	}
	return drives
}

func (i *traceIndex) path(value string) string {
	value = strings.TrimPrefix(strings.TrimPrefix(value, "\\??\\"), "\\\\?\\")
	if len(value) >= 3 && strings.EqualFold(value[:3], "UNC") && strings.HasPrefix(value[3:], "\\") {
		value = "\\" + value[3:]
	}
	if strings.HasPrefix(strings.ToLower(value), "\\device\\") {
		if end := strings.IndexByte(value[len("\\Device\\"):], '\\'); end >= 0 {
			end += len("\\Device\\")
			if drive := i.dos[strings.ToLower(value[:end])]; drive != "" {
				value = drive + value[end:]
			}
		}
	}
	return value
}
