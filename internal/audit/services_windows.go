package audit

import (
	"errors"
	"os"
	"reflect"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const serviceRegistryRoot = `SYSTEM\CurrentControlSet\Services`

type serviceDefinition struct {
	Name        string  `json:"name"`
	DisplayName string  `json:"display_name,omitempty"`
	Type        uint32  `json:"type"`
	Start       *uint32 `json:"start,omitempty"`
	Delayed     *uint32 `json:"delayed_auto_start,omitempty"`
	Image       string  `json:"image_path,omitempty"`
	DLL         string  `json:"service_dll,omitempty"`
	Account     string  `json:"account,omitempty"`
}

type serviceSnapshot struct {
	entries    map[string]serviceDefinition
	unreadable map[string]string
	incomplete bool
}

type serviceDelta struct {
	Change      string             `json:"change"`
	RegistryKey string             `json:"registry_key"`
	Before      *serviceDefinition `json:"before,omitempty"`
	After       *serviceDefinition `json:"after,omitempty"`
	State       string             `json:"state_after,omitempty"`
}

type serviceRegistryChanges struct {
	Services   Counts         `json:"services"`
	Drivers    Counts         `json:"drivers"`
	Entries    []serviceDelta `json:"entries"`
	Incomplete bool           `json:"incomplete"`
	Unreadable []string       `json:"unreadable,omitempty"`
}

func changedWindowsService(change serviceDelta) bool {
	if change.Change != "修改" || change.Before == nil || change.After == nil || change.Before.driver() {
		return false
	}
	switch strings.ToLower(change.Before.Name) {
	case "bits", "eventlog", "mpssvc", "schedule", "w32time", "winrm", "wuauserv":
		return true
	default:
		return false
	}
}

func (s serviceDefinition) driver() bool {
	return s.Type&windows.SERVICE_DRIVER != 0
}

func (s serviceDefinition) startMode() string {
	if s.Start == nil {
		return "未读到启动类型"
	}
	switch *s.Start {
	case 0:
		return "引导启动"
	case 1:
		return "系统启动"
	case 2:
		if s.Delayed != nil && *s.Delayed != 0 {
			return "自动（延迟）"
		}
		return "自动"
	case 3:
		return "按需"
	case 4:
		return "禁用"
	default:
		return "未知启动类型"
	}
}

func captureServices() serviceSnapshot {
	out := serviceSnapshot{entries: map[string]serviceDefinition{}, unreadable: map[string]string{}}
	root, err := registry.OpenKey(registry.LOCAL_MACHINE, serviceRegistryRoot, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		out.incomplete = true
		return out
	}
	defer root.Close()
	names, err := root.ReadSubKeyNames(-1)
	out.incomplete = err != nil
	for _, name := range names {
		id := strings.ToLower(name)
		key, err := registry.OpenKey(root, name, registry.QUERY_VALUE)
		if err != nil {
			out.unreadable[id] = name
			continue
		}
		fact, err := readService(key, name)
		key.Close()
		if err != nil {
			out.unreadable[id] = name
			continue
		}
		if fact != nil {
			out.entries[id] = *fact
		}
	}
	return out
}

func readService(key registry.Key, name string) (*serviceDefinition, error) {
	value, _, err := key.GetIntegerValue("Type")
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// 0x40 and 0x80 also cover per-user service templates and instances.
	if value&(windows.SERVICE_WIN32|windows.SERVICE_DRIVER|0xc0) == 0 {
		return nil, nil
	}
	fact := &serviceDefinition{Name: name, Type: uint32(value)}
	var readErr error
	number := func(name string) *uint32 {
		value, _, err := key.GetIntegerValue(name)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		if err != nil {
			readErr = errors.Join(readErr, err)
			return nil
		}
		v := uint32(value)
		return &v
	}
	text := func(k registry.Key, name string) string {
		value, _, err := k.GetStringValue(name)
		if err != nil && !errors.Is(err, registry.ErrNotExist) {
			readErr = errors.Join(readErr, err)
		}
		return value
	}
	fact.Start = number("Start")
	fact.Delayed = number("DelayedAutoStart")
	fact.Image = text(key, "ImagePath")
	fact.Account = text(key, "ObjectName")
	fact.DisplayName = text(key, "DisplayName")
	if !fact.driver() {
		parameters, err := registry.OpenKey(key, "Parameters", registry.QUERY_VALUE)
		if err == nil {
			fact.DLL = text(parameters, "ServiceDll")
			parameters.Close()
		} else if !errors.Is(err, registry.ErrNotExist) {
			readErr = errors.Join(readErr, err)
		}
	}
	return fact, readErr
}

func compareServices(before, after serviceSnapshot) serviceRegistryChanges {
	result := serviceRegistryChanges{
		Entries:    []serviceDelta{},
		Incomplete: before.incomplete || after.incomplete || len(before.unreadable)+len(after.unreadable) > 0,
	}
	unreadable := map[string]string{}
	for _, source := range []serviceSnapshot{before, after} {
		for id, name := range source.unreadable {
			unreadable[id] = name
		}
	}
	for _, name := range unreadable {
		result.Unreadable = append(result.Unreadable, name)
	}
	sort.Strings(result.Unreadable)
	add := func(change string, old, newer *serviceDefinition) {
		display := newer
		if display == nil {
			display = old
		}
		dest := &result.Services
		if display.driver() {
			dest = &result.Drivers
		}
		switch change {
		case "新增":
			dest.Added++
		case "修改":
			dest.Modified++
		case "删除":
			dest.Removed++
		}
		result.Entries = append(result.Entries, serviceDelta{
			Change: change, RegistryKey: `HKLM\` + serviceRegistryRoot + `\` + display.Name, Before: old, After: newer,
		})
	}
	for id, entry := range after.entries {
		old, exists := before.entries[id]
		if exists && !reflect.DeepEqual(old, entry) {
			add("修改", &old, &entry)
		} else if !exists && !before.incomplete && unreadable[id] == "" {
			add("新增", nil, &entry)
		}
	}
	for id, entry := range before.entries {
		if _, exists := after.entries[id]; !exists && !after.incomplete && unreadable[id] == "" {
			add("删除", &entry, nil)
		}
	}
	sort.Slice(result.Entries, func(i, j int) bool { return result.Entries[i].RegistryKey < result.Entries[j].RegistryKey })
	return result
}

func queryServiceStates(entries []serviceDelta) {
	if len(entries) == 0 {
		return
	}
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return
	}
	defer windows.CloseServiceHandle(manager)
	for i := range entries {
		entry := &entries[i]
		if entry.After == nil {
			continue
		}
		name, err := windows.UTF16PtrFromString(entry.After.Name)
		if err != nil {
			continue
		}
		handle, err := windows.OpenService(manager, name, windows.SERVICE_QUERY_STATUS)
		if err != nil {
			continue
		}
		var state windows.SERVICE_STATUS_PROCESS
		var needed uint32
		err = windows.QueryServiceStatusEx(handle, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&state)), uint32(unsafe.Sizeof(state)), &needed)
		windows.CloseServiceHandle(handle)
		if err != nil {
			continue
		}
		switch state.CurrentState {
		case windows.SERVICE_RUNNING:
			entry.State = "运行中"
		case windows.SERVICE_STOPPED:
			entry.State = "已停止"
		case windows.SERVICE_PAUSED:
			entry.State = "已暂停"
		case windows.SERVICE_START_PENDING:
			entry.State = "正在启动"
		case windows.SERVICE_STOP_PENDING:
			entry.State = "正在停止"
		}
	}
}

func inSystemDriverDirectory(path string) bool {
	path = normalizeTarget(path)
	root := normalizeTarget(os.Getenv("SystemRoot"))
	return root != "" && (strings.HasPrefix(path, root+`\system32\drivers\`) ||
		strings.HasPrefix(path, root+`\system32\driverstore\`))
}
