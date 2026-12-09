package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows/registry"
)

const (
	registryLaunch = "启动注册表"
	scheduledTask  = "任务计划程序"
)

func recordAssociationRemoval(counts *map[string]int, path string) {
	_, rest, found := strings.Cut(strings.ToLower(path), `\explorer\fileexts\`)
	if !found {
		return
	}
	ext, tail, _ := strings.Cut(rest, "\\")
	key, _, _ := strings.Cut(tail, "\\")
	if strings.HasPrefix(ext, ".") && (key == "userchoice" || key == "userchoicelatest") {
		if *counts == nil {
			*counts = make(map[string]int)
		}
		(*counts)[ext]++
	}
}

type startupDefinition struct {
	Source   string   `json:"source"`
	Location string   `json:"location"`
	Name     string   `json:"name"`
	Value    string   `json:"command,omitempty"`
	Enabled  *bool    `json:"enabled,omitempty"`
	Triggers []string `json:"triggers,omitempty"`
	Account  string   `json:"run_as,omitempty"`
	RunLevel string   `json:"run_level,omitempty"`
	Digest   string   `json:"definition_sha256,omitempty"`
}

type startupDelta struct {
	Change string             `json:"change"`
	Before *startupDefinition `json:"before,omitempty"`
	After  *startupDefinition `json:"after,omitempty"`
}

type startupChanges struct {
	Registry   Counts         `json:"registry"`
	Tasks      Counts         `json:"tasks"`
	Entries    []startupDelta `json:"entries"`
	Unreadable []string       `json:"unreadable,omitempty"`
}

type startupSnapshot struct {
	entries    map[string]startupDefinition
	unreadable map[string][]string
}

func (s startupDefinition) id() string {
	return s.Source + "\x00" + strings.ToLower(s.Location) + "\x00" + strings.ToLower(s.Name)
}

func captureStartup() startupSnapshot {
	s := startupSnapshot{entries: map[string]startupDefinition{}, unreadable: map[string][]string{}}
	readStartupRegistry(&s)
	readScheduledTasks(&s)
	return s
}

func readStartupRegistry(s *startupSnapshot) {
	for _, hive := range []struct {
		key   registry.Key
		label string
		views []uint32
	}{
		{registry.CURRENT_USER, "HKCU", []uint32{registry.WOW64_64KEY}},
		{registry.LOCAL_MACHINE, "HKLM", []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY}},
	} {
		for _, view := range hive.views {
			for _, site := range []struct {
				key      string
				selected []string
			}{
				{`Software\Microsoft\Windows\CurrentVersion\Run`, nil},
				{`Software\Microsoft\Windows\CurrentVersion\RunOnce`, nil},
				{`Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`, nil},
				{`Software\Microsoft\Windows NT\CurrentVersion\Winlogon`, []string{"Shell", "Userinit"}},
			} {
				if site.selected != nil && view == registry.WOW64_32KEY {
					continue
				}
				label := hive.label + `\` + site.key
				if hive.key == registry.LOCAL_MACHINE {
					if view == registry.WOW64_32KEY {
						label += "（32 位视图）"
					} else {
						label += "（64 位视图）"
					}
				}
				readStartupKey(s, hive.key, view, site.key, label, site.selected)
			}
		}
	}
}

func readStartupKey(s *startupSnapshot, hive registry.Key, view uint32, path, label string, only []string) {
	key, err := registry.OpenKey(hive, path, registry.QUERY_VALUE|view)
	if errors.Is(err, registry.ErrNotExist) {
		return
	}
	if err != nil {
		s.unreadable[registryLaunch] = append(s.unreadable[registryLaunch], label)
		return
	}
	defer key.Close()
	names := only
	if names == nil {
		names, err = key.ReadValueNames(-1)
		if err != nil {
			s.unreadable[registryLaunch] = append(s.unreadable[registryLaunch], label)
			return
		}
	}
	for _, name := range names {
		value, typ, err := key.GetStringValue(name)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if errors.Is(err, registry.ErrUnexpectedType) {
			value, err = otherRegistryValue(key, name, typ)
		}
		if err != nil {
			s.unreadable[registryLaunch] = append(s.unreadable[registryLaunch], label)
			continue
		}
		entry := startupDefinition{Source: registryLaunch, Location: label, Name: name, Value: value}
		s.entries[entry.id()] = entry
	}
}

func otherRegistryValue(key registry.Key, name string, typ uint32) (string, error) {
	if typ == registry.DWORD || typ == registry.QWORD {
		value, _, err := key.GetIntegerValue(name)
		return fmt.Sprintf("REG 数值 0x%x", value), err
	}
	n, actual, err := key.GetValue(name, nil)
	if err != nil && !errors.Is(err, registry.ErrShortBuffer) {
		return "", err
	}
	if n > 1<<20 {
		return "", errors.New("registry startup value exceeds the evidence size limit")
	}
	data := make([]byte, n)
	n, actual, err = key.GetValue(name, data)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(data[:n])
	return fmt.Sprintf("REG 类型 %d，SHA-256 %x", actual, digest), nil
}

func readScheduledTasks(s *startupSnapshot) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, systemTool(`WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-Command", `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$service = New-Object -ComObject 'Schedule.Service'
$service.Connect()
$unreadable = New-Object 'System.Collections.Generic.List[string]'
function ReadTasks($folder) {
    try {
        foreach ($task in $folder.GetTasks(1)) {
            try {
                [pscustomobject]@{Path=[string]$task.Path; Enabled=[bool]$task.Enabled; Xml=[string]$task.Xml}
            } catch {
                $unreadable.Add([string]$task.Path)
            }
        }
    } catch {
        $unreadable.Add([string]$folder.Path)
    }
    try {
        foreach ($subfolder in $folder.GetFolders(0)) {
            ReadTasks $subfolder
        }
    } catch {
        $unreadable.Add([string]$folder.Path)
    }
}
$tasks = @(ReadTasks ($service.GetFolder('\')))
@{Tasks=$tasks; Unreadable=@($unreadable.ToArray())} | ConvertTo-Json -Depth 4 -Compress
`)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var result struct {
		Tasks []struct {
			Path, XML string
			Enabled   bool
		}
		Unreadable []string
	}
	data, err := cmd.Output()
	if err != nil || json.Unmarshal(data, &result) != nil {
		s.unreadable[scheduledTask] = append(s.unreadable[scheduledTask], `\`)
		return
	}
	s.unreadable[scheduledTask] = append(s.unreadable[scheduledTask], result.Unreadable...)
	for _, raw := range result.Tasks {
		if raw.Path == "" {
			continue
		}
		entry := taskDefinition(raw.Path, raw.Enabled, raw.XML)
		s.entries[entry.id()] = entry
	}
}

func taskDefinition(path string, enabled bool, definition string) startupDefinition {
	digest := sha256.Sum256([]byte(definition))
	e := startupDefinition{Source: scheduledTask, Location: path, Name: filepath.Base(path), Enabled: &enabled, Digest: hex.EncodeToString(digest[:])}
	var meta struct {
		Actions  []struct{ Command, Arguments string } `xml:"Actions>Exec"`
		Handlers []struct{ ClassId string }            `xml:"Actions>ComHandler"`
		Triggers struct {
			Items []struct{ XMLName xml.Name } `xml:",any"`
		}
		Principals []struct{ UserId, GroupId, RunLevel string } `xml:"Principals>Principal"`
	}
	// The COM property is already Unicode, even when its XML declaration says UTF-16.
	content := strings.TrimSpace(definition)
	if strings.HasPrefix(content, "<?xml") {
		_, content, _ = strings.Cut(content, "?>")
	}
	decoder := xml.NewDecoder(strings.NewReader(content))
	if decoder.Decode(&meta) == nil {
		var actions []string
		for _, exec := range meta.Actions {
			actions = append(actions, strings.TrimSpace(exec.Command+" "+exec.Arguments))
		}
		for _, handler := range meta.Handlers {
			actions = append(actions, "COM "+handler.ClassId)
		}
		e.Value = strings.Join(actions, " | ")
		for _, trigger := range meta.Triggers.Items {
			e.Triggers = append(e.Triggers, trigger.XMLName.Local)
		}
		if len(meta.Principals) > 0 {
			p := meta.Principals[0]
			e.Account = p.UserId
			if e.Account == "" {
				e.Account = p.GroupId
			}
			e.RunLevel = p.RunLevel
		}
	}
	return e
}

func (s startupSnapshot) unavailable(entry startupDefinition) bool {
	path := strings.ToLower(entry.Location)
	for _, prefix := range s.unreadable[entry.Source] {
		key := strings.ToLower(prefix)
		if path == key || entry.Source == scheduledTask && strings.HasPrefix(path, strings.TrimRight(key, `\`)+`\`) {
			return true
		}
	}
	return false
}

func compareStartup(before, after startupSnapshot) startupChanges {
	out := startupChanges{Entries: []startupDelta{}}
	unreadable := map[string]bool{}
	for _, snap := range []startupSnapshot{before, after} {
		for source, paths := range snap.unreadable {
			for _, path := range paths {
				unreadable[source+" "+path] = true
			}
		}
	}
	for path := range unreadable {
		out.Unreadable = append(out.Unreadable, path)
	}
	sort.Strings(out.Unreadable)
	add := func(change string, old, newer *startupDefinition) {
		entry := newer
		if entry == nil {
			entry = old
		}
		counts := &out.Registry
		if entry.Source == scheduledTask {
			counts = &out.Tasks
		}
		switch change {
		case "新增":
			counts.Added++
		case "修改":
			counts.Modified++
		case "删除":
			counts.Removed++
		}
		out.Entries = append(out.Entries, startupDelta{change, old, newer})
	}
	for id, entry := range after.entries {
		if old, ok := before.entries[id]; ok {
			if !reflect.DeepEqual(old, entry) {
				add("修改", &old, &entry)
			}
		} else if !before.unavailable(entry) {
			add("新增", nil, &entry)
		}
	}
	for id, entry := range before.entries {
		if _, ok := after.entries[id]; !ok && !after.unavailable(entry) {
			add("删除", &entry, nil)
		}
	}
	sort.Slice(out.Entries, func(i, j int) bool {
		entry := func(d startupDelta) startupDefinition {
			if d.After != nil {
				return *d.After
			}
			return *d.Before
		}
		return entry(out.Entries[i]).id() < entry(out.Entries[j]).id()
	})
	return out
}
