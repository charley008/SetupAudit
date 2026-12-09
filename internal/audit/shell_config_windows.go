package audit

import (
	"errors"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const (
	shellClasses    = `Software\Classes`
	userFileExts    = `Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts`
	contextMenu     = "右键菜单"
	fileAssociation = "文件关联"
)

type shellDefinition struct {
	Kind   string            `json:"kind"`
	Scope  string            `json:"scope"`
	Path   string            `json:"registry_key"`
	Name   string            `json:"name"`
	Values map[string]string `json:"values"`
}

type shellDelta struct {
	Change string           `json:"change"`
	Before *shellDefinition `json:"before,omitempty"`
	After  *shellDefinition `json:"after,omitempty"`
}

func (d shellDelta) entry() *shellDefinition {
	if d.After != nil {
		return d.After
	}
	return d.Before
}

type shellConfigChanges struct {
	Menus        Counts       `json:"context_menu"`
	Associations Counts       `json:"file_associations"`
	Entries      []shellDelta `json:"entries,omitempty"`
	Unreadable   []string     `json:"unreadable,omitempty"`
}

type shellSnapshot struct {
	entries    map[string]shellDefinition
	unreadable map[string]bool
}

type shellHive struct {
	key         registry.Key
	name, scope string
}

var shellHives = []shellHive{
	{registry.CURRENT_USER, "HKCU", "当前账号"},
	{registry.LOCAL_MACHINE, "HKLM", "整台电脑"},
}

func captureShellConfig() shellSnapshot {
	s := shellSnapshot{map[string]shellDefinition{}, map[string]bool{}}
	for _, hive := range shellHives {
		readContextMenus(&s, hive, shellClasses)
		readFileAssociations(&s, hive, shellClasses, false)
	}
	readFileAssociations(&s, shellHives[0], userFileExts, true)
	return s
}

func (s shellSnapshot) open(hive shellHive, path string, view uint32) (registry.Key, bool) {
	key, err := registry.OpenKey(hive.key, path, registry.READ|view)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		s.unreadable[strings.ToLower(hive.name+`\`+path)] = true
	}
	return key, err == nil
}

func (s shellSnapshot) names(hive shellHive, path string, values bool) []string {
	key, ok := s.open(hive, path, registry.WOW64_64KEY)
	if !ok {
		return nil
	}
	defer key.Close()
	var names []string
	var err error
	if values {
		names, err = key.ReadValueNames(-1)
	} else {
		names, err = key.ReadSubKeyNames(-1)
	}
	if err != nil {
		s.unreadable[strings.ToLower(hive.name+`\`+path)] = true
		return nil
	}
	slices.SortFunc(names, func(a, b string) int {
		return strings.Compare(strings.ToLower(a), strings.ToLower(b))
	})
	return names
}

func (s shellSnapshot) value(hive shellHive, path, name string, view uint32) string {
	key, ok := s.open(hive, path, view)
	if !ok {
		return ""
	}
	defer key.Close()
	value, _, err := key.GetStringValue(name)
	if err != nil && !errors.Is(err, registry.ErrNotExist) && !errors.Is(err, registry.ErrUnexpectedType) {
		s.unreadable[strings.ToLower(hive.name+`\`+path)] = true
	}
	return value
}

func (s shellSnapshot) classValue(path string, view uint32) string {
	for _, hive := range shellHives {
		if value := s.value(hive, shellClasses+`\`+path, "", view); value != "" {
			return value
		}
	}
	return ""
}

func (s shellSnapshot) record(hive shellHive, kind, path, name string, values map[string]string) {
	for field, value := range values {
		if value == "" {
			delete(values, field)
		}
	}
	full := hive.name + `\` + path
	s.entries[strings.ToLower(full)] = shellDefinition{Kind: kind, Scope: hive.scope, Path: full, Name: name, Values: values}
}

func readContextMenus(s *shellSnapshot, hive shellHive, classes string) {
	const native = registry.WOW64_64KEY
	for _, scope := range []struct{ key, label string }{
		{"Directory", "目录"}, {"Folder", "文件夹"}, {`Directory\Background`, "目录空白处"},
		{"Drive", "驱动器"}, {"DesktopBackground", "桌面空白处"},
		{"*", "普通文件"}, {"AllFilesystemObjects", "文件和目录"}, {"lnkfile", "快捷方式"},
	} {
		base := classes + `\` + scope.key
		handlers := base + `\shellex\ContextMenuHandlers`
		for _, name := range s.names(hive, handlers, false) {
			path := handlers + `\` + name
			clsid := s.value(hive, path, "", native)
			if clsid == "" && strings.HasPrefix(name, "{") {
				clsid = name
			}
			fields := map[string]string{"位置": scope.label, "类型": "动态扩展", "CLSID": clsid}
			if strings.HasPrefix(clsid, "{") && strings.HasSuffix(clsid, "}") && !strings.ContainsAny(clsid, `\/`) {
				server := `CLSID\` + clsid + `\InprocServer32`
				fields["64 位 DLL"] = s.classValue(server, native)
				fields["32 位 DLL"] = s.classValue(server, registry.WOW64_32KEY)
			}
			s.record(hive, contextMenu, path, name, fields)
		}
		verbs := base + `\shell`
		for _, name := range s.names(hive, verbs, false) {
			path := verbs + `\` + name
			title := s.value(hive, path, "MUIVerb", native)
			if title == "" {
				title = s.value(hive, path, "", native)
			}
			fields := map[string]string{
				"位置": scope.label, "类型": "已注册命令", "显示名称": title,
				"命令":                     s.value(hive, path+`\command`, "", native),
				"ExplorerCommandHandler": s.value(hive, path, "ExplorerCommandHandler", native),
				"子菜单":                    s.value(hive, path, "SubCommands", native),
			}
			for _, flag := range s.names(hive, path, true) {
				switch strings.ToLower(flag) {
				case "legacydisable", "programmaticaccessonly", "extended":
					fields[flag] = "已设置"
				}
			}
			s.record(hive, contextMenu, path, name, fields)
		}
	}
}

func readFileAssociations(s *shellSnapshot, hive shellHive, base string, userChoices bool) {
	const native = registry.WOW64_64KEY
	for _, ext := range s.names(hive, base, false) {
		if !strings.HasPrefix(ext, ".") || len(ext) == 1 {
			continue
		}
		path := base + `\` + ext
		if userChoices {
			for _, choice := range []string{"UserChoice", "UserChoiceLatest"} {
				choicePath := path + `\` + choice
				progID := s.value(hive, choicePath, "ProgId", native)
				if progID == "" && choice == "UserChoiceLatest" {
					progID = s.value(hive, choicePath+`\ProgId`, "", native)
					if progID == "" {
						progID = s.value(hive, choicePath+`\ProgId`, "ProgId", native)
					}
				}
				if progID != "" {
					s.record(hive, fileAssociation, choicePath, ext, map[string]string{
						"用户默认选择": progID, "打开命令": s.openCommand(progID),
					})
				}
			}
		} else if progID := s.value(hive, path, "", native); progID != "" {
			s.record(hive, fileAssociation, path, ext, map[string]string{
				"文件类型映射": progID, "打开命令": s.openCommand(progID),
			})
		}
		openWith := path + `\OpenWithProgids`
		if names := s.names(hive, openWith, true); len(names) != 0 {
			s.record(hive, fileAssociation, openWith, ext, map[string]string{"打开方式候选": strings.Join(names, "、")})
		}
	}
}

func (s shellSnapshot) openCommand(progID string) string {
	if !strings.ContainsAny(progID, `\/`) {
		return s.classValue(progID+`\shell\open\command`, registry.WOW64_64KEY)
	}
	return ""
}

func compareShellConfig(before, after shellSnapshot) shellConfigChanges {
	entries, unreadable := compareRegistryConfig(before, after)
	out := shellConfigChanges{Entries: entries, Unreadable: unreadable}
	for _, entry := range entries {
		count := &out.Associations
		if entry.entry().Kind == contextMenu {
			count = &out.Menus
		}
		switch entry.Change {
		case "新增":
			count.Added++
		case "修改":
			count.Modified++
		case "删除":
			count.Removed++
		}
	}
	return out
}

func compareRegistryConfig(before, after shellSnapshot) (entries []shellDelta, unreadable []string) {
	issues := make(map[string]bool)
	for _, snapshot := range []shellSnapshot{before, after} {
		for path := range snapshot.unreadable {
			issues[path] = true
		}
	}
	for path := range issues {
		unreadable = append(unreadable, path)
	}
	slices.Sort(unreadable)
	unknown := func(s shellSnapshot, path string) bool {
		for failed := range s.unreadable {
			if failed == path || strings.HasPrefix(path, failed+`\`) || strings.HasPrefix(failed, path+`\`) {
				return true
			}
		}
		return false
	}
	add := func(change string, prev, next *shellDefinition) {
		entries = append(entries, shellDelta{change, prev, next})
	}
	for path, entry := range after.entries {
		prev, exists := before.entries[path]
		if unknown(before, path) || unknown(after, path) {
			continue
		}
		if !exists {
			add("新增", nil, &entry)
		} else if !reflect.DeepEqual(prev, entry) {
			add("修改", &prev, &entry)
		}
	}
	for path, entry := range before.entries {
		if _, exists := after.entries[path]; !exists && !unknown(after, path) {
			add("删除", &entry, nil)
		}
	}
	slices.SortFunc(entries, func(a, b shellDelta) int {
		if order := strings.Compare(a.entry().Path, b.entry().Path); order != 0 {
			return order
		}
		return strings.Compare(a.entry().Name, b.entry().Name)
	})
	return entries, unreadable
}
