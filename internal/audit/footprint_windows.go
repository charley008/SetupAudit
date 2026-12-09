package audit

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type fileFact struct {
	path, group    string
	size, modified int64
	dir            bool
}

type diskSnapshot struct {
	entries map[string]fileFact
	skipped map[string]fileReadFailure
}

type fileReadFailure struct {
	path      string
	Operation string `json:"operation"`
	Reason    string `json:"reason"`
	Win32     uint32 `json:"win32_error,omitempty"`
	Message   string `json:"message"`
}

type fileCoverageGap struct {
	Path   string           `json:"path"`
	Before *fileReadFailure `json:"before,omitempty"`
	After  *fileReadFailure `json:"after,omitempty"`
}

func diskReadFailure(path, operation string, err error) fileReadFailure {
	failure := fileReadFailure{path: path, Operation: operation, Reason: "其他读取错误", Message: err.Error()}
	var wrapped *fs.PathError
	if errors.As(err, &wrapped) {
		failure.Message = wrapped.Err.Error()
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		failure.Win32 = uint32(errno)
	}
	switch {
	case errors.Is(err, fs.ErrPermission):
		failure.Reason = "访问被拒绝"
	case errors.Is(err, fs.ErrNotExist):
		failure.Reason = "路径或目标已不可用"
	case errno == windows.ERROR_SHARING_VIOLATION || errno == windows.ERROR_LOCK_VIOLATION:
		failure.Reason = "共享或锁定冲突"
	}
	return failure
}

type fileDelta struct {
	Path        string `json:"path"`
	Kind        string `json:"change"`
	Directory   bool   `json:"directory,omitempty"`
	BeforeBytes int64  `json:"before_bytes,omitempty"`
	AfterBytes  int64  `json:"after_bytes,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
}

type directoryDelta struct {
	Path string `json:"path"`
	Counts
	Entries []fileDelta `json:"entries"`
}

type diskChanges struct {
	Counts
	Groups    []directoryDelta  `json:"locations"`
	Shortcuts []fileDelta       `json:"shortcuts"`
	Drivers   []fileDelta       `json:"drivers"`
	Excluded  []string          `json:"unreadable,omitempty"`
	Gaps      []fileCoverageGap `json:"coverage_gaps,omitempty"`
}

type scanRoot struct {
	path    string
	shallow bool
	skip    []string
}

func diskRoots() []scanRoot {
	envDir := func(name string) string { return os.Getenv(name) }
	windows, profile, public := envDir("SystemRoot"), envDir("USERPROFILE"), envDir("PUBLIC")
	systemDrive := envDir("SystemDrive") + "\\"
	tempDir := os.TempDir()
	roots := []scanRoot{
		{envDir("APPDATA"), false, nil},
		{envDir("LOCALAPPDATA"), false, []string{"Temp"}},
		{tempDir, false, nil},
		{filepath.Join(profile, "AppData", "LocalLow"), false, nil},
		{profile, false, []string{"AppData", "NTUSER.DAT", "ntuser.dat.LOG1", "ntuser.dat.LOG2", "NTUSER.DAT{", "ntuser.ini"}},
		{public, false, nil},
		{envDir("ProgramFiles"), false, nil},
		{envDir("ProgramFiles(x86)"), false, nil},
		{envDir("ProgramData"), false, nil},
		{windows, true, nil},
		{filepath.Join(windows, "System32"), true, nil},
		{filepath.Join(windows, "SysWOW64"), true, nil},
		{filepath.Join(windows, "IME"), false, nil},
		{filepath.Join(windows, "System32", "IME"), false, nil},
		{filepath.Join(windows, "SysWOW64", "IME"), false, nil},
		{filepath.Join(windows, "System32", "drivers"), false, nil},
		{filepath.Join(windows, "System32", "DriverStore", "FileRepository"), false, nil},
		{filepath.Join(windows, "INF"), true, nil},
		{systemDrive, false, []string{"Windows", "Program Files", "Program Files (x86)", "ProgramData", "Users", "Recovery", "System Volume Information", "$Recycle.Bin", "pagefile.sys", "swapfile.sys", "hiberfil.sys", "Documents and Settings"}},
	}
	if legacy := envDir("TEMP"); legacy != "" && !strings.EqualFold(filepath.Clean(legacy), filepath.Clean(tempDir)) {
		roots = append(roots, scanRoot{path: legacy})
	}
	return roots
}

func captureDisk(roots []scanRoot, exclude ...string) diskSnapshot {
	out := diskSnapshot{map[string]fileFact{}, map[string]fileReadFailure{}}
	excluded := make([]string, 0, len(exclude))
	for _, path := range exclude {
		if path != "" {
			excluded = append(excluded, strings.TrimRight(strings.ToLower(filepath.Clean(path)), "\\"))
		}
	}
	for _, root := range roots {
		if !filepath.IsAbs(root.path) {
			continue
		}
		if _, err := os.Lstat(root.path); os.IsNotExist(err) {
			continue
		}
		walkErr := filepath.WalkDir(root.path, func(path string, item fs.DirEntry, err error) error {
			key := strings.ToLower(filepath.Clean(path))
			for _, directory := range excluded {
				if key == directory || strings.HasPrefix(key, directory+"\\") {
					if item != nil && item.IsDir() {
						return fs.SkipDir
					}
					return nil
				}
			}
			if err != nil {
				operation := "读取路径属性"
				if item != nil && item.IsDir() {
					operation = "枚举目录"
				}
				out.skipped[key] = diskReadFailure(path, operation, err)
				return nil
			}
			if path == root.path {
				return nil
			}
			rel, _ := filepath.Rel(root.path, path)
			first, _, _ := strings.Cut(rel, string(filepath.Separator))
			for _, skip := range root.skip {
				if strings.EqualFold(first, skip) || strings.EqualFold(skip, "NTUSER.DAT{") && strings.HasPrefix(strings.ToUpper(first), skip) {
					if item.IsDir() {
						return fs.SkipDir
					}
					return nil
				}
			}
			// Never follow junctions, mount points or symlinks out of a scan root.
			info, err := item.Info()
			if err != nil {
				out.skipped[key] = diskReadFailure(path, "读取路径属性", err)
				if item.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if attrs, ok := info.Sys().(*syscall.Win32FileAttributeData); ok && attrs.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
				if item.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			group := root.path
			if first != rel || item.IsDir() {
				group = filepath.Join(root.path, first)
			}
			out.entries[key] = fileFact{path, group, info.Size(), info.ModTime().UnixNano(), item.IsDir()}
			if root.shallow && item.IsDir() {
				return fs.SkipDir
			}
			return nil
		})
		if walkErr != nil {
			out.skipped[strings.ToLower(filepath.Clean(root.path))] = diskReadFailure(root.path, "遍历目录", walkErr)
		}
	}
	return out
}

func (s diskSnapshot) obscured(key string) bool {
	for current := key; ; {
		if _, missing := s.skipped[current]; missing {
			return true
		}
		parent := filepath.Dir(current)
		if parent == current {
			return false
		}
		current = parent
	}
}

func compareDisk(before, after diskSnapshot) diskChanges {
	out := diskChanges{Groups: []directoryDelta{}, Shortcuts: []fileDelta{}, Drivers: []fileDelta{}}
	groups := map[string]*directoryDelta{}
	record := func(file fileFact, kind string, oldBytes, newBytes int64) {
		delta := fileDelta{Path: file.path, Kind: kind, Directory: file.dir, BeforeBytes: oldBytes, AfterBytes: newBytes}
		groupKey := strings.ToLower(file.group)
		if groups[groupKey] == nil {
			groups[groupKey] = &directoryDelta{Path: file.group}
		}
		group := groups[groupKey]
		group.Entries = append(group.Entries, delta)
		// Directory creation/deletion appears in the expanded list. Counts are files only.
		if !file.dir {
			switch kind {
			case "新增":
				group.Added++
				out.Added++
			case "删除":
				group.Removed++
				out.Removed++
			case "修改":
				group.Modified++
				out.Modified++
			}
			switch strings.ToLower(filepath.Ext(file.path)) {
			case ".lnk", ".url":
				out.Shortcuts = append(out.Shortcuts, delta)
			case ".sys":
				out.Drivers = append(out.Drivers, delta)
			}
		}
	}
	for key, old := range before.entries {
		newer, exists := after.entries[key]
		if !exists && !after.obscured(key) {
			record(old, "删除", old.size, 0)
		}
		if exists {
			if old.dir != newer.dir {
				record(old, "删除", old.size, 0)
				record(newer, "新增", 0, newer.size)
			} else if !old.dir && (old.size != newer.size || old.modified != newer.modified || old.path != newer.path) {
				record(newer, "修改", old.size, newer.size)
			}
		}
	}
	for key, newer := range after.entries {
		if _, exists := before.entries[key]; !exists && !before.obscured(key) {
			record(newer, "新增", 0, newer.size)
		}
	}
	sortFiles := func(files []fileDelta) {
		sort.Slice(files, func(i, j int) bool {
			if files[i].Path != files[j].Path {
				return files[i].Path < files[j].Path
			}
			return files[i].Kind < files[j].Kind
		})
	}
	for _, group := range groups {
		sortFiles(group.Entries)
		out.Groups = append(out.Groups, *group)
	}
	sort.Slice(out.Groups, func(i, j int) bool {
		a, b := out.Groups[i], out.Groups[j]
		totalA, totalB := a.Added+a.Removed+a.Modified, b.Added+b.Removed+b.Modified
		if totalA != totalB {
			return totalA > totalB
		}
		return a.Path < b.Path
	})
	sortFiles(out.Shortcuts)
	sortFiles(out.Drivers)
	gaps := make(map[string]fileCoverageGap, len(before.skipped)+len(after.skipped))
	for key, failure := range before.skipped {
		gaps[key] = fileCoverageGap{Path: failure.path, Before: &failure}
	}
	for key, failure := range after.skipped {
		gap := gaps[key]
		gap.Path, gap.After = failure.path, &failure
		gaps[key] = gap
	}
	for _, gap := range gaps {
		out.Gaps = append(out.Gaps, gap)
	}
	sort.Slice(out.Gaps, func(i, j int) bool { return out.Gaps[i].Path < out.Gaps[j].Path })
	for _, gap := range out.Gaps {
		out.Excluded = append(out.Excluded, gap.Path)
	}
	return out
}

type appFact struct {
	Key       string `json:"key"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Publisher string `json:"publisher,omitempty"`
	Location  string `json:"install_location,omitempty"`
}

type appDelta struct {
	Kind string `json:"change"`
	appFact
}

type appSnapshot struct {
	entries    map[string]appFact
	unreadable map[string]bool
}

func captureApps() appSnapshot {
	rootPath := "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
	out := appSnapshot{map[string]appFact{}, map[string]bool{}}
	for _, hive := range []struct {
		key  registry.Key
		name string
	}{
		{registry.LOCAL_MACHINE, "HKEY_LOCAL_MACHINE"}, {registry.CURRENT_USER, "HKEY_CURRENT_USER"},
	} {
		for _, view := range []struct {
			access uint32
			name   string
		}{
			{registry.WOW64_64KEY, "64 位"}, {registry.WOW64_32KEY, "32 位"},
		} {
			if hive.key == registry.CURRENT_USER && view.access == registry.WOW64_32KEY {
				continue
			}
			scope := hive.name + " " + view.name + "\\"
			root, err := registry.OpenKey(hive.key, rootPath, registry.READ|view.access)
			if err != nil {
				if err != syscall.ERROR_FILE_NOT_FOUND {
					out.unreadable[scope] = true
				}
				continue
			}
			names, err := root.ReadSubKeyNames(-1)
			if err != nil {
				out.unreadable[scope] = true
			}
			for _, name := range names {
				key, err := registry.OpenKey(root, name, registry.QUERY_VALUE|view.access)
				id := scope + strings.ToLower(name)
				if err != nil {
					out.unreadable[id] = true
					continue
				}
				display, _, _ := key.GetStringValue("DisplayName")
				version, _, _ := key.GetStringValue("DisplayVersion")
				publisher, _, _ := key.GetStringValue("Publisher")
				location, _, _ := key.GetStringValue("InstallLocation")
				key.Close()
				if display != "" {
					out.entries[id] = appFact{hive.name + "\\" + rootPath + "\\" + name + "（" + view.name + "）", display, version, publisher, location}
				}
			}
			root.Close()
		}
	}
	return out
}

func compareApps(before, after appSnapshot) ([]appDelta, bool) {
	out := []appDelta{}
	unknown := func(other appSnapshot, id string) bool {
		scope, _, _ := strings.Cut(id, "\\")
		return other.unreadable[id] || other.unreadable[scope+"\\"]
	}
	for id, entry := range after.entries {
		if old, exists := before.entries[id]; !exists && !unknown(before, id) {
			out = append(out, appDelta{"新增", entry})
		} else if exists && entry != old {
			out = append(out, appDelta{"修改", entry})
		}
	}
	for id, entry := range before.entries {
		if _, exists := after.entries[id]; !exists && !unknown(after, id) {
			out = append(out, appDelta{"删除", entry})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, len(before.unreadable)+len(after.unreadable) > 0
}
