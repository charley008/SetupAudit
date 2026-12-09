package audit

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

type fileWatchResult struct {
	vanished map[string]string
	issue    error
}

func watchTempFiles(root, reports string) func() fileWatchResult {
	path, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return func() fileWatchResult { return fileWatchResult{issue: err} }
	}
	handle, err := windows.CreateFile(path, windows.FILE_LIST_DIRECTORY, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		return func() fileWatchResult { return fileWatchResult{issue: err} }
	}
	change, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		windows.CloseHandle(handle)
		return func() fileWatchResult { return fileWatchResult{issue: err} }
	}
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		windows.CloseHandle(change)
		windows.CloseHandle(handle)
		return func() fileWatchResult { return fileWatchResult{issue: err} }
	}
	ready := make(chan struct{})
	done := make(chan fileWatchResult, 1)
	go runFileWatcher(handle, change, stop, root, reports, ready, done)
	<-ready
	return func() fileWatchResult {
		_ = windows.SetEvent(stop)
		result := <-done
		windows.CloseHandle(stop)
		return result
	}
}

func runFileWatcher(handle, change, stop windows.Handle, root, reports string, ready chan<- struct{}, done chan<- fileWatchResult) {
	result := fileWatchResult{vanished: map[string]string{}}
	created := map[string]bool{}
	excluded := strings.TrimRight(strings.ToLower(filepath.Clean(reports)), `\`)
	dropped := false
	first := true
	drained := 0
	defer func() {
		if first {
			close(ready)
		}
		if dropped {
			result.issue = errors.Join(result.issue, errors.New("临时目录事件缓冲区溢出或达到记录上限"))
		}
		windows.CloseHandle(change)
		windows.CloseHandle(handle)
		done <- result
	}()

	// FILE_NOTIFY_INFORMATION requires a DWORD-aligned buffer.
	var words [16 * 1024]uint32
	var overlap windows.Overlapped
	var pinned runtime.Pinner
	pinned.Pin(&words[0])
	pinned.Pin(&overlap)
	defer pinned.Unpin()
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), len(words)*4)
	for {
		_ = windows.ResetEvent(change)
		overlap = windows.Overlapped{HEvent: change}
		err := windows.ReadDirectoryChanges(handle, &buf[0], uint32(len(buf)), true, windows.FILE_NOTIFY_CHANGE_FILE_NAME, nil, &overlap, 0)
		if err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
			result.issue = fmt.Errorf("临时目录事件采集失败：%w", err)
			return
		}
		if first {
			close(ready)
			first = false
		}
		wait, err := windows.WaitForMultipleObjects([]windows.Handle{change, stop}, false, windows.INFINITE)
		var count uint32
		if wait != windows.WAIT_OBJECT_0 || err != nil {
			_ = windows.CancelIoEx(handle, &overlap)
			_ = windows.GetOverlappedResult(handle, &overlap, &count, true)
			result.issue = err
			return
		}
		err = windows.GetOverlappedResult(handle, &overlap, &count, false)
		if errors.Is(err, windows.ERROR_NOTIFY_ENUM_DIR) || err == nil && count == 0 {
			dropped = true
			continue
		}
		if err != nil {
			result.issue = err
			return
		}
		if !parseDirectoryEvents(buf[:count], func(action uint32, name string) {
			if !filepath.IsLocal(name) {
				return
			}
			path := filepath.Join(root, name)
			key := strings.ToLower(path)
			if reports != "" && (key == excluded || strings.HasPrefix(key, excluded+`\`)) {
				return
			}
			switch action {
			case windows.FILE_ACTION_ADDED, windows.FILE_ACTION_RENAMED_NEW_NAME:
				if len(created)+len(result.vanished) >= 50000 {
					dropped = true
					return
				}
				created[key] = true
			case windows.FILE_ACTION_REMOVED, windows.FILE_ACTION_RENAMED_OLD_NAME:
				if created[key] {
					delete(created, key)
					result.vanished[key] = path
				}
			}
		}) {
			dropped = true
		}
		if state, _ := windows.WaitForSingleObject(stop, 0); state == windows.WAIT_OBJECT_0 {
			drained++
			if drained == 4 {
				dropped = true
				return
			}
		}
	}
}

func parseDirectoryEvents(buf []byte, emit func(uint32, string)) bool {
	for len(buf) >= 12 {
		next := int(binary.LittleEndian.Uint32(buf[:4]))
		action := binary.LittleEndian.Uint32(buf[4:8])
		size := int(binary.LittleEndian.Uint32(buf[8:12]))
		if size < 2 || size%2 != 0 || size > len(buf)-12 {
			return false
		}
		name := make([]uint16, size/2)
		for i := range name {
			name[i] = binary.LittleEndian.Uint16(buf[12+i*2:])
		}
		emit(action, string(utf16.Decode(name)))
		if next == 0 {
			return true
		}
		if next < 12+size || next > len(buf) {
			return false
		}
		buf = buf[next:]
	}
	return false
}
