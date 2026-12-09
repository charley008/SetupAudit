package main

import (
	"context"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	eventLog               = windows.NewLazySystemDLL("wevtapi.dll")
	evtQuery               = eventLog.NewProc("EvtQuery")
	evtNext                = eventLog.NewProc("EvtNext")
	evtClose               = eventLog.NewProc("EvtClose")
	evtCreateRenderContext = eventLog.NewProc("EvtCreateRenderContext")
	evtRender              = eventLog.NewProc("EvtRender")
)

const (
	evtQueryFilePath         = 2
	evtQueryForwardDirection = 0x100
	evtRenderContextValues   = 0

	evtString   = 1
	evtByte     = 4
	evtUint16   = 6
	evtUint32   = 8
	evtUint64   = 10
	evtBinary   = 14
	evtFileTime = 17
	evtHexInt32 = 20
	evtHexInt64 = 21
)

// EVT_VARIANT is a union of up to eight bytes followed by Count and Type.
type eventVariant struct {
	value       uint64
	count, kind uint32
}

func (v *eventVariant) text() string {
	switch v.kind {
	case evtString:
		return windows.UTF16PtrToString(*(**uint16)(unsafe.Pointer(&v.value)))
	case evtByte:
		return strconv.FormatUint(uint64(uint8(v.value)), 10)
	case evtUint16:
		return strconv.FormatUint(uint64(uint16(v.value)), 10)
	case evtUint32:
		return strconv.FormatUint(uint64(uint32(v.value)), 10)
	case evtUint64:
		return strconv.FormatUint(v.value, 10)
	case evtHexInt32:
		return "0x" + strconv.FormatUint(uint64(uint32(v.value)), 16)
	case evtHexInt64:
		return "0x" + strconv.FormatUint(v.value, 16)
	case evtBinary:
		p := *(**byte)(unsafe.Pointer(&v.value))
		if p != nil && v.count == 16 {
			return hex.EncodeToString(unsafe.Slice(p, v.count))
		}
	}
	return ""
}

type eventRender struct {
	handle uintptr
	buffer []uint64
	names  []string
}

func newEventRender(names, paths []string) (*eventRender, error) {
	list := make([]*uint16, len(paths))
	for i, path := range paths {
		list[i], _ = windows.UTF16PtrFromString(path)
	}
	h, _, err := evtCreateRenderContext.Call(uintptr(len(list)), uintptr(unsafe.Pointer(&list[0])), evtRenderContextValues)
	runtime.KeepAlive(list)
	if h == 0 {
		return nil, fmt.Errorf("EvtCreateRenderContext: %w", err)
	}
	return &eventRender{handle: h, names: names, buffer: make([]uint64, 256)}, nil
}

func (r *eventRender) values(event uintptr) ([]eventVariant, error) {
	var used, count uint32
	for {
		ok, _, err := evtRender.Call(r.handle, event, 0, uintptr(len(r.buffer)*8),
			uintptr(unsafe.Pointer(&r.buffer[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&count)))
		if ok != 0 {
			return unsafe.Slice((*eventVariant)(unsafe.Pointer(&r.buffer[0])), count), nil
		}
		if err != windows.ERROR_INSUFFICIENT_BUFFER || int(used) <= len(r.buffer)*8 {
			return nil, fmt.Errorf("EvtRender: %w", err)
		}
		r.buffer = make([]uint64, (used+7)/8)
	}
}

var traceFields = map[string]map[uint16]string{
	"Process": {
		1: "ProcessID ParentProcessID ImageName ProcessSequenceNumber ParentProcessSequenceNumber",
		2: "ProcessID ProcessSequenceNumber",
	},
	"File": {
		10: "FileKey FileName", 11: "FileKey",
		12: "Irp FileObject FileName", 14: "FileObject",
		16: "Irp FileObject FileKey IOSize", 24: "Irp Status",
		26: "Irp FileObject FileKey FilePath", 27: "Irp FileObject FileKey FilePath",
		30: "FileName",
	},
	"Registry": {
		1: "BaseObject BaseName RelativeName KeyObject Status Disposition",
		2: "BaseObject BaseName RelativeName KeyObject Status Disposition",
		3: "KeyObject KeyName Status", 5: "KeyObject KeyName ValueName Status",
		6: "KeyObject KeyName ValueName Status", 13: "KeyObject Status",
	},
	"Network": {
		11: "PID daddr dport size", 12: "PID daddr dport size", 16: "PID daddr dport size",
		27: "PID daddr dport size", 28: "PID daddr dport size", 32: "PID daddr dport size",
		42: "PID daddr dport size", 58: "PID daddr dport size",
	},
}

func traceQuery(path string) string {
	var query, escaped strings.Builder
	_ = xml.EscapeText(&escaped, []byte(path))
	fmt.Fprintf(&query, "<QueryList><Query Id=\"0\" Path=\"%s\">", escaped.String())
	for _, provider := range []string{"Process", "File", "Registry", "Network"} {
		ids := make([]uint16, 0, len(traceFields[provider]))
		for id := range traceFields[provider] {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		clauses := make([]string, 0, len(ids))
		for _, id := range ids {
			clauses = append(clauses, "EventID="+strconv.Itoa(int(id)))
		}
		fmt.Fprintf(&query, "<Select>*[System[Provider[@Name='Microsoft-Windows-Kernel-%s'] and (%s)]]</Select>", provider, strings.Join(clauses, " or "))
	}
	query.WriteString("</Query></QueryList>")
	return query.String()
}

func streamNativeTrace(ctx context.Context, path string, consume func(string, int, time.Time, uint32, map[string]string) error, progress func(int)) (skipped int, err error) {
	// WinEvt requires the result handle to stay on its creating thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	filename, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	query, _ := windows.UTF16PtrFromString(traceQuery(path))
	handle, _, callErr := evtQuery.Call(0, uintptr(unsafe.Pointer(filename)), uintptr(unsafe.Pointer(query)), evtQueryFilePath|evtQueryForwardDirection)
	if handle == 0 {
		return 0, fmt.Errorf("EvtQuery: %w", callErr)
	}
	defer evtClose.Call(handle)
	system, err := newEventRender(nil, []string{"Event/System/Provider/@Name", "Event/System/EventID", "Event/System/TimeCreated/@SystemTime", "Event/System/Execution/@ProcessID"})
	if err != nil {
		return 0, err
	}
	defer evtClose.Call(system.handle)
	renders := make(map[string]*eventRender)
	defer func() {
		for _, render := range renders {
			evtClose.Call(render.handle)
		}
	}()
	fields := make(map[string]string)
	read := func(event uintptr) error {
		header, err := system.values(event)
		if err != nil {
			skipped++
			return nil
		}
		if len(header) != 4 || header[1].kind != evtUint16 || header[2].kind != evtFileTime {
			skipped++
			return nil
		}
		provider := strings.TrimPrefix(header[0].text(), "Microsoft-Windows-Kernel-")
		id := uint16(header[1].value)
		schema := traceFields[provider][id]
		if schema == "" {
			return nil
		}
		stamp := header[2].value
		at := time.Unix(int64(stamp/10000000)-11644473600, int64(stamp%10000000)*100).UTC()
		render := renders[schema]
		if render == nil {
			names := strings.Fields(schema)
			paths := make([]string, len(names))
			for i, name := range names {
				paths[i] = "Event/EventData/Data[@Name='" + name + "']"
			}
			render, err = newEventRender(names, paths)
			if err != nil {
				return err
			}
			renders[schema] = render
		}
		payload, err := render.values(event)
		if err != nil || len(payload) != len(render.names) {
			skipped++
			return nil
		}
		clear(fields)
		for i := range payload {
			if value := payload[i].text(); value != "" {
				fields[render.names[i]] = value
			}
		}
		return consume(provider, int(id), at, uint32(header[3].value), fields)
	}
	var batch [128]uintptr
	var total int
	nextProgress := time.Now().Add(time.Second)
	for {
		if err := ctx.Err(); err != nil {
			return skipped, err
		}
		var count uint32
		ok, _, err := evtNext.Call(handle, uintptr(len(batch)), uintptr(unsafe.Pointer(&batch[0])), 1000, 0, uintptr(unsafe.Pointer(&count)))
		if ok == 0 {
			switch err {
			case windows.ERROR_NO_MORE_ITEMS:
				progress(total)
				return skipped, nil
			case windows.ERROR_TIMEOUT:
				continue
			default:
				return skipped, fmt.Errorf("EvtNext: %w", err)
			}
		}
		var batchErr error
		for _, event := range batch[:count] {
			if batchErr == nil {
				batchErr = read(event)
			}
			evtClose.Call(event)
		}
		if batchErr != nil {
			return skipped, batchErr
		}
		total += int(count)
		if now := time.Now(); now.After(nextProgress) {
			progress(total)
			nextProgress = now.Add(time.Second)
		}
	}
}
