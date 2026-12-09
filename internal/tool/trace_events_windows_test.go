package tool

import (
	"testing"
	"time"
)

func TestTraceEndpointDecodesNetworkOrder(t *testing.T) {
	for _, c := range []struct{ address, want string }{
		{"16777343", "127.0.0.1"},
		{"00000000000000000000000000000001", "::1"},
	} {
		address, port := traceEndpoint(c.address, "36895")
		if address != c.want || port != "8080" {
			t.Fatalf("traceEndpoint(%q) = %s:%s", c.address, address, port)
		}
	}
}

func TestTraceReceiveIdentifiesRemotePeer(t *testing.T) {
	index := traceIndex{processes: map[uint32]traceProcess{5388: {basis: "所选安装包"}}}
	event := index.event("Network", 11, time.Now(), 0, map[string]string{
		"PID": "5388", "daddr": "1504118955", "dport": "20480",
		"saddr": "2847022508", "sport": "16341", "size": "240",
	})
	if event.Kind != "TCPReceive" || event.Target != "171.8.167.89:80" {
		t.Fatalf("unexpected TCP receive evidence: %+v", event)
	}
}

func TestTraceCorrelatesRenamedProgramAcrossProcessTrees(t *testing.T) {
	now := time.Now()
	i := traceIndex{
		root: 10, reports: "c:\\reports\\", processes: make(map[uint32]traceProcess),
		objects: make(map[string]string), keys: make(map[string]string),
		pending: make(map[string]traceEvent), staged: make(map[string]string),
	}
	i.event("Process", 1, now, 10, map[string]string{"ProcessID": "10", "ImageName": "C:\\inst.exe"})
	i.event("File", 12, now, 10, map[string]string{"FileObject": "object", "FileName": "C:\\download.part"})
	i.event("File", 16, now, 10, map[string]string{"Irp": "write", "FileObject": "object"})
	i.event("File", 24, now, 10, map[string]string{"Irp": "write", "Status": "0"})
	i.event("File", 27, now, 10, map[string]string{"Irp": "rename", "FileObject": "object", "FilePath": "C:\\secondary.exe"})
	i.event("File", 24, now, 10, map[string]string{"Irp": "rename", "Status": "0"})
	second := i.event("Process", 1, now, 20, map[string]string{"ProcessID": "20", "ParentProcessID": "99", "ImageName": "c:\\secondary.exe"})
	if second.Basis != "执行了关联进程写入的文件" || second.Related != "C:\\download.part" {
		t.Fatalf("second-stage process evidence: %+v", second)
	}
}
