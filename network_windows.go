package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type connection struct {
	Process         string `json:"process,omitempty"`
	PID             uint32 `json:"pid"`
	Remote          string `json:"remote"`
	InstallerFamily bool   `json:"installer_family"`
}

type networkChanges struct {
	Connections   []connection `json:"connections"`
	FailedSamples int          `json:"failed_samples"`
}

type installObservations struct {
	Network        networkChanges
	Temporary      []fileDelta
	TemporaryIssue string
}

func tcpConnections() (map[connection]struct{}, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, systemTool("netstat.exe"), "-ano", "-p", "tcp")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	data, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	// Windows netstat selects IPv4 and IPv6 separately with -p.
	cmd6 := exec.CommandContext(ctx, systemTool("netstat.exe"), "-ano", "-p", "tcpv6")
	cmd6.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	v6, err := cmd6.Output()
	result := parseTCP(string(data) + "\n" + string(v6))
	return result, err
}

func parseTCP(data string) map[connection]struct{} {
	result := map[connection]struct{}{}
	for line := range strings.SplitSeq(data, "\n") {
		f := strings.Fields(line)
		if len(f) != 5 || f[0] != "TCP" {
			continue
		}
		host, port, err := net.SplitHostPort(f[2])
		if err != nil || port == "0" {
			continue
		}
		ip := net.ParseIP(strings.SplitN(host, "%", 2)[0])
		if ip == nil || ip.IsUnspecified() || ip.IsLoopback() {
			continue
		}
		pid, err := strconv.ParseUint(f[4], 10, 32)
		if err == nil && pid != 0 {
			result[connection{PID: uint32(pid), Remote: f[2]}] = struct{}{}
		}
	}
	return result
}

func runningProcesses() map[uint32]syscall.ProcessEntry32 {
	result := map[uint32]syscall.ProcessEntry32{}
	handle, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return result
	}
	defer syscall.CloseHandle(handle)
	var item syscall.ProcessEntry32
	item.Size = uint32(unsafe.Sizeof(item))
	for err := syscall.Process32First(handle, &item); err == nil; err = syscall.Process32Next(handle, &item) {
		result[item.ProcessID] = item
	}
	return result
}

func processImage(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var buffer [32768]uint16
	size := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(h, 0, &buffer[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buffer[:size])
}

func observeInstallation(installer, reports string) (func(uint32), func() installObservations) {
	baseline, baseErr := tcpConnections()
	tempRoot := os.TempDir()
	tempRoots := []scanRoot{{path: tempRoot}}
	tempBaseline := captureDisk(tempRoots, reports)
	stopWatching := watchTempFiles(tempRoot, reports)
	baselineProcesses := runningProcesses()
	installerName := filepath.Base(installer)
	var launched atomic.Uint32
	stop := make(chan struct{})
	done := make(chan installObservations, 1)
	go func() {
		result := networkChanges{Connections: []connection{}}
		if baseErr != nil {
			result.FailedSamples++
		}
		found := map[connection]connection{}
		tempFiles := map[string]fileFact{}
		var latestTemp diskSnapshot
		family := map[uint32]bool{}
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		sample := func() {
			if pid := launched.Load(); pid != 0 {
				family[pid] = true
			}
			latestTemp = captureDisk(tempRoots, reports)
			for key, file := range latestTemp.entries {
				if _, alreadyExisted := tempBaseline.entries[key]; !alreadyExisted && !file.dir && !tempBaseline.obscured(key) {
					tempFiles[key] = file
				}
			}
			processes := runningProcesses()
			for pid, process := range processes {
				if _, wasRunning := baselineProcesses[pid]; wasRunning || family[pid] ||
					!strings.EqualFold(installerName, syscall.UTF16ToString(process.ExeFile[:])) {
					continue
				}
				if image := processImage(pid); image != "" && strings.EqualFold(filepath.Clean(image), installer) {
					family[pid] = true
				}
			}
			for pid := range processes {
				for ancestor, steps := pid, 0; ancestor != 0 && steps < 64; steps++ {
					if family[ancestor] {
						family[pid] = true
						break
					}
					ancestor = processes[ancestor].ParentProcessID
				}
			}
			current, err := tcpConnections()
			if err != nil {
				result.FailedSamples++
			}
			for socket := range current {
				if _, existing := baseline[socket]; existing {
					continue
				}
				entry := found[socket]
				entry.PID, entry.Remote = socket.PID, socket.Remote
				if p, ok := processes[socket.PID]; ok && entry.Process == "" {
					entry.Process = syscall.UTF16ToString(p.ExeFile[:])
				}
				entry.InstallerFamily = entry.InstallerFamily || family[socket.PID]
				found[socket] = entry
			}
		}
		for {
			select {
			case <-ticker.C:
				sample()
			case <-stop:
				sample()
				result.Connections = slices.Collect(func(yield func(connection) bool) {
					for _, entry := range found {
						if !yield(entry) {
							return
						}
					}
				})
				sort.Slice(result.Connections, func(i, j int) bool {
					a, b := result.Connections[i], result.Connections[j]
					if a.InstallerFamily != b.InstallerFamily {
						return a.InstallerFamily
					}
					if a.Process != b.Process {
						return a.Process < b.Process
					}
					return a.Remote < b.Remote
				})
				watched := stopWatching()
				observed := map[string]fileDelta{}
				for key, file := range tempFiles {
					if _, stillPresent := latestTemp.entries[key]; !stillPresent && !latestTemp.obscured(key) {
						observed[key] = fileDelta{Path: file.path, Kind: "出现后消失", AfterBytes: file.size}
					}
				}
				for key, path := range watched.vanished {
					if _, stillPresent := latestTemp.entries[key]; stillPresent || latestTemp.obscured(key) {
						continue
					}
					item := observed[key]
					item.Path, item.Kind, item.Evidence = path, "出现后消失", "目录事件"
					observed[key] = item
				}
				temporary := make([]fileDelta, 0, len(observed))
				for _, item := range observed {
					temporary = append(temporary, item)
				}
				sort.Slice(temporary, func(i, j int) bool { return temporary[i].Path < temporary[j].Path })
				observation := installObservations{Network: result, Temporary: temporary}
				if watched.issue != nil {
					observation.TemporaryIssue = watched.issue.Error()
				}
				done <- observation
				return
			}
		}
	}()
	return launched.Store, func() installObservations { close(stop); return <-done }
}
