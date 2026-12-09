package winutil

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

func FileSHA256(source string) (string, error) {
	f, err := os.Open(source)
	if err != nil {
		return "", err
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
func SystemTool(path string) string {
	return filepath.Join(os.Getenv("SystemRoot"), "System32", path)
}
func RunningProcesses() map[uint32]syscall.ProcessEntry32 {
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
