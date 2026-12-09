package audit

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"setup-audit/internal/winutil"
)

const (
	shellKeepProcess = 0x00000040
	shellNoAsync     = 0x00000100
)

var (
	shellExecuteEx         = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")
	createProcessWithToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateProcessWithTokenW")
)

// Layout must match SHELLEXECUTEINFOW, including reserved fields.
type shellExecuteInfo struct {
	size       uint32
	mask       uint32
	window     windows.Handle
	verb       *uint16
	file       *uint16
	parameters *uint16
	directory  *uint16
	show       int32
	instance   windows.Handle
	idList     uintptr
	class      *uint16
	classKey   windows.Handle
	hotKey     uint32
	icon       windows.Handle
	process    windows.Handle
}

func installerCommand(path string) (file, parameters string) {
	if strings.EqualFold(filepath.Ext(path), ".msi") {
		return winutil.SystemTool("msiexec.exe"), "/i " + syscall.EscapeArg(path) + " /norestart"
	}
	return path, ""
}

func startInstaller(path string) (windows.Handle, error) {
	executable, args := installerCommand(path)
	directory := filepath.Dir(path)
	if IsSetupAudit {
		if process, err := startWithoutElevation(executable, args, directory); err == nil {
			return process, nil
		}
	}
	process, err := LaunchShell(executable, args, directory, "")
	if err != nil {
		return 0, fmt.Errorf("无法启动安装包 %s：%w", filepath.Base(path), err)
	}
	return process, nil
}

func startWithoutElevation(executable, args, directory string) (windows.Handle, error) {
	file, err := windows.UTF16PtrFromString(executable)
	if err != nil {
		return 0, err
	}
	command, err := windows.UTF16FromString(syscall.EscapeArg(executable) + " " + args)
	if err != nil {
		return 0, err
	}
	dir, err := windows.UTF16PtrFromString(directory)
	if err != nil {
		return 0, err
	}
	startup := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var info windows.ProcessInformation
	if !windows.GetCurrentProcessToken().IsElevated() {
		if err := windows.CreateProcess(file, &command[0], nil, nil, false, 0, nil, dir, &startup, &info); err != nil {
			return 0, err
		}
	} else {
		token, err := desktopUserToken()
		if err != nil {
			return 0, err
		}
		defer token.Close()
		ok, _, callErr := createProcessWithToken.Call(uintptr(token), 0, uintptr(unsafe.Pointer(file)),
			uintptr(unsafe.Pointer(&command[0])), 0, 0, uintptr(unsafe.Pointer(dir)),
			uintptr(unsafe.Pointer(&startup)), uintptr(unsafe.Pointer(&info)))
		runtime.KeepAlive(command)
		if ok == 0 {
			return 0, callErr
		}
	}
	windows.CloseHandle(info.Thread)
	return info.Process, nil
}

func desktopUserToken() (windows.Token, error) {
	window := windows.GetShellWindow()
	if window == 0 {
		return 0, fmt.Errorf("未找到当前桌面的 Windows Shell")
	}
	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(window, &pid); err != nil {
		return 0, err
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(process)
	var shell, primary windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &shell); err != nil {
		return 0, err
	}
	defer shell.Close()
	if shell.IsElevated() {
		return 0, fmt.Errorf("当前桌面没有可用的普通权限令牌")
	}
	err = windows.DuplicateTokenEx(shell, windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE|windows.TOKEN_ASSIGN_PRIMARY,
		nil, windows.SecurityImpersonation, windows.TokenPrimary, &primary)
	return primary, err
}

func LaunchShell(executable, args, workingDir, action string) (windows.Handle, error) {
	file, err := windows.UTF16PtrFromString(executable)
	if err != nil {
		return 0, err
	}
	parameters, err := windows.UTF16PtrFromString(args)
	if err != nil {
		return 0, err
	}
	var directory, verb *uint16
	if workingDir != "" {
		directory, err = windows.UTF16PtrFromString(workingDir)
		if err != nil {
			return 0, err
		}
	}
	if action != "" {
		verb, err = windows.UTF16PtrFromString(action)
		if err != nil {
			return 0, err
		}
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// S_FALSE also succeeds and still requires a matching CoUninitialize.
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED|windows.COINIT_DISABLE_OLE1DDE); err != nil && err != syscall.Errno(1) {
		return 0, fmt.Errorf("初始化 Windows Shell 失败：%w", err)
	}
	defer windows.CoUninitialize()
	request := shellExecuteInfo{
		size: uint32(unsafe.Sizeof(shellExecuteInfo{})), mask: shellKeepProcess | shellNoAsync,
		verb: verb, file: file, parameters: parameters, directory: directory, show: windows.SW_SHOWNORMAL,
	}
	ok, _, callErr := shellExecuteEx.Call(uintptr(unsafe.Pointer(&request)))
	runtime.KeepAlive(&request)
	if ok == 0 {
		return 0, callErr
	}
	return request.process, nil
}

func waitForInstaller(process windows.Handle) *int {
	if process == 0 {
		return nil
	}
	defer windows.CloseHandle(process)
	state, err := windows.WaitForSingleObject(process, windows.INFINITE)
	if err != nil || state != windows.WAIT_OBJECT_0 {
		return nil
	}
	var code uint32
	if err := windows.GetExitCodeProcess(process, &code); err != nil {
		return nil
	}
	exit := int(int32(code))
	return &exit
}
