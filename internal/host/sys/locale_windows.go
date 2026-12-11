//go:build windows

package sys

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// windowsLocaleNameMaxLength 对应 Win32 LOCALE_NAME_MAX_LENGTH（含末尾 UTF-16 NUL）。
const windowsLocaleNameMaxLength = 85

// detectOSLocaleTag 调用 GetUserDefaultLocaleName 前先检查 proc.Find()，避免目标符号缺失时 Call panic。
func detectOSLocaleTag() string {
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetUserDefaultLocaleName")
	if err := proc.Find(); err != nil {
		return ""
	}
	var buf [windowsLocaleNameMaxLength]uint16
	r1, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	runtime.KeepAlive(&buf)
	if r1 == 0 || r1 > uintptr(len(buf)) {
		return ""
	}
	return windows.UTF16ToString(buf[:r1])
}
