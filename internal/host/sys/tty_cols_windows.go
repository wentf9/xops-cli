//go:build windows

package sys

import (
	"os"
	"runtime"

	"golang.org/x/sys/windows"
)

func probeStreamFileTTYColsOS(f *os.File) streamTTYColsResult {
	if f == nil {
		return streamTTYColsResult{}
	}
	h := windows.Handle(f.Fd())
	var info windows.ConsoleScreenBufferInfo
	err := windows.GetConsoleScreenBufferInfo(h, &info)
	if err != nil {
		runtime.KeepAlive(f)
		return streamTTYColsResult{}
	}
	enableConsoleVTModeHandle(h)
	runtime.KeepAlive(f)
	cols := int(info.Window.Right - info.Window.Left + 1)
	if cols <= 0 {
		return streamTTYColsResult{}
	}
	return streamTTYColsResult{cols: cols, ok: true}
}

// enableConsoleVTOutputOS 须先经 GetConsoleScreenBufferInfo 确认输出句柄，防止将与 ENABLE_ECHO_INPUT 同位（0x0004）的 VT 标志误设至输入句柄。
func enableConsoleVTOutputOS(f *os.File) {
	if f == nil {
		return
	}
	h := windows.Handle(f.Fd())
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(h, &info); err != nil {
		runtime.KeepAlive(f)
		return
	}
	enableConsoleVTModeHandle(h)
	runtime.KeepAlive(f)
}

func enableConsoleVTModeHandle(h windows.Handle) {
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return
	}
	if mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
		return
	}
	_ = windows.SetConsoleMode(h, mode|windows.ENABLE_PROCESSED_OUTPUT|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
}
