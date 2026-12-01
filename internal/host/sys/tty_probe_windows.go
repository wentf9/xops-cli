//go:build windows

package sys

import (
	"os"
	"runtime"

	"golang.org/x/sys/windows"
)

func probeStreamFileTTYOS(f *os.File) streamTTYProbeResult {
	if f == nil {
		return streamTTYProbeResult{}
	}
	var mode uint32
	err := windows.GetConsoleMode(windows.Handle(f.Fd()), &mode)
	runtime.KeepAlive(f)
	return streamTTYProbeResult{isTTY: err == nil}
}
