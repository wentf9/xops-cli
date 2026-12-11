//go:build unix

package sys

import (
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

func probeStreamFileTTYColsOS(f *os.File) streamTTYColsResult {
	if f == nil {
		return streamTTYColsResult{}
	}
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	runtime.KeepAlive(f)
	if err != nil || ws == nil || ws.Col == 0 {
		return streamTTYColsResult{}
	}
	return streamTTYColsResult{cols: int(ws.Col), ok: true}
}

func enableConsoleVTOutputOS(*os.File) {}
