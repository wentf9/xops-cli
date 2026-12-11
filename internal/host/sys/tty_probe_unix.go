//go:build unix

package sys

import (
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

func probeStreamFileTTYOS(f *os.File) streamTTYProbeResult {
	if f == nil {
		return streamTTYProbeResult{}
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), TermiosReadIoctl)
	runtime.KeepAlive(f)
	return streamTTYProbeResult{isTTY: err == nil}
}
