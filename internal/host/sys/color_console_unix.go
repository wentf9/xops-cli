//go:build unix

package sys

import (
	"os"

	"github.com/wentf9/xops-cli/internal/termstyle"
)

func probeStreamColorCapsOS(f *os.File) termstyle.StreamCaps {
	if f == nil {
		return termstyle.StreamCaps{}
	}
	isTTY := probeStreamFileTTYOS(f).isTTY
	return termstyle.StreamCaps{
		IsTTY:     isTTY,
		VTEnabled: isTTY,
	}
}

func prepareConsoleStreamsOS(stdout, stderr *os.File) (termstyle.StreamCaps, termstyle.StreamCaps, func()) {
	return probeStreamColorCapsOS(stdout), probeStreamColorCapsOS(stderr), noopColorRestore
}
