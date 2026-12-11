//go:build !unix && !windows

package sys

import (
	"os"

	"github.com/wentf9/xops-cli/internal/termstyle"
)

func probeStreamColorCapsOS(*os.File) termstyle.StreamCaps {
	return termstyle.StreamCaps{}
}

func prepareConsoleStreamsOS(_, _ *os.File) (termstyle.StreamCaps, termstyle.StreamCaps, func()) {
	return termstyle.StreamCaps{}, termstyle.StreamCaps{}, noopColorRestore
}
