package sys

import (
	"io"
	"sync"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func ProbeStreamColorCaps(w any) termstyle.StreamCaps {
	f := unwrapStreamFile(w)
	if f == nil {
		return termstyle.StreamCaps{}
	}
	return probeStreamColorCapsOS(f)
}

func PrepareConsoleColor(env ports.EnvPort, stdout, stderr io.Writer) (termstyle.HostCaps, func()) {
	envSnap := DetectColorEnv(env)
	outCaps, errCaps, restore := prepareConsoleStreamsOS(unwrapStreamFile(stdout), unwrapStreamFile(stderr))
	return termstyle.HostCaps{
		Env:    envSnap,
		Stdout: outCaps,
		Stderr: errCaps,
	}, wrapIdempotentRestore(restore)
}

func noopColorRestore() {}

func wrapIdempotentRestore(fn func()) func() {
	if fn == nil {
		return noopColorRestore
	}
	var once sync.Once
	return func() {
		once.Do(fn)
	}
}
