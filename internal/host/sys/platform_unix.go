//go:build unix

package sys

import (
	"os"
	"strings"
	"syscall"

	"github.com/wentf9/xops-cli/core/ports"
)

func TerminationSignals() []os.Signal {
	return []os.Signal{syscall.SIGTERM}
}

func ShutdownSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM}
}

func lookupHomeDirOverrideOS(env ports.EnvPort) string {
	if env == nil {
		return ""
	}
	if v, ok := env.LookupEnv("HOME"); ok {
		return strings.TrimSpace(v)
	}
	return ""
}
