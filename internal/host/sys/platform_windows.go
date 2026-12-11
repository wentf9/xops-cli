//go:build windows

package sys

import (
	"os"
	"strings"

	"github.com/wentf9/xops-cli/core/ports"
)

func TerminationSignals() []os.Signal {
	return nil
}

func ShutdownSignals() []os.Signal {
	return []os.Signal{os.Interrupt}
}

func lookupHomeDirOverrideOS(env ports.EnvPort) string {
	if env == nil {
		return ""
	}
	if v, ok := env.LookupEnv("USERPROFILE"); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	if v, ok := env.LookupEnv("HOME"); ok {
		return strings.TrimSpace(v)
	}
	return ""
}
