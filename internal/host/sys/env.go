package sys

import (
	"os"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

//xops:opaque
//xops:failclosed
type SystemEnv struct {
	valid bool
}

func NewSystemEnv() *SystemEnv { return &SystemEnv{valid: true} }

func (e *SystemEnv) LookupEnv(key string) (string, bool) {
	if e == nil || !e.valid || key == "" {
		return "", false
	}
	return os.LookupEnv(key)
}

func (e *SystemEnv) Environ() map[string]string {
	if e == nil || !e.valid {
		return nil
	}
	raw := os.Environ()
	out := make(map[string]string, len(raw))
	for _, kv := range raw {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			out[k] = v
		}
	}
	return out
}

func (e *SystemEnv) LookupLocalIdentity() (ports.LocalIdentityInfo, error) {
	if e == nil || !e.valid {
		return algebraic.Zero[ports.LocalIdentityInfo](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "SystemEnv"))
	}
	return lookupLocalIdentityOS()
}
