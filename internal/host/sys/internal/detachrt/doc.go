// Package detachrt 实现后台守护进程派生、一次性 AF_UNIX 握手与两阶段脱离运行期。
package detachrt

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func ignoreAlreadyClosed(err error) error {
	if err == nil || errors.Is(err, os.ErrClosed) {
		return nil
	}
	return err
}

func isClosedChan(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func mergeProcessEnv(base []string, overrides map[string]string) []string {
	out := slices.Clone(base)
	for _, k := range slices.Sorted(maps.Keys(overrides)) {
		out = append(out, k+"="+overrides[k])
	}
	return out
}

func verifyAbsExecutable(resolved string) (string, error) {
	cleaned := filepath.Clean(resolved)
	if !filepath.IsAbs(cleaned) {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "executable"))
	}
	lp, err := pathalg.ParseLocalSourcePath(cleaned)
	if err != nil || !lp.IsAbs() {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "executable"))
	}
	return cleaned, nil
}
