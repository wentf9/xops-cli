// Package detachrt 实现 XOps v2 跨进程后台守护派生、一次性 Owner-Only AF_UNIX 握手、
// 子进程两阶段脱离控制与防僵尸回收运行期（ADR-019 D1），由父包 internal/host/sys 统一零破坏重导出。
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

func zeroVal[T any]() (z T) { return z }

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
