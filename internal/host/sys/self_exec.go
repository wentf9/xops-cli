package sys

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func ResolveSelfExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	cleaned := filepath.Clean(exe)
	if !filepath.IsAbs(cleaned) {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "executable"))
	}
	lp, err := pathalg.ParseLocalSourcePath(cleaned)
	if err != nil || !lp.IsAbs() {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "executable"))
	}
	return cleaned, nil
}

// IsGoTestExecutable 识别 Go 测试二进制，便于 go test 下回退进程内 KDF，避免 testing 标志解析器拒绝 --kdf-helper。
func IsGoTestExecutable(path string) bool {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return false
	}
	base := trimmed
	if idx := strings.LastIndexAny(trimmed, `/\`); idx >= 0 {
		base = trimmed[idx+1:]
	}
	lower := strings.ToLower(base)
	return strings.HasSuffix(lower, ".test") || strings.HasSuffix(lower, ".test.exe")
}

func WorkingDir() (pathalg.LocalDir, error) {
	abs, err := filepath.Abs(".")
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), err
	}
	return pathalg.ParseLocalDir(abs)
}
