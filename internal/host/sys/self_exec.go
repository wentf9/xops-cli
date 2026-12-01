package sys

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ResolveSelfExecutable 解析并校验当前正在运行的 xops 可执行文件绝对路径（Linux/macOS/Windows/FreeBSD 原生可用，零 cgroup 依赖），
// 供组合根构造隔离 KDF 子进程（--kdf-helper）等受控自派发规格；路径非法或非绝对路径时严格失败关闭。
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

// IsGoTestExecutable 判定可执行文件路径是否为 Go 测试二进制（*.test 或 *.test.exe），
// 用于在 go test 进程内自动回退进程内 Argon2id KDF，避免 Go testing 标志解析器拒绝 --kdf-helper。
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
