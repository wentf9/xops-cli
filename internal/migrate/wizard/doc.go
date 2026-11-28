// Package wizard 实现 XOps v2 独立迁移工具（cmd/xops-migrate）的 TTY 交互向导、
// 非交互/CI 分层 Fail-Closed 决策器、旧环境变量探测与双语/规范 JSON/v2 报告引擎。
//
// 本包归属 LayerMigrate（只出不进编译期隔离层），严格恪守零明文接触、零 os/exec、
// 零直接 os.Getenv/os.Stdin 及 100% 延迟本地化铁律。
package wizard

import (
	"io"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

// 本包导出的不可变向导哨兵错误，均通过根模块 i18n.Sentinel 声明（零 CoreKeys 变更）。
var (
	// ErrNonInteractiveBlocked 表示非交互/CI/--json 模式或遇到不可自动修复项时按 Fail-Closed 阻断迁移。
	ErrNonInteractiveBlocked = i18n.Sentinel(i18n.KeyMigrateWizardNonInteractiveBlocked)
	// ErrCanceled 表示用户在 TTY 交互向导中主动拒绝、取消或中断输入。
	ErrCanceled = i18n.Sentinel(i18n.KeyMigrateWizardCanceled)
)

const (
	// maxWizardRounds 限制 TTY 交互向导重跑纯转换引擎的最大安全轮次，防止异常配置触发死循环。
	maxWizardRounds = 8
	// maxPromptAttempts 限制单次交互询问接受无效输入后的最大重试次数。
	maxPromptAttempts = 5
	// maxPromptLineBytes 限制单行交互输入最大字节数，避免无界内存读取。
	maxPromptLineBytes = 4096
)

func ensureLocalizer(loc *i18n.Localizer) *i18n.Localizer {
	if loc != nil && loc.IsValid() {
		return loc
	}
	if def, err := i18n.DefaultLocalizer(); err == nil && def.IsValid() {
		return def
	}
	return nil
}

func safeWriter(w io.Writer) io.Writer {
	if w == nil {
		return io.Discard
	}
	return w
}

func isInteractiveSession(interactive, jsonOutput bool, prompter Prompter) bool {
	return interactive && !jsonOutput && prompter != nil && prompter.IsInteractive()
}

func wrapBlockedError(rep transform.MigrationReport) error {
	if blockErr := rep.BlockingError(); blockErr != nil {
		return domi18n.WrapSentinel(ErrNonInteractiveBlocked, blockErr)
	}
	return ErrNonInteractiveBlocked
}
