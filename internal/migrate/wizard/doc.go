// Package wizard 实现迁移工具的 TTY 交互向导、非交互 Fail-Closed 决策器、旧环境变量提示与双语/JSON 报告渲染。
package wizard

import (
	"io"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

var (
	ErrNonInteractiveBlocked = i18n.Sentinel(i18n.KeyMigrateWizardNonInteractiveBlocked)
	ErrCanceled              = i18n.Sentinel(i18n.KeyMigrateWizardCanceled)
)

const (
	maxWizardRounds    = 8
	maxPromptAttempts  = 5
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
