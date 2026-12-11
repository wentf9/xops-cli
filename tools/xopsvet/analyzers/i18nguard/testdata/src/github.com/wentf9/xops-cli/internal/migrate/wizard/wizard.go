package wizard

import (
	"errors"
	"fmt"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type badWizardErr string // want "禁止声明基于 string 的自定义错误类型 badWizardErr"

func (e badWizardErr) Error() string { return string(e) }

func checkWizardBoundary(e error) error {
	_ = i18n.E(i18n.KeyRoot)
	_ = badWizardErr("bad")
	_ = domi18n.NewMessage("wizard.lit") // want "i18n.MessageID 必须源自 core/domain/i18n 或 internal/i18n 声明的常量"
	_ = errors.New("wizard raw")         // want "禁止引用 errors.New"
	_ = fmt.Errorf("wizard: %w", e)      // want "禁止引用 fmt.Errorf"
	_ = "向导中文"                           // want "禁止在生产源码中硬编码中文/CJK 字符或全角标点字面量"
	return nil
}
