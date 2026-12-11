package interact

import (
	"errors"
	"fmt"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type interactStrErr string

func (e interactStrErr) Error() string { return string(e) }

// 非用户边界层：internal/host/sys/interact 允许内部裸错误，但规则 1/3/4/5 仍全仓生效。
func checkInteractM2(e1, e2 error) error {
	_ = i18n.E(i18n.KeyRoot)
	_ = errors.Join(e1, e2)
	_ = interactStrErr("ok")
	_ = domi18n.NewMessage("interact.lit") // want "i18n.MessageID 必须源自 core/domain/i18n 或 internal/i18n 声明的常量"
	_ = errors.New("interact raw")
	_ = fmt.Errorf("interact: %w", e1)
	_ = "交互提示中文" // want "禁止在生产源码中硬编码中文/CJK 字符或全角标点字面量"
	return nil
}
