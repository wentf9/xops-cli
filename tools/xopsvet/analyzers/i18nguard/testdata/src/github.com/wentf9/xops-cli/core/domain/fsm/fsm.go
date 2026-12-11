package fsm

import (
	"errors"
	"fmt"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type internalFSMErr string

func (e internalFSMErr) Error() string { return string(e) }

var ErrInvalidTransition = errors.New("fsm: invalid transition")

// 领域层：允许内部不变量使用 errors.New / fmt.Errorf，但规则 1/3/4/5 仍全仓生效。
func checkDomainFSM(cause error) error {
	_ = internalFSMErr("ok")
	_ = fmt.Errorf("%w: %w", ErrInvalidTransition, cause)
	_ = domi18n.NewMessage("fsm.lit")                // want "i18n.MessageID 必须源自 core/domain/i18n 或 internal/i18n 声明的常量"
	_ = domi18n.DynamicDetailError("static fsm err") // want "禁止向 DynamicDetailError 传入非空编译期字符串常量"
	_ = domi18n.Str("field", "two words")            // want "禁止向 Str\\(\"field\", ...\\) 传入含空白字符的散文常量"
	_ = "状态机禁止中文"                                    // want "禁止在生产源码中硬编码中文/CJK 字符或全角标点字面量"
	return nil
}
