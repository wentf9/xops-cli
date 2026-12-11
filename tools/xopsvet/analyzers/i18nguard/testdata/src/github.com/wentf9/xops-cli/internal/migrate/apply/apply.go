package apply

import (
	"errors"
	"fmt"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type internalApplyErr struct{ msg string }

func (e *internalApplyErr) Error() string { return e.msg }

var ErrOutcomeUnknown = domi18n.Sentinel(domi18n.KeyCore)

// 非 wizard 迁移内部层：允许裸 errors.New / fmt.Errorf 与内部自定义错误，但规则 1/3/4/5 仍生效。
func checkApplyNonBoundary(e error) error {
	_ = &internalApplyErr{msg: "ok"}
	_ = errors.New("apply internal raw")
	_ = fmt.Errorf("apply: %w", e)
	_ = domi18n.NewMessage("apply.lit")                          // want "i18n.MessageID 必须源自 core/domain/i18n 或 internal/i18n 声明的常量"
	_ = domi18n.DynamicDetailError("static apply detail")        // want "禁止向 DynamicDetailError 传入非空编译期字符串常量"
	_ = domi18n.EF(ErrOutcomeUnknown, domi18n.KeyCommonOpFailed) // want "禁止对安全红线哨兵 ErrOutcomeUnknown 在 EF 中使用泛化弱模板"
	_ = domi18n.Str("reason", "static_reason")                   // want "禁止向 Str\\(\"reason\", ...\\) 传入非空编译期字符串常量"
	_ = "迁移执行层禁止中文"                                              // want "禁止在生产源码中硬编码中文/CJK 字符或全角标点字面量"
	return nil
}
