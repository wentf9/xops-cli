package cli

import (
	"errors"
	"fmt"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type okValStructErr struct{ msg string }

func (e okValStructErr) Error() string                      { return e.msg }
func (e okValStructErr) LocalizableView() domi18n.ErrorNode { return domi18n.ErrorNode{} }

type okPtrStructErr struct{ msg string }

func (e *okPtrStructErr) Error() string                      { return e.msg }
func (e *okPtrStructErr) LocalizableView() domi18n.ErrorNode { return domi18n.ErrorNode{} }

type okPtrErrValView struct{ msg string }

func (e *okPtrErrValView) Error() string                     { return e.msg }
func (e okPtrErrValView) LocalizableView() domi18n.ErrorNode { return domi18n.ErrorNode{} }

type valStrErr string // want "禁止声明基于 string 的自定义错误类型 valStrErr"

func (e valStrErr) Error() string { return string(e) }

type ptrStrErr string // want "禁止声明基于 string 的自定义错误类型 ptrStrErr"

func (e *ptrStrErr) Error() string { return string(*e) }

type strWithViewErr string // want "禁止声明基于 string 的自定义错误类型 strWithViewErr"

func (e strWithViewErr) Error() string                      { return string(e) }
func (e strWithViewErr) LocalizableView() domi18n.ErrorNode { return domi18n.ErrorNode{} }

type badCLIStructErr struct{ msg string } // want "自定义错误类型 badCLIStructErr 必须在匹配的接收者方法集上实现 LocalizableView"

func (*badCLIStructErr) Error() string { return "raw struct error" }

type badNoViewStructErr struct{ msg string } // want "自定义错误类型 badNoViewStructErr 必须在匹配的接收者方法集上实现 LocalizableView"

func (e badNoViewStructErr) Error() string { return e.msg }

type badMismatchRecvErr struct{ msg string } // want "自定义错误类型 badMismatchRecvErr 必须在匹配的接收者方法集上实现 LocalizableView"

func (e badMismatchRecvErr) Error() string                       { return e.msg }
func (e *badMismatchRecvErr) LocalizableView() domi18n.ErrorNode { return domi18n.ErrorNode{} }

type fakeErrorNode struct{}

type badWrongViewRetErr struct{ msg string } // want "自定义错误类型 badWrongViewRetErr 必须在匹配的接收者方法集上实现 LocalizableView"

func (e badWrongViewRetErr) Error() string                  { return e.msg }
func (e badWrongViewRetErr) LocalizableView() fakeErrorNode { return fakeErrorNode{} }

func fullScopeCheck(e1, e2 error) error {
	_ = okValStructErr{msg: "ok"}
	_ = &okPtrStructErr{msg: "ok"}
	_ = &okPtrErrValView{msg: "ok"}
	_ = &badCLIStructErr{msg: "bad"}
	_ = errors.Join(e1, e2)
	_ = domi18n.NewMessage("cli.lit") // want "i18n.MessageID 必须源自 core/domain/i18n 或 internal/i18n 声明的常量"
	_ = errors.New("cli raw")         // want "禁止引用 errors.New"
	fn := errors.New                  // want "禁止引用 errors.New"
	_ = fn("via func value")
	_ = fmt.Errorf("cli: %w", e1) // want "禁止引用 fmt.Errorf"
	ef := fmt.Errorf              // want "禁止引用 fmt.Errorf"
	_ = ef("via func value: %w", e1)
	_ = "命令行中文" // want "禁止在生产源码中硬编码中文/CJK 字符或全角标点字面量"
	return nil
}
