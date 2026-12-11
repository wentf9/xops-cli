package i18n

import (
	"errors"
	"fmt"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	rootPrefix                             = "cli."
	KeyRoot              domi18n.MessageID = rootPrefix + "help"
	KeyHostSysSyscallErr domi18n.MessageID = "host.sys.syscall_failed"
	KeyHostSpecific      domi18n.MessageID = "host.specific"
)

type Localizer struct{}

func Str(k, v string) domi18n.Param      { return domi18n.Str(k, v) }
func BoundStr(k, v string) domi18n.Param { return domi18n.BoundStr(k, v) }
func NewMessage(id domi18n.MessageID, params ...domi18n.Param) domi18n.Message {
	return domi18n.NewMessageWithFallback(id, "root", params...)
}
func Sentinel(id domi18n.MessageID) error { return domi18n.SentinelWithFallback(id, "root") }
func E(id domi18n.MessageID, params ...domi18n.Param) error {
	return domi18n.NewErrorWithFallback(nil, nil, id, "root", params...)
}
func EF(s error, id domi18n.MessageID, params ...domi18n.Param) error {
	return domi18n.NewErrorWithFallback(s, nil, id, "root", params...)
}
func WrapS(s, c error, id domi18n.MessageID, params ...domi18n.Param) error {
	return domi18n.NewErrorWithFallback(s, c, id, "root", params...)
}
func (*Localizer) T(id domi18n.MessageID) string                { return "" }
func (*Localizer) TPlural(id domi18n.MessageID, n int64) string { return "" }

// 合法：属主包内 YAML 词库加载可将键字符串转换为 MessageID，且允许 errors.Join、实现匹配方法集 LocalizableView 的结构体错误与 TUI 非 CJK 符号。
func LoadKey(raw string) domi18n.MessageID {
	if raw == "" {
		return ""
	}
	return domi18n.MessageID(raw)
}

type okValStructErr struct{ msg string }

func (e okValStructErr) Error() string                      { return e.msg }
func (e okValStructErr) LocalizableView() domi18n.ErrorNode { return domi18n.ErrorNode{} }

type okPtrStructErr struct{ msg string }

func (e *okPtrStructErr) Error() string                      { return e.msg }
func (e *okPtrStructErr) LocalizableView() domi18n.ErrorNode { return domi18n.ErrorNode{} }

type okPtrErrValView struct{ msg string }

func (e *okPtrErrValView) Error() string                     { return e.msg }
func (e okPtrErrValView) LocalizableView() domi18n.ErrorNode { return domi18n.ErrorNode{} }

func allowedHelpers(e1, e2 error) error {
	_ = domi18n.NewMessage(domi18n.KeyCore)
	_ = domi18n.NewMessageWithFallback(KeyRoot, "help")
	_ = NewMessage(KeyRoot)
	_ = "─│┌┐→•—…"
	_ = okValStructErr{msg: "ok"}
	_ = &okPtrStructErr{msg: "ok"}
	_ = &okPtrErrValView{msg: "ok"}
	return errors.Join(e1, e2)
}

// 非用户边界层：internal/i18n 允许内部裸错误与自定义错误类型，但规则 1/3/4/5 仍全仓生效。
type internalStrErr string

func (e internalStrErr) Error() string { return string(e) }

type internalStructErr struct{ msg string }

func (e internalStructErr) Error() string { return e.msg }

func checkRule1Rule3AndAllowedRule2(err error, loc *Localizer) {
	_ = internalStrErr("ok")
	_ = internalStructErr{msg: "ok"}
	_ = domi18n.NewMessage(KeyRoot)     // want "禁止将 internal/i18n 声明的 MessageID 常量传入 core/domain/i18n 构造器"
	_ = loc.T(domi18n.MessageIDInvalid) // want "禁止向 i18n 构造或渲染函数传入无效标识 MessageIDInvalid"
	_ = errors.New("raw")
	_ = fmt.Errorf("wrap: %w", err)

	_ = "你好世界"          // want "禁止在生产源码中硬编码中文/CJK 字符或全角标点字面量"
	_ = `原始中文字符串`       // want "禁止在生产源码中硬编码中文/CJK 字符或全角标点字面量"
	_ = '汉'             // want "禁止在生产源码中硬编码中文/CJK 字符或全角标点字面量"
	_ = "prefix：suffix" // want "禁止在生产源码中硬编码中文/CJK 字符或全角标点字面量"
	_ = '。'             // want "禁止在生产源码中硬编码中文/CJK 字符或全角标点字面量"
	_ = "\u4e2d"        // want "禁止在生产源码中硬编码中文/CJK 字符或全角标点字面量"
	_ = "\uff01"        // want "禁止在生产源码中硬编码中文/CJK 字符或全角标点字面量"
}
