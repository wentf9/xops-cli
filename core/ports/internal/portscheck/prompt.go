package portscheck

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
)

// PromptCore 保存交互提示请求的规范化核心字段与可选结构化消息。
type PromptCore struct {
	Title, Prompt, Subject string
	TitleMsg, BodyMsg      algebraic.Option[domi18n.Message]
	AllowEmpty, Valid      bool
}

func badPromptMsgErr(baseErr error) error {
	return domi18n.EF(baseErr, domi18n.KeyPortsPromptMsgInvalid)
}

// ValidatePromptMessage 递归严格校验可选结构化提示消息：
// 拒绝非法 UTF-8、任何控制/转义/Bidi 字符，并累计整棵嵌套消息树与规范渲染文本的字节预算，
// 确保结构化消息在构造期即满足「构造即安全」不变量（零逃生口）。
func ValidatePromptMessage(opt algebraic.Option[domi18n.Message], maxBytes int, baseErr error) error {
	msg, ok := opt.Get()
	if !ok {
		return nil
	}
	if !msg.IsValid() {
		return badPromptMsgErr(baseErr)
	}
	canon := msg.Canonical()
	if len(canon) > maxBytes || HasForbiddenControl(canon) || strings.TrimSpace(canon) == "" {
		return badPromptMsgErr(baseErr)
	}
	used := 0
	return inspectPromptMessageTree(msg, 0, maxBytes, &used, baseErr)
}

func inspectPromptMessageTree(msg domi18n.Message, depth uint8, maxBytes int, used *int, baseErr error) error {
	if !msg.IsValid() || depth > domi18n.MaxMessageDepth {
		return badPromptMsgErr(baseErr)
	}
	fb := msg.Fallback()
	if HasForbiddenControl(fb) || (depth > 0 && len(msg.Canonical()) > maxBytes) {
		return badPromptMsgErr(baseErr)
	}
	*used += len(msg.ID()) + len(fb)
	if *used > maxBytes {
		return badPromptMsgErr(baseErr)
	}
	for _, p := range msg.Params() {
		if err := inspectPromptMessageParam(p, depth, maxBytes, used, baseErr); err != nil {
			return err
		}
	}
	return nil
}

func inspectPromptMessageParam(p domi18n.Param, depth uint8, maxBytes int, used *int, baseErr error) error {
	if !p.IsValid() {
		return badPromptMsgErr(baseErr)
	}
	if p.Kind() == domi18n.ParamKindMessage {
		child, ok := p.MessageVal()
		if !ok {
			return badPromptMsgErr(baseErr)
		}
		return inspectPromptMessageTree(child, depth+1, maxBytes, used, baseErr)
	}
	text := p.FormatCanonical()
	if HasForbiddenControl(text) {
		return badPromptMsgErr(baseErr)
	}
	*used += len(text)
	if *used > maxBytes {
		return badPromptMsgErr(baseErr)
	}
	return nil
}

// BuildPromptCore 校验并脱敏交互提示文案与可选结构化消息，构造有效 PromptCore。
func BuildPromptCore(rawTitle, rawBody, rawSubject string, allowEmpty bool, titleMsg, bodyMsg algebraic.Option[domi18n.Message], baseErr error) (PromptCore, error) {
	body, e1 := SanitizeBoundedText(security.SanitizePromptText(rawBody), MaxDetailBytes, false, baseErr)
	title, e2 := SanitizeBoundedText(security.SanitizePromptText(rawTitle), MaxTokenLen, true, baseErr)
	subj, e3 := SanitizeBoundedText(security.SanitizePromptText(rawSubject), MaxTokenLen, true, baseErr)
	e4 := ValidatePromptMessage(titleMsg, MaxTokenLen, baseErr)
	e5 := ValidatePromptMessage(bodyMsg, MaxDetailBytes, baseErr)
	err := FirstErr(e1, e2, e3, e4, e5)
	return PickIf(err == nil, PromptCore{Title: title, Prompt: body, Subject: subj, TitleMsg: titleMsg, BodyMsg: bodyMsg, AllowEmpty: allowEmpty, Valid: true}, PromptCore{}), err
}

func optMsgValid(o algebraic.Option[domi18n.Message]) bool {
	m, ok := o.Get()
	return !ok || m.IsValid()
}

// OK 报告 PromptCore 是否经合法构造且全部可选结构化消息有效。
func (c PromptCore) OK() bool {
	return c.Valid && c.Prompt != "" && optMsgValid(c.TitleMsg) && optMsgValid(c.BodyMsg)
}

// Equal 比较两个有效 PromptCore 是否完全等价。
func (c PromptCore) Equal(o PromptCore) bool {
	return c.OK() && o.OK() &&
		c.Title == o.Title && c.Prompt == o.Prompt && c.Subject == o.Subject && c.AllowEmpty == o.AllowEmpty &&
		OptEqualFunc(c.TitleMsg, o.TitleMsg, domi18n.Message.Equal) &&
		OptEqualFunc(c.BodyMsg, o.BodyMsg, domi18n.Message.Equal)
}
