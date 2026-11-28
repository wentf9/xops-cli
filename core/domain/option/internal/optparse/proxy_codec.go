package optparse

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

// HopParts 承载单个已校验 ProxyJump 跳板目标的规范化拆解字段。
type HopParts struct {
	User, Host, Raw string
	Port            uint16
}

// ParseOriginalHostRaw 校验并规范化原始主机名、IP 或 OpenSSH 别名，同时返回可选的 CanonicalHost。
func ParseOriginalHostRaw(raw string, baseErr error) (string, algebraic.Option[netaddr.CanonicalHost], error) {
	var none algebraic.Option[netaddr.CanonicalHost]
	if raw == "" || len(raw) > MaxTokenLen || HasAnySpaceOrControl(raw) {
		return "", none, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "original_host"), domi18n.BoundStr("value", raw))
	}
	if ch, err := netaddr.ParseCanonicalHost(raw); err == nil && ch.IsIP() {
		return ch.String(), algebraic.Some(ch), nil
	}
	h, err := ParsePlainHostOrAlias(raw, raw, baseErr)
	if err != nil {
		return "", none, err
	}
	if ch, err := netaddr.ParseCanonicalHost(h); err == nil {
		return h, algebraic.Some(ch), nil
	}
	return h, none, nil
}

// ValidateSanitizedCmd 校验单行命令模板（ProxyCommand / LocalCommand）的字符集与占位符白名单。
func ValidateSanitizedCmd(raw string, baseErr, percentErr error) (string, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" || len(t) > MaxCmdLen || IsNoneKeyword(t) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "command"))
	}
	if err := ValidateTemplateTokens(t, AllowedPathPercentTokens, false, percentErr); err != nil {
		return "", domi18n.WrapSentinel(baseErr, err)
	}
	return t, nil
}

// TrimProxyDirective 校验非空代理指令并识别 "none" 关键字。
func TrimProxyDirective(raw, name string, baseErr error) (string, bool, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" {
		return "", false, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", name), domi18n.BoundStr("value", raw))
	}
	return t, IsNoneKeyword(t), nil
}

// ParseProxyJumpDirective 解析 ProxyJump 指令文本（"none" 或逗号分隔的跳板列表）。
func ParseProxyJumpDirective(raw string, baseErr, invalidOptErr error) (isNone bool, hops []HopParts, err error) {
	t, none, err := TrimProxyDirective(raw, "ProxyJump", baseErr)
	if err != nil || none {
		return none, nil, err
	}
	for part := range strings.SplitSeq(t, ",") {
		u, h, canon, port, pErr := ParseHopTargetRaw(part, baseErr, invalidOptErr)
		if pErr != nil {
			return false, nil, pErr
		}
		hops = append(hops, HopParts{User: u, Host: h, Raw: canon, Port: port})
	}
	return false, hops, nil
}

// ValidateAlgoSets 校验 EffectivePolicy 的四组算法切片非空且全部合法。
func ValidateAlgoSets(raw [4][]string, invalidAlgoErr, emptyAlgoErr error) ([4][]string, error) {
	var sets [4][]string
	for i, s := range raw {
		list, err := ValidateAlgoSlice(s, false, invalidAlgoErr)
		if err != nil {
			return sets, err
		}
		if len(list) == 0 {
			return sets, emptyAlgoErr
		}
		sets[i] = list
	}
	return sets, nil
}

// DecodeAlgoOpCode 校验并解析 JSON wire 中的算法算子名称。
func DecodeAlgoOpCode(op string, tokenCount int, baseErr error) (uint8, error) {
	if op == "unset" && tokenCount == 0 {
		return AlgoOpUnset, nil
	}
	code, ok := map[string]uint8{"exact": AlgoOpExact, "append": AlgoOpAppend, "remove": AlgoOpRemove, "prepend": AlgoOpPrepend}[op]
	if !ok || tokenCount == 0 {
		return AlgoOpUnset, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "op"), domi18n.BoundStr("value", op))
	}
	return code, nil
}
