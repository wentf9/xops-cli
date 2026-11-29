package policyeval

import (
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// PolicyProfileKind 底层连续编码与有效边界常量，由父包 gate.PolicyProfileKind 单源派生。
const (
	ProfileInvalid uint8 = iota
	ProfileDirectOperator
	ProfileStrictOperator
	ProfileStrictAgent

	ProfileMinValid = ProfileDirectOperator
	ProfileMaxValid = ProfileStrictAgent
)

// NoElicitFallback 底层连续编码与有效边界常量，由父包 gate.NoElicitFallback 单源派生。
const (
	FallbackDeny uint8 = iota
	FallbackChallenge

	FallbackMinValid = FallbackDeny
	FallbackMaxValid = FallbackChallenge
)

// ParsePolicyProfileKind 严格解析规范小写策略配置档文本。
func ParsePolicyProfileKind(raw string, errInvalid error) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "direct_operator":
		return ProfileDirectOperator, nil
	case "strict", "strict_operator":
		return ProfileStrictOperator, nil
	case "strict_agent":
		return ProfileStrictAgent, nil
	default:
		return ProfileInvalid, domi18n.EF(errInvalid, domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", raw))
	}
}

// PolicyProfileKindString 返回策略配置档底层枚举码的规范名称。
func PolicyProfileKindString(p uint8) string {
	names := [ProfileMaxValid + 1]string{
		ProfileInvalid:        "invalid",
		ProfileDirectOperator: "direct_operator",
		ProfileStrictOperator: "strict_operator",
		ProfileStrictAgent:    "strict_agent",
	}
	if int(p) < len(names) {
		return names[p]
	}
	return names[ProfileInvalid]
}

// ParseNoElicitFallback 严格解析不可交互回退策略（"deny"、"challenge"），拒绝任何放行别名。
func ParseNoElicitFallback(raw string, errInvalid error) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "deny":
		return FallbackDeny, nil
	case "challenge":
		return FallbackChallenge, nil
	default:
		return FallbackDeny, domi18n.EF(errInvalid, domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", raw))
	}
}

// NoElicitFallbackString 返回不可交互回退策略底层枚举码的规范名称。
func NoElicitFallbackString(f uint8) string {
	names := [FallbackMaxValid + 1]string{
		FallbackDeny:      "deny",
		FallbackChallenge: "challenge",
	}
	if int(f) < len(names) {
		return names[f]
	}
	return "deny(invalid)"
}

// AppendValidEnumText 在枚举有效时追加规范名称，否则返回带原始码的结构化错误。
func AppendValidEnumText(b []byte, valid bool, name string, baseErr error, raw uint8) ([]byte, error) {
	if !valid {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonValueInvalid, domi18n.Uint64("value", uint64(raw)))
	}
	return append(b, name...), nil
}

// UnmarshalEnumText 执行失败关闭的枚举文本反序列化（失败时重置为零值）。
func UnmarshalEnumText[T any](dst *T, zero T, text []byte, nilErr error, parse func(string) (T, error)) error {
	if dst == nil {
		return nilErr
	}
	parsed, err := parse(string(text))
	if err != nil {
		*dst = zero
		return err
	}
	*dst = parsed
	return nil
}
