// Package optparse 为 core/domain/option 提供无环叶级纯函数辅助：
// 涵盖已注册 OpenSSH 选项元数据表、指令词法分词与引号解析、% token 与协议级 %C SHA-1 哈希、
// OpenSSH 时长/端口/布尔/算法/环境变量/路径/跳板主机解析，以及通用编解码辅助函数。
//
// 本包恪守 core/domain/** 纯数学零副作用铁律（零 os/net/context/sync/reflect），
// 仅依赖白名单标准库（含 archbound 放行的 crypto/sha1）与下层纯领域包（algebraic/i18n/netaddr）。
package optparse

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxCmdLen 限制 ProxyCommand / LocalCommand 单行命令模板最大字节长度。
	MaxCmdLen = 4096
	// MaxTokenLen 限制用户名、主机名、路径与环境模式等常规令牌的最大字节长度。
	MaxTokenLen = 512
	// MaxAlgoNameLen 限制单个 SSH 加密算法名称的最大字节长度。
	MaxAlgoNameLen = 128
	// AllowedPathPercentTokens 为 IdentityFile / CertificateFile / ControlPath 允许的 % 占位符白名单。
	AllowedPathPercentTokens = "%CdhijLlnpru"
	// AllowedLocalCmdPercentTokens 为 LocalCommand 专属放行 %T 的 % 占位符白名单。
	AllowedLocalCmdPercentTokens = "%CdhijLlnpruT"
	// AllowedProxyCmdPercentTokens 为 ProxyCommand 允许的 ssh_config(5) 占位符白名单（严格拒绝 %T）。
	AllowedProxyCmdPercentTokens = "%hnpr"
	// ForbiddenHopShellChars 为用户名与 ProxyJump 跳板目标禁止出现的 Shell 元字符集。
	ForbiddenHopShellChars = ";|&$`\\<>(){}!'\"*?"
)

// HasForbiddenControlChar 阻断非法 UTF-8、控制字符、行/段分隔符与全部 Unicode Cf 格式/双向/零宽/标签字符。
func HasForbiddenControlChar(s string) bool {
	return !utf8.ValidString(s) || strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
	}) >= 0
}

// HasAnySpaceOrControl 报告字符串是否包含空白字符或任意被禁止的控制/格式字符。
func HasAnySpaceOrControl(s string) bool {
	return HasForbiddenControlChar(s) || strings.IndexFunc(s, unicode.IsSpace) >= 0
}

// IsNoneKeyword 报告字符串是否大小写无关地等于 OpenSSH 保留字 "none"。
func IsNoneKeyword(s string) bool { return strings.EqualFold(s, "none") }

// IsASCIIAlphaNum 报告字节是否为 ASCII 字母或数字。
func IsASCIIAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// IsAllASCIIDigits 报告字符串是否全部由 ASCII 十进制数字构成。
func IsAllASCIIDigits(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' }) < 0
}

// IsValidEnvName 校验 POSIX 环境变量名语法（非空、长度不超限、首字符非数字、仅 ASCII 字母/数字/下划线）。
func IsValidEnvName(name string) bool {
	return len(name) > 0 && len(name) <= MaxTokenLen && (name[0] < '0' || name[0] > '9') &&
		strings.IndexFunc(name, func(r rune) bool { return r > 127 || (!IsASCIIAlphaNum(byte(r)) && r != '_') }) < 0
}

// HasValidTemplateTokens 校验模板字符串中的所有 % 占位符与可选 ${ENV} 引用是否均在允许集合内。
func HasValidTemplateTokens(raw, allowedPercent string, allowEnv bool) bool {
	for i := 0; i < len(raw); {
		if raw[i] == '%' {
			if i+1 >= len(raw) || strings.IndexByte(allowedPercent, raw[i+1]) < 0 {
				return false
			}
			i += 2
			continue
		}
		if allowEnv && strings.HasPrefix(raw[i:], "${") {
			relEnd := strings.IndexByte(raw[i+2:], '}')
			if relEnd <= 0 || !IsValidEnvName(raw[i+2:i+2+relEnd]) {
				return false
			}
			i += relEnd + 3
			continue
		}
		i++
	}
	return true
}

// ValidateTemplateTokens 校验模板占位符并在非法时返回调用方指定的哨兵错误。
func ValidateTemplateTokens(raw, allowedPercent string, allowEnv bool, errInvalid error) error {
	if !HasValidTemplateTokens(raw, allowedPercent, allowEnv) {
		return errInvalid
	}
	return nil
}

// EnumName 按 1 基索引查询枚举名称，越界时返回空串。
func EnumName(idx uint8, names ...string) string {
	if idx > 0 && int(idx) <= len(names) {
		return names[idx-1]
	}
	return ""
}

// EnumNameOr 按 1 基索引查询枚举名称，越界时返回 fallback。
func EnumNameOr(idx uint8, fallback string, names ...string) string {
	if s := EnumName(idx, names...); s != "" {
		return s
	}
	return fallback
}

// FoldMonoid 按从左到右顺序将幺半群二元运算折叠到切片全部元素上。
func FoldMonoid[T any](zero T, combine func(T, T) T, items []T) T {
	for _, item := range items {
		zero = combine(zero, item)
	}
	return zero
}

// AppendValidText 在值有效时将其规范文本追加至 b，否则失败关闭返回 err。
func AppendValidText(b []byte, text string, valid bool, err error) ([]byte, error) {
	if !valid {
		return nil, err
	}
	return append(b, text...), nil
}

// UnmarshalTextVia 使用解析器反序列化文本值对象；失败时将接收者重置为零值。
func UnmarshalTextVia[T any](dst *T, text []byte, nilErr error, parse func(string) (T, error)) error {
	if dst == nil {
		return nilErr
	}
	v, err := parse(string(text))
	if err != nil {
		var zero T
		*dst = zero
		return err
	}
	*dst = v
	return nil
}

// UnmarshalNullableJSON 解码可为 JSON null 的值对象；null 或错误时均重置为 unset()。
func UnmarshalNullableJSON[T, W any](dst *T, dec *jsontext.Decoder, nilErr error, unset func() T, decode func(W) (T, error)) error {
	if dst == nil || dec == nil {
		return nilErr
	}
	*dst = unset()
	if dec.PeekKind() == 'n' {
		_, err := dec.ReadToken()
		return err
	}
	var wire W
	err := jsonv2.UnmarshalDecode(dec, &wire)
	if err == nil {
		*dst, err = decode(wire)
	}
	if err != nil {
		*dst = unset()
	}
	return err
}

// MarshalNullOrWire 在未设置时输出 JSON null，否则校验有效性并编码 wire。
func MarshalNullOrWire[W any](enc *jsontext.Encoder, isNull, valid bool, badErr error, wire W) error {
	if isNull {
		return enc.WriteToken(jsontext.Null)
	}
	if !valid {
		return badErr
	}
	return jsonv2.MarshalEncode(enc, wire)
}

// DecodeOpt 在 raw 非空时调用 parse 解码，空串时返回零值与 nil 错误。
func DecodeOpt[T any](raw string, parse func(string) (T, error)) (z T, err error) {
	if raw != "" {
		return parse(raw)
	}
	return z, nil
}

// DedupItem 约束可保序去重追加的不可变值对象接口。
type DedupItem[T any] interface {
	IsValid() bool
	Equal(T) bool
	String() string
}

// BuildDedupSlice 校验并按首次出现顺序去重切片元素。
func BuildDedupSlice[T DedupItem[T]](items []T, badErr error) ([]T, error) {
	out := make([]T, 0, len(items))
	for _, it := range items {
		if !it.IsValid() {
			return nil, badErr
		}
		if !containsDedup(out, it) {
			out = append(out, it)
		}
	}
	return out, nil
}

// ComposeDedupSlice 将低优先级切片按保序去重语义追加至高优先级切片末尾（严格满足结合律）。
func ComposeDedupSlice[T DedupItem[T]](hi, lo []T) []T {
	out := make([]T, len(hi), len(hi)+len(lo))
	copy(out, hi)
	for _, it := range lo {
		if !containsDedup(out, it) {
			out = append(out, it)
		}
	}
	return out
}

// ParseDedupSlice 批量解析并保序去重字符串列表。
func ParseDedupSlice[T DedupItem[T]](raws []string, badErr error, parse func(string) (T, error)) ([]T, error) {
	items := make([]T, len(raws))
	for i, r := range raws {
		v, err := parse(r)
		if err != nil {
			return nil, err
		}
		items[i] = v
	}
	return BuildDedupSlice(items, badErr)
}

// FormatDedupSlice 将有效元素切片格式化为规范字符串副本（空时返回 nil）。
func FormatDedupSlice[T DedupItem[T]](items []T) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.String()
	}
	return out
}

func containsDedup[T DedupItem[T]](list []T, target T) bool {
	for _, it := range list {
		if it.Equal(target) {
			return true
		}
	}
	return false
}
