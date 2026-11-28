// Package portscheck 提供 core/ports 使用的纯编解码名称表、通用 JSON/文本编解码辅助与值对象边界校验工具。
// 本包仅依赖 core/domain/** 与受控标准库，严禁引入 core/ports、core/osfs、core/conc 或实现库。
package portscheck

import (
	"encoding/base64"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// 端口层边界校验上限与常量。
const (
	MaxTokenLen                 = 128
	MaxDetailBytes              = 512
	MaxEnvCount                 = 256
	MaxEnvValBytes              = 8192
	MaxKeyAlgoBytes             = 128
	MaxWireBlobBytes            = 64 * 1024
	SSHFPSHA1Bytes              = 20
	SSHFPSHA256Bytes            = 32
	ProcessInstanceEntropyBytes = 16
	MaxProcessInstanceIDLen     = 64
	MaxAuditErrorCodeLen        = 64
	TUNUnitAny                  = uint32(0x7fffffff)
	MaxTUNUnit                  = uint32(4096)

	DefaultProcessMaxOutputBytes uint64 = 1 << 20
	MaxProcessOutputBytes        uint64 = 64 << 20
	MaxProcessArgs                      = 256
)

// 全部 11 个失败关闭端口枚举的规范名称表。
const (
	NmLockMode   = "invalid,shared,exclusive"
	NmHostTrust  = "invalid,trusted,unknown,mismatch,revoked"
	NmFwdDir     = "invalid,local,remote,dynamic,tun"
	NmFwdEnd     = "invalid,tcp,unix"
	NmMuxAct     = "invalid,check,forward,cancel,exit,stop,proxy"
	NmRemType    = "invalid,regular,dir,symlink,other"
	NmAudPhase   = "invalid,denied,authorized,finalized"
	NmAudOut     = "invalid,pending,denied,succeeded,failed,canceled,escalated,aborted_by_crash,outcome_unknown"
	NmVaultState = "invalid,uninitialized,locked,unlocked"
	NmTUNMode    = "invalid,point_to_point,ethernet"
	NmPrivMethod = "invalid,sudo,su,doas"
)

// PortEnum 约束基于 uint8 的失败关闭端口枚举类型。
type PortEnum interface {
	~uint8
	IsValid() bool
	String() string
}

// FieldErr 构造绑定哨兵与字段名的非法字段值错误。
func FieldErr(sentinel error, field string) error {
	return domi18n.EF(sentinel, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", field))
}

// MissingField 构造 JSON 缺失必需字段的结构化错误。
func MissingField(baseErr error, field string) error {
	return domi18n.EF(baseErr, domi18n.KeyCommonJSONMissingField, domi18n.Str("field", field))
}

// PickIf 按布尔条件返回 yes 或 no。
func PickIf[T any](ok bool, yes, no T) T {
	if ok {
		return yes
	}
	return no
}

// Zero 返回类型 T 的零值。
func Zero[T any]() (z T) { return z }

// OrZero 当 ok 为 true 时返回 v，否则返回 T 的零值。
func OrZero[T any](ok bool, v T) T { return PickIf(ok, v, Zero[T]()) }

// SomeOpt 构造非空 Option。
func SomeOpt[T any](v T) algebraic.Option[T] { return algebraic.Some(v) }

// UnwrapOpt 提取 Option 值，缺失时返回零值。
func UnwrapOpt[T any](o algebraic.Option[T]) T { return o.OrElse(Zero[T]()) }

// OptModTime 将非零时间戳转为 UTC Option，零值转为 None。
func OptModTime(t time.Time) algebraic.Option[time.Time] {
	return PickIf(t.IsZero(), algebraic.None[time.Time](), algebraic.Some(t.UTC()))
}

// CloneSliceNilIfEmpty 克隆切片，空切片统一归一化为 nil。
func CloneSliceNilIfEmpty[S ~[]E, E any](s S) S { return PickIf(len(s) == 0, nil, slices.Clone(s)) }

// FirstErr 返回首个非 nil 错误。
func FirstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// OptEqualFunc 比较两个 Option 值是否同时为空或满足相等谓词 eq。
func OptEqualFunc[T any](a, b algebraic.Option[T], eq func(T, T) bool) bool {
	va, okA := a.Get()
	vb, okB := b.Get()
	return okA == okB && (!okA || eq(va, vb))
}

// Need 当 ok 为 false 时返回缺失字段错误，否则执行构造回调 fn。
func Need[T any](ok bool, err error, field string, fn func() (T, error)) (T, error) {
	if !ok {
		return Zero[T](), MissingField(err, field)
	}
	return fn()
}

// EnumValid 判断枚举底层码是否落在名称表 csv 的有效区间内。
func EnumValid(i uint8, csv string) bool { return i >= 1 && int(i) <= strings.Count(csv, ",") }

// EnumString 按名称表 csv 返回枚举规范名称，越界值安全回退至首项 "invalid"。
func EnumString(i uint8, csv string) string {
	p := strings.Split(csv, ",")
	return PickIf(int(i) < len(p), p[min(int(i), len(p)-1)], p[0])
}

// ParseEnum 按规范文本反查失败关闭枚举值。
func ParseEnum[T PortEnum](raw string, err error) (T, error) {
	for v := T(1); v < 255 && v.IsValid(); v++ {
		if v.String() == raw {
			return v, nil
		}
	}
	return 0, domi18n.EF(err, domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", raw))
}

// AppendValidText 当 ok 为 true 时追加规范文本至 b，否则返回 err。
func AppendValidText(b []byte, ok bool, text string, err error) ([]byte, error) {
	return PickIf(ok, append(b, text...), nil), PickIf[error](ok, nil, err)
}

// AppendEnumText 追加有效枚举值的规范文本。
func AppendEnumText[T PortEnum](b []byte, v T, err error) ([]byte, error) {
	return AppendValidText(b, v.IsValid(), v.String(), err)
}

// UnmarshalTextWithReset 执行失败关闭的文本反序列化：空接收者返回 nilErr，解析失败重置为零值。
func UnmarshalTextWithReset[T any](dst *T, zero T, text []byte, nilErr error, parse func(string) (T, error)) error {
	if dst == nil {
		return nilErr
	}
	parsed, err := parse(string(text))
	*dst = PickIf(err == nil, parsed, zero)
	return err
}

// UnmarshalEnumText 执行失败关闭的枚举文本反序列化。
func UnmarshalEnumText[T PortEnum](dst *T, t []byte, nilErr, baseErr error) error {
	return UnmarshalTextWithReset(dst, 0, t, nilErr, func(s string) (T, error) { return ParseEnum[T](s, baseErr) })
}

// UnmarshalJSONWithNullReject 统一执行失败关闭的 JSON/v2 反序列化：重置零值、拒绝 null 与未知字段并交由构造器核验。
func UnmarshalJSONWithNullReject[T, W any](dst *T, dec *jsontext.Decoder, nilErr, baseErr error, build func(W) (T, error)) error {
	if dst == nil || dec == nil {
		return nilErr
	}
	*dst = Zero[T]()
	if dec.PeekKind() == 'n' {
		_, err := dec.ReadToken()
		return FirstErr(err, domi18n.EF(baseErr, domi18n.KeyCommonJSONNullForbidden))
	}
	var wire W
	if err := jsonv2.UnmarshalDecode(dec, &wire, jsonv2.RejectUnknownMembers(true)); err != nil {
		return err
	}
	parsed, err := build(wire)
	*dst = PickIf(err == nil, parsed, Zero[T]())
	return err
}

// UnmarshalJSONReq 在严格 JSON/v2 反序列化基础上强制校验必需字段谓词 ok。
func UnmarshalJSONReq[T, W any](dst *T, dec *jsontext.Decoder, nilErr, baseErr error, field string, ok func(W) bool, fn func(W) (T, error)) error {
	return UnmarshalJSONWithNullReject(dst, dec, nilErr, baseErr, func(w W) (T, error) {
		return Need(ok(w), baseErr, field, func() (T, error) { return fn(w) })
	})
}

// MarshalValidJSON 当 valid 为 true 时以确定性模式将 wire 编码至 enc。
func MarshalValidJSON[W any](enc *jsontext.Encoder, valid bool, nilEncErr, badErr error, wire W) error {
	if enc == nil {
		return domi18n.EF(nilEncErr, domi18n.KeyCommonFieldNil, domi18n.Str("field", "encoder"))
	}
	if !valid {
		return badErr
	}
	return jsonv2.MarshalEncode(enc, wire, jsonv2.Deterministic(true))
}

// DecodeB64Strict 以严格 StdEncoding 解码 Base64 字符串。
func DecodeB64Strict(s string, baseErr error) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, domi18n.WrapS(baseErr, err, domi18n.KeyCommonBase64DecodeFailed)
	}
	return b, nil
}

// IsValidASCIIToken 校验字符串为长度 1..maxLen 的可打印非空白 ASCII（0x21..0x7E）。
func IsValidASCIIToken(raw string, maxLen int) bool {
	return len(raw) > 0 && len(raw) <= maxLen && !strings.ContainsFunc(raw, func(r rune) bool { return r < 0x21 || r > 0x7E })
}

// HasForbiddenControl 检测非法 UTF-8、控制字符、Bidi/Cf 格式字符与 Unicode 行/段分隔符。
func HasForbiddenControl(s string) bool {
	return !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
	})
}

// IsValidRFC3339Time 校验时间戳非零且 UTC 年份落在 [1, 9999] 内。
func IsValidRFC3339Time(t time.Time) bool {
	return !t.IsZero() && t.UTC().Year() >= 1 && t.UTC().Year() <= 9999
}

// NormalizeOptionalModTime 校验可选修改时间戳并归一化为去单调时钟的 UTC 时间。
func NormalizeOptionalModTime(t time.Time, baseErr error) (time.Time, error) {
	if !t.IsZero() && !IsValidRFC3339Time(t) {
		return time.Time{}, domi18n.EF(baseErr, domi18n.KeyPortsModTimeOutOfRange)
	}
	return PickIf(t.IsZero(), time.Time{}, t.UTC().Round(0)), nil
}

// SanitizeBoundedText 校验并规范化单行非敏感说明文本，拒绝非法 UTF-8、控制字符、Bidi/Cf 字符与超长输入。
func SanitizeBoundedText(raw string, maxBytes int, allowEmpty bool, baseErr error) (string, error) {
	if trimmed := strings.TrimSpace(raw); trimmed == "" {
		return "", PickIf[error](allowEmpty, nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "text")))
	} else if len(trimmed) > maxBytes || HasForbiddenControl(trimmed) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "text"))
	} else {
		return trimmed, nil
	}
}
