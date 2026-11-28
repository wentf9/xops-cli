// Package secutil 为 core/domain/security 提供无环叶级纯函数计算辅助：
// 涵盖操作系统无关 UTF-8 Glob 匹配引擎与审批提示文本清洗、节点/令牌/摘要/Nonce/时间窗口校验、
// 受保护路径作用域差分对比、规范二进制写入原语以及通用排序合并与编解码辅助。
//
// 本包恪守 core/domain/** 纯数学零副作用铁律（零 os/net/context/sync/reflect/time.Now），
// 仅依赖白名单标准库与下层纯领域包（algebraic/i18n）。
package secutil

import (
	"cmp"
	"crypto/sha256"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	// OperationIDEntropyBytes 表示 TraceID / OperationID 的原始熵字节长度。
	OperationIDEntropyBytes = 16
	// MaxOperationIDLen 表示 TraceID、OperationID 与节点标识的最大字节长度。
	MaxOperationIDLen = 128
	// SHA256DigestPrefix 表示规范 SHA-256 摘要文本前缀。
	SHA256DigestPrefix = "sha256:"
	// SHA256HexLen 表示 SHA-256 小写十六进制编码长度。
	SHA256HexLen = sha256.Size * 2
	// ApprovalNonceBytes 表示审批防重放 Nonce 的原始字节长度。
	ApprovalNonceBytes = 16
	// ApprovalNonceHexLen 表示审批 Nonce 小写十六进制编码长度。
	ApprovalNonceHexLen = ApprovalNonceBytes * 2
)

// EnumName 按 0 基索引查询枚举名称，越界时返回 fallback。
func EnumName(idx uint8, fallback string, names ...string) string {
	if int(idx) < len(names) {
		return names[idx]
	}
	return fallback
}

// AppendValidText 在有效时追加文本至 b，否则以 baseErr 与原始枚举值失败关闭。
func AppendValidText(b []byte, valid bool, text string, baseErr error, raw uint8) ([]byte, error) {
	if !valid {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonValueInvalid, domi18n.Uint64("value", uint64(raw)))
	}
	return append(b, text...), nil
}

// ParseEnumByName 按规范文本在 [lo, hi] 区间解析 uint8 枚举值。
func ParseEnumByName[T ~uint8](raw string, lo, hi, zero T, nameFn func(T) string, baseErr error) (T, error) {
	for v := lo; v <= hi; v++ {
		if nameFn(v) == raw {
			return v, nil
		}
	}
	return zero, domi18n.EF(baseErr, domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", raw))
}

// UnmarshalTextWithReset 使用 parse 解码文本；失败时重置接收者为 zero。
func UnmarshalTextWithReset[T any](dst *T, zero T, text []byte, nilErr error, parse func(string) (T, error)) error {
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

// RejectJSONNull 在自定义 UnmarshalJSONFrom 入口显式拦截 JSON null，并透传畸形前缀的底层语法错误。
func RejectJSONNull(dec *jsontext.Decoder, baseErr error) (bool, error) {
	if dec.PeekKind() != 'n' {
		return false, nil
	}
	if _, err := dec.ReadToken(); err != nil {
		return true, err
	}
	return true, domi18n.EF(baseErr, domi18n.KeyCommonJSONNullForbidden)
}

// UnmarshalJSONWithNullReject 统一实现失败关闭的 JSON/v2 反序列化：重置零值、拦截顶层 null、拒绝未知字段并构造校验值。
func UnmarshalJSONWithNullReject[T, W any](dst *T, dec *jsontext.Decoder, nilErr, baseErr error, build func(W) (T, error)) error {
	if dst == nil {
		return nilErr
	}
	var zero T
	*dst = zero
	if isNull, err := RejectJSONNull(dec, baseErr); isNull {
		return err
	}
	var wire W
	if err := jsonv2.UnmarshalDecode(dec, &wire, jsonv2.RejectUnknownMembers(true)); err != nil {
		return err
	}
	parsed, err := build(wire)
	if err != nil {
		return err
	}
	*dst = parsed
	return nil
}

// SortAndMergeByKey 按键字典序排序切片并合并同键条目，确保顺序无关的规范折叠。
func SortAndMergeByKey[T any](items []T, key func(T) string, merge func(T, T) T) []T {
	if len(items) == 0 {
		return nil
	}
	slices.SortFunc(items, func(a, b T) int { return cmp.Compare(key(a), key(b)) })
	out := make([]T, 0, len(items))
	for _, item := range items {
		if n := len(out); n > 0 && key(out[n-1]) == key(item) {
			out[n-1] = merge(out[n-1], item)
			continue
		}
		out = append(out, item)
	}
	return out
}

// MergeSortedUniqueStrings 合并两个字符串切片并产出升序去重切片。
func MergeSortedUniqueStrings(a, b []string) []string {
	merged := append(slices.Clone(a), b...)
	slices.Sort(merged)
	return slices.Compact(merged)
}

// CompareNonEmptyFirst 定义非空优先、非空按字典序升序的规范文本全序。
func CompareNonEmptyFirst(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return 1
	}
	if b == "" {
		return -1
	}
	return cmp.Compare(a, b)
}

// PickCanonicalText 在两条原因文本间按非空字典序全序确定性择优，保证格折叠满足交换/结合/幂等律。
func PickCanonicalText(a, b string) string {
	if CompareNonEmptyFirst(a, b) <= 0 {
		return a
	}
	return b
}

// PickCanonicalDenyMeta 按 (code, reason) 非空字典序全序确定性选择规范拒绝元数据。
func PickCanonicalDenyMeta(cA, rA, cB, rB string) (string, string) {
	if c := CompareNonEmptyFirst(cA, cB); c > 0 || (c == 0 && CompareNonEmptyFirst(rA, rB) > 0) {
		return cB, rB
	}
	return cA, rA
}
