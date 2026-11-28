package secutil

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// BindingParam 表示按 Key 规范排序后的单个操作绑定参数键值对。
type BindingParam struct {
	Key, Value string
}

// CompareValidity 定义有效性全序（无效值排在有效值之前）。
func CompareValidity(a, b bool) int {
	if a == b {
		return 0
	}
	if !a {
		return -1
	}
	return 1
}

// CompareToken 定义令牌全序（空串无效值排在最前，非空按字典序）。
func CompareToken(a, b string) int {
	if a == "" || b == "" {
		return CompareValidity(a != "", b != "")
	}
	return cmp.Compare(a, b)
}

// AppendValidToken 在 val 非空时追加至 b，否则失败关闭返回 baseErr。
func AppendValidToken(b []byte, val string, baseErr error) ([]byte, error) {
	if val == "" {
		return nil, baseErr
	}
	return append(b, val...), nil
}

// ParseToken 校验可打印非空白 ASCII 令牌（长度 1..MaxOperationIDLen）。
func ParseToken(raw string, baseErr error) (string, error) {
	if !IsValidASCIIToken(raw, MaxOperationIDLen) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", raw))
	}
	return raw, nil
}

// ReadExact16Bytes 从显式注入熵源精确读取 16 字节原始熵。
func ReadExact16Bytes(entropy io.Reader, nilEntropyErr error) ([OperationIDEntropyBytes]byte, error) {
	var buf [OperationIDEntropyBytes]byte
	if entropy == nil {
		return buf, nilEntropyErr
	}
	if _, err := io.ReadFull(entropy, buf[:]); err != nil {
		return [OperationIDEntropyBytes]byte{}, err
	}
	return buf, nil
}

// ReadHexID 从显式注入熵源读取 16 字节并编码为 32 位小写十六进制标识。
func ReadHexID(entropy io.Reader, baseErr, nilEntropyErr error) (string, error) {
	raw, err := ReadExact16Bytes(entropy, nilEntropyErr)
	if err != nil {
		return "", domi18n.WrapSentinel(baseErr, err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// ParseSHA256Digest 严格解析规范 SHA-256 摘要文本（"sha256:<64位小写十六进制>"）。
func ParseSHA256Digest(raw string, baseErr error) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	hexPart, ok := strings.CutPrefix(raw, SHA256DigestPrefix)
	if !ok || len(hexPart) != SHA256HexLen || !IsLowerHexString(hexPart) {
		return sum, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "digest"), domi18n.BoundStr("value", raw))
	}
	if _, err := hex.Decode(sum[:], []byte(hexPart)); err != nil {
		return [sha256.Size]byte{}, domi18n.WrapSentinel(baseErr, err)
	}
	return sum, nil
}

// NewApprovalNonceFrom 从显式注入熵源读取 16 字节非全零审批防重放 Nonce。
func NewApprovalNonceFrom(entropy io.Reader, baseErr, nilEntropyErr error) ([ApprovalNonceBytes]byte, error) {
	raw, err := ReadExact16Bytes(entropy, nilEntropyErr)
	if err != nil {
		return [ApprovalNonceBytes]byte{}, domi18n.WrapSentinel(baseErr, err)
	}
	if IsAllZero16(raw) {
		return [ApprovalNonceBytes]byte{}, domi18n.EF(baseErr, domi18n.KeyCommonZeroEntropy)
	}
	return raw, nil
}

// ParseApprovalNonceHex 严格解析 32 位小写十六进制审批 Nonce。
func ParseApprovalNonceHex(raw string, baseErr error) ([ApprovalNonceBytes]byte, error) {
	var out [ApprovalNonceBytes]byte
	if len(raw) != ApprovalNonceHexLen || !IsLowerHexString(raw) {
		return out, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "nonce"), domi18n.BoundStr("value", raw))
	}
	_, err := hex.Decode(out[:], []byte(raw))
	return out, err
}

// IsAllZero16 报告 16 字节数组是否全为零字节。
func IsAllZero16(b [16]byte) bool { return b == ([16]byte{}) }

// IsValidASCIIToken 报告字符串是否为长度 1..maxLen 的可打印非空白 ASCII（0x21..0x7E）。
func IsValidASCIIToken(raw string, maxLen int) bool {
	if len(raw) == 0 || len(raw) > maxLen {
		return false
	}
	for i := range len(raw) {
		if raw[i] < 0x21 || raw[i] > 0x7E {
			return false
		}
	}
	return true
}

// IsLowerHexString 报告字符串是否全部由小写十六进制字符（0-9, a-f）构成。
func IsLowerHexString(raw string) bool {
	for i := range len(raw) {
		if c := raw[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// IsValidRFC3339Time 报告时刻是否非零且 UTC 年份位于 RFC 3339 合法区间 [1, 9999]。
func IsValidRFC3339Time(t time.Time) bool {
	return !t.IsZero() && t.UTC().Year() >= 1 && t.UTC().Year() <= 9999
}

// IsValidApprovalWindow 校验审批签发时刻、正有效期与无溢出截止时刻是否均落于合法 RFC 3339 区间。
func IsValidApprovalWindow(issuedUTC time.Time, ttl algebraic.Duration) bool {
	if !IsValidRFC3339Time(issuedUTC) || !ttl.IsPositive() {
		return false
	}
	exp := issuedUTC.Add(ttl.Std())
	return exp.After(issuedUTC) && IsValidRFC3339Time(exp)
}

// CanonicalizeUniqueStrings 校验非空且无非法 UTF-8/控制字符的字符串切片并按字典序去重排序。
func CanonicalizeUniqueStrings(items []string, field string, baseErr error) ([]string, error) {
	return CanonicalizeUniqueFiltered(items, field, baseErr, func(s string) bool {
		return s != "" && !HasInvalidUTF8OrControl(s)
	})
}

// CanonicalizeUniqueFiltered 使用自定义谓词 valid 校验字符串切片并按字典序去重排序。
func CanonicalizeUniqueFiltered(items []string, field string, baseErr error, valid func(string) bool) ([]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make([]string, len(items))
	for i, item := range items {
		if !valid(item) {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", field), domi18n.Int("index", i))
		}
		out[i] = item
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// CanonicalizeBindingParams 校验并按键升序规范化操作绑定参数映射。
func CanonicalizeBindingParams(raw map[string]string, baseErr error) ([]BindingParam, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]BindingParam, 0, len(raw))
	for _, k := range slices.Sorted(maps.Keys(raw)) {
		v := raw[k]
		if k == "" || HasInvalidUTF8OrControl(k) {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "parameter"), domi18n.BoundStr("value", k))
		}
		if !utf8.ValidString(v) || strings.IndexByte(v, 0) >= 0 {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.BoundStr("field", k))
		}
		out = append(out, BindingParam{Key: k, Value: v})
	}
	return out, nil
}

// LookupBindingParam 在按 Key 升序排列的 BindingParam 切片中执行二分查找。
func LookupBindingParam(params []BindingParam, key string) (string, bool) {
	if len(params) == 0 {
		return "", false
	}
	idx, found := slices.BinarySearchFunc(params, key, func(item BindingParam, target string) int {
		return cmp.Compare(item.Key, target)
	})
	if !found {
		return "", false
	}
	return params[idx].Value, true
}

// BindingParamsToMap 将规范参数切片拷贝为全新 map，隔离调用方外部修改。
func BindingParamsToMap(params []BindingParam) map[string]string {
	if len(params) == 0 {
		return nil
	}
	out := make(map[string]string, len(params))
	for _, kv := range params {
		out[kv.Key] = kv.Value
	}
	return out
}
