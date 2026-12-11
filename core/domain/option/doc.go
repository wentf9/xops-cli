// Package option 提供四槽 SSH 选项幺半群、%C 哈希与纯策略求解器。
package option

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	maxCmdLen                    = 4096
	maxTokenLen                  = 512
	maxAlgoNameLen               = 128
	allowedPathPercentTokens     = "%CdhijLlnpru"
	allowedLocalCmdPercentTokens = "%CdhijLlnpruT"
	allowedProxyCmdPercentTokens = "%hnpr"
	forbiddenHopShellChars       = ";|&$`\\<>(){}!'\"*?"
)

var (
	ErrInvalidOption        = domi18n.Sentinel(domi18n.KeyOptionInvalidOption)
	ErrUnknownOption        = domi18n.Sentinel(domi18n.KeyOptionUnknownOption)
	ErrInvalidOrigin        = domi18n.Sentinel(domi18n.KeyOptionInvalidOrigin)
	ErrInvalidEndpoint      = domi18n.Sentinel(domi18n.KeyOptionInvalidEndpoint)
	ErrInvalidPathList      = domi18n.Sentinel(domi18n.KeyOptionInvalidPathList)
	ErrInvalidAlgoPolicy    = domi18n.Sentinel(domi18n.KeyOptionInvalidAlgoPolicy)
	ErrEmptyAlgorithmList   = domi18n.Sentinel(domi18n.KeyOptionEmptyAlgorithmList)
	ErrInvalidProxyRoute    = domi18n.Sentinel(domi18n.KeyOptionInvalidProxyRoute)
	ErrInvalidControlPolicy = domi18n.Sentinel(domi18n.KeyOptionInvalidControlPolicy)
	ErrInvalidEnvFilter     = domi18n.Sentinel(domi18n.KeyOptionInvalidEnvFilter)
	ErrInvalidPercentInput  = domi18n.Sentinel(domi18n.KeyOptionInvalidPercentInput)
	ErrNilReceiver          = errors.New("option: codec target or encoder must not be nil")
)

func um[T any](dst *T, t []byte, fn func(string) (T, error)) error {
	if dst == nil {
		return ErrNilReceiver
	}
	v, err := fn(string(t))
	if err != nil {
		var zero T
		*dst = zero
		return err
	}
	*dst = v
	return nil
}

func unJSON[T, W any](dst *T, dec *jsontext.Decoder, unset func() T, decode func(W) (T, error)) error {
	if dst == nil || dec == nil {
		return ErrNilReceiver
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

func mNull(enc *jsontext.Encoder, unset, valid bool, badErr error, wire any) error {
	if unset {
		return enc.WriteToken(jsontext.Null)
	}
	if !valid {
		return badErr
	}
	return jsonv2.MarshalEncode(enc, wire)
}

func appEnum[T interface {
	IsSet() bool
	String() string
}](b []byte, v T) ([]byte, error) {
	return appendValidText(b, v.String(), v.IsSet(), ErrInvalidOption)
}

func appVal[T interface {
	IsValid() bool
	String() string
}](b []byte, v T) ([]byte, error) {
	return appendValidText(b, v.String(), v.IsValid(), ErrInvalidOption)
}

func hasForbiddenControlChar(s string) bool {
	return !utf8.ValidString(s) || strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
	}) >= 0
}

func hasAnySpaceOrControl(s string) bool {
	return hasForbiddenControlChar(s) || strings.IndexFunc(s, unicode.IsSpace) >= 0
}

func isNoneKeyword(s string) bool { return strings.EqualFold(s, "none") }

func isASCIIAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isAllASCIIDigits(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' }) < 0
}

func isValidEnvName(name string) bool {
	return len(name) > 0 && len(name) <= maxTokenLen && (name[0] < '0' || name[0] > '9') &&
		strings.IndexFunc(name, func(r rune) bool { return r > 127 || (!isASCIIAlphaNum(byte(r)) && r != '_') }) < 0
}

func hasValidTemplateTokens(raw, allowedPercent string, allowEnv bool) bool {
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
			if relEnd <= 0 || !isValidEnvName(raw[i+2:i+2+relEnd]) {
				return false
			}
			i += relEnd + 3
			continue
		}
		i++
	}
	return true
}

func validateTemplateTokens(raw, allowedPercent string, allowEnv bool, errInvalid error) error {
	if !hasValidTemplateTokens(raw, allowedPercent, allowEnv) {
		return errInvalid
	}
	return nil
}

func enumName(idx uint8, names ...string) string {
	if idx > 0 && int(idx) <= len(names) {
		return names[idx-1]
	}
	return ""
}

func enumNameOr(idx uint8, fallback string, names ...string) string {
	if s := enumName(idx, names...); s != "" {
		return s
	}
	return fallback
}

func foldMonoid[T any](zero T, combine func(T, T) T, items []T) T {
	for _, item := range items {
		zero = combine(zero, item)
	}
	return zero
}

func appendValidText(b []byte, text string, valid bool, err error) ([]byte, error) {
	if !valid {
		return nil, err
	}
	return append(b, text...), nil
}

func decodeOpt[T any](raw string, parse func(string) (T, error)) (z T, err error) {
	if raw != "" {
		return parse(raw)
	}
	return z, nil
}

type dedupItem[T any] interface {
	IsValid() bool
	Equal(T) bool
	String() string
}

func buildDedupSlice[T dedupItem[T]](items []T, badErr error) ([]T, error) {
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

func composeDedupSlice[T dedupItem[T]](hi, lo []T) []T {
	out := make([]T, len(hi), len(hi)+len(lo))
	copy(out, hi)
	for _, it := range lo {
		if !containsDedup(out, it) {
			out = append(out, it)
		}
	}
	return out
}

func parseDedupSlice[T dedupItem[T]](raws []string, badErr error, parse func(string) (T, error)) ([]T, error) {
	items := make([]T, len(raws))
	for i, r := range raws {
		v, err := parse(r)
		if err != nil {
			return nil, err
		}
		items[i] = v
	}
	return buildDedupSlice(items, badErr)
}

func formatDedupSlice[T dedupItem[T]](items []T) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.String()
	}
	return out
}

func containsDedup[T dedupItem[T]](list []T, target T) bool {
	for _, it := range list {
		if it.Equal(target) {
			return true
		}
	}
	return false
}
