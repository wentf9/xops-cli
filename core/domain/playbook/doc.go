// Package playbook 提供 Playbook AST、静态校验与校验和计算原语。
package playbook

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const (
	VersionV2                 uint32 = 2
	MaxEnsureRetries          uint8  = 10
	MaxStepRetries            uint8  = 10
	MaxPlaybookConcurrency    uint32 = 64
	MaxStepOutputPreviewBytes        = 2048

	maxIDLen, maxNameBytes, maxDescriptionBytes = 128, 256, 1024
	maxCommandBytes, maxArgsCount, maxArgBytes  = 1 << 20, 1024, 64 << 10
	maxEnvCount, maxEnvKeyLen, maxEnvValBytes   = 256, 256, 64 << 10
	maxVarsCount, maxVarKeyLen, maxVarValBytes  = 256, 128, 64 << 10
	maxStepsPerPlaybook, maxSelectorItems       = 256, 1024
	maxStepTags, maxFileMode, maxMessageBytes   = 64, 0o7777, 1024
	forbiddenIDChars                            = "@:/\\,;|$`<>(){}!'\"*?[]"
)

var (
	ErrUnsupportedVersion    = domi18n.Sentinel(domi18n.KeyPlaybookUnsupportedVersion)
	ErrInvalidPlaybookID     = domi18n.Sentinel(domi18n.KeyPlaybookInvalidPlaybookID)
	ErrInvalidStepID         = domi18n.Sentinel(domi18n.KeyPlaybookInvalidStepID)
	ErrInvalidOnErrorPolicy  = domi18n.Sentinel(domi18n.KeyPlaybookInvalidOnErrorPolicy)
	ErrInvalidFileMode       = domi18n.Sentinel(domi18n.KeyPlaybookInvalidFileMode)
	ErrInvalidTargetSelector = domi18n.Sentinel(domi18n.KeyPlaybookInvalidTargetSelector)
	ErrInvalidStepAction     = domi18n.Sentinel(domi18n.KeyPlaybookInvalidStepAction)
	ErrInvalidEnsureCheck    = domi18n.Sentinel(domi18n.KeyPlaybookInvalidEnsureCheck)
	ErrNestedEnsureForbidden = domi18n.Sentinel(domi18n.KeyPlaybookNestedEnsureForbidden)
	ErrInvalidStep           = domi18n.Sentinel(domi18n.KeyPlaybookInvalidStep)
	ErrDuplicateStepID       = domi18n.Sentinel(domi18n.KeyPlaybookDuplicateStepID)
	ErrInvalidPlaybook       = domi18n.Sentinel(domi18n.KeyPlaybookInvalidPlaybook)
	ErrTamperedDigest        = domi18n.Sentinel(domi18n.KeyPlaybookTamperedDigest)
	ErrInvalidVar            = domi18n.Sentinel(domi18n.KeyPlaybookInvalidVar)
	ErrInvalidStepStatus     = domi18n.Sentinel(domi18n.KeyPlaybookInvalidStepStatus)
	ErrInvalidNodeStatus     = domi18n.Sentinel(domi18n.KeyPlaybookInvalidNodeStatus)
	ErrInvalidStepRecord     = domi18n.Sentinel(domi18n.KeyPlaybookInvalidStepRecord)
	ErrOutcomeStatusMismatch = domi18n.Sentinel(domi18n.KeyPlaybookOutcomeStatusMismatch)
	ErrDuplicateStepRecord   = domi18n.Sentinel(domi18n.KeyPlaybookDuplicateStepRecord)
	ErrUnknownStepID         = domi18n.Sentinel(domi18n.KeyPlaybookUnknownStepID)
	ErrEmptyReport           = domi18n.Sentinel(domi18n.KeyPlaybookEmptyReport)
	ErrNilWriter             = errors.New("playbook: canonical writer must not be nil")
	ErrNilReceiver           = errors.New("playbook: unmarshal receiver must not be nil")
)

type kvEntry struct{ key, value string }

func enumName(idx uint8, fallback string, names ...string) string {
	if int(idx) < len(names) {
		return names[idx]
	}
	return fallback
}

func parseEnumByName[T ~uint8](raw string, lo, hi, zero T, nameFn func(T) string, baseErr error) (T, error) {
	if !hasForbiddenStrictText(raw) {
		for norm, v := strings.ToLower(strings.TrimSpace(raw)), lo; v <= hi; v++ {
			if nameFn(v) == norm {
				return v, nil
			}
		}
	}
	return zero, domi18n.EF(baseErr, domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", raw))
}

func appendValidText(b []byte, valid bool, text string, baseErr error) ([]byte, error) {
	if !valid {
		return nil, baseErr
	}
	return append(b, text...), nil
}

func unmarshalTextWithReset[T any](dst *T, zero T, text []byte, parse func(string) (T, error)) error {
	if dst == nil {
		return ErrNilReceiver
	}
	parsed, err := parse(string(text))
	if err != nil {
		*dst = zero
		return err
	}
	*dst = parsed
	return nil
}

func unmarshalJSONStrict[T, W any](dst *T, dec *jsontext.Decoder, baseErr error, build func(W) (T, error)) error {
	if dst == nil || dec == nil {
		return ErrNilReceiver
	}
	*dst = algebraic.Zero[T]()
	if dec.PeekKind() == 'n' {
		if _, err := dec.ReadToken(); err != nil {
			return err
		}
		return domi18n.EF(baseErr, domi18n.KeyCommonJSONNullForbidden)
	}
	var wire W
	if err := jsonv2.UnmarshalDecode(dec, &wire, jsonv2.RejectUnknownMembers(true)); err != nil {
		return err
	}
	parsed, err := build(wire)
	if err == nil {
		*dst = parsed
	}
	return err
}

func maskFlags(flags ...bool) uint16 {
	var m uint16
	for i, f := range flags {
		if f {
			m |= 1 << i
		}
	}
	return m
}

func equalOptionFunc[T any](a, b algebraic.Option[T], eq func(T, T) bool) bool {
	va, oka := a.Get()
	vb, okb := b.Get()
	return oka == okb && (!oka || eq(va, vb))
}

func isForbiddenStrictRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}
func hasForbiddenStrictText(s string) bool {
	return !utf8.ValidString(s) || strings.ContainsFunc(s, isForbiddenStrictRune)
}
func hasSpaceOrForbidden(s string) bool {
	return hasForbiddenStrictText(s) || strings.ContainsFunc(s, unicode.IsSpace)
}
func hasForbiddenCommandText(s string) bool {
	return !utf8.ValidString(s) || strings.IndexByte(s, 0) >= 0 || strings.ContainsFunc(s, func(r rune) bool {
		return r != '\n' && r != '\r' && r != '\t' && isForbiddenStrictRune(r)
	})
}
func hasVisibleText(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsSpace(r) })
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// Pre-slice at MaxStepOutputPreviewBytes+utf8.UTFMax to bound work before ToValidUTF8 and rune-boundary truncation (required by encoding/json/v2).
func normalizeStepOutputPreview(raw string) string {
	if raw == "" {
		return ""
	}
	if len(raw) > MaxStepOutputPreviewBytes+utf8.UTFMax {
		raw = raw[:MaxStepOutputPreviewBytes+utf8.UTFMax]
	}
	return truncateUTF8(strings.ToValidUTF8(raw, "\uFFFD"), MaxStepOutputPreviewBytes)
}

func validateIdentToken(raw string, baseErr error) error {
	if raw == "" || len(raw) > maxIDLen || hasSpaceOrForbidden(raw) || raw == "." || raw == ".." || raw[0] == '-' || strings.ContainsAny(raw, forbiddenIDChars) {
		return domi18n.EF(baseErr, domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", raw))
	}
	return nil
}

func isValidEnvKey(k string) bool { return isValidKey(k, maxEnvKeyLen, false) }
func isValidVarKey(k string) bool { return isValidKey(k, maxVarKeyLen, true) }

func isKeyStartByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isKeyBodyByte(c byte, allowDashDot bool) bool {
	return isKeyStartByte(c) || (c >= '0' && c <= '9') || (allowDashDot && (c == '-' || c == '.'))
}

func isValidKey(k string, maxLen int, allowDashDot bool) bool {
	if len(k) == 0 || len(k) > maxLen || !isKeyStartByte(k[0]) {
		return false
	}
	for i := 1; i < len(k); i++ {
		if !isKeyBodyByte(k[i], allowDashDot) {
			return false
		}
	}
	return true
}

func canonicalizeKVMap(raw map[string]string, maxCount, maxValBytes int, keyOK func(string) bool, allowMultiline bool) ([]kvEntry, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > maxCount {
		return nil, domi18n.EF(ErrInvalidVar, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "vars"), domi18n.Int("count", len(raw)), domi18n.Int("limit", maxCount))
	}
	out := make([]kvEntry, 0, len(raw))
	for _, k := range slices.Sorted(maps.Keys(raw)) {
		v := raw[k]
		var forbidden bool
		if allowMultiline {
			forbidden = hasForbiddenCommandText(v)
		} else {
			forbidden = hasForbiddenStrictText(v)
		}
		if !keyOK(k) || len(v) > maxValBytes || forbidden {
			return nil, domi18n.EF(ErrInvalidVar, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "var"), domi18n.BoundStr("value", k))
		}
		out = append(out, kvEntry{key: k, value: v})
	}
	return out, nil
}

func kvSliceToMap(entries []kvEntry) map[string]string {
	if len(entries) == 0 {
		return nil
	}
	out := make(map[string]string, len(entries))
	for _, kv := range entries {
		out[kv.key] = kv.value
	}
	return out
}

func lookupKV(entries []kvEntry, key string) (string, bool) {
	if idx, ok := slices.BinarySearchFunc(entries, key, func(item kvEntry, target string) int { return cmp.Compare(item.key, target) }); ok {
		return entries[idx].value, true
	}
	return "", false
}

type canonicalEncoder struct {
	w   io.Writer
	err error
}

func digestCanonical(writeFn func(io.Writer) error) (security.Digest, error) {
	h := sha256.New()
	if err := writeFn(h); err != nil {
		return algebraic.Zero[security.Digest](), err
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return security.DigestFromSHA256(sum), nil
}

func (e *canonicalEncoder) fail(err error) {
	if err != nil && e.err == nil {
		e.err = err
	}
}
func (e *canonicalEncoder) writeRaw(p []byte) {
	if e.err == nil && len(p) > 0 {
		_, e.err = e.w.Write(p)
	}
}
func (e *canonicalEncoder) writeUint8(v uint8) { e.writeRaw([]byte{v}) }
func (e *canonicalEncoder) writeBool(v bool) {
	if v {
		e.writeUint8(1)
		return
	}
	e.writeUint8(0)
}
func (e *canonicalEncoder) writeUint32(v uint32) { e.writeUint64(uint64(v)) }
func (e *canonicalEncoder) writeInt64(v int64)   { e.writeUint64(uint64(v)) }
func (e *canonicalEncoder) writeUint64(v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	e.writeRaw(buf[:])
}
func (e *canonicalEncoder) writeString(s string) {
	e.writeUint64(uint64(len(s)))
	e.writeRaw([]byte(s))
}
func (e *canonicalEncoder) writeStrings(items []string) {
	e.writeUint64(uint64(len(items)))
	for _, s := range items {
		e.writeString(s)
	}
}
func (e *canonicalEncoder) writeKVs(entries []kvEntry) {
	e.writeUint64(uint64(len(entries)))
	for _, kv := range entries {
		e.writeString(kv.key)
		e.writeString(kv.value)
	}
}
func writeStringers[T fmt.Stringer](e *canonicalEncoder, items []T) {
	e.writeUint64(uint64(len(items)))
	for _, x := range items {
		e.writeString(x.String())
	}
}
