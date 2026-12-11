package inventory

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

const (
	maxIDLen                    = 128
	maxDescriptionBytes         = 512
	maxKeyPathBytes             = 1024
	maxCommandBytes             = 2048
	maxCommandArgs              = 64
	maxPatternBytes             = 512
	maxCertPaths                = 32
	maxAllowedAgentFingerprints = 64
	maxTagsOrAliases            = 64
	maxSyncExternalIDBytes      = 256
	maxFormatNameLen            = 64
	maxWarningMsgBytes          = 512
	maxAgentSpecBytes           = 512
	sha256FingerprintTag        = "SHA256:"
	sha256FingerprintB64        = 43

	forbiddenIDChars      = "@:/\\,;|&$`<>(){}!'\"*?[]"
	forbiddenCmdShellMeta = ";|&$`\r\n"
)

func isForbiddenRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

func hasForbiddenText(s string) bool {
	return !utf8.ValidString(s) || strings.ContainsFunc(s, isForbiddenRune)
}

func hasSpaceOrForbidden(s string) bool {
	return hasForbiddenText(s) || strings.ContainsFunc(s, unicode.IsSpace)
}

func sanitizeSingleLine(s string, maxBytes int) (string, error) {
	if len(s) > maxBytes || hasForbiddenText(s) {
		return "", domi18n.E(domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "text"))
	}
	return s, nil
}

func hasInvalidAssetIdentDots(raw string) bool {
	return raw[0] == '.' || raw[len(raw)-1] == '.' || strings.Contains(raw, "..")
}

func isValidAssetIdent(raw string, forbidOpenSSH bool) bool {
	if raw == "" || len(raw) > maxIDLen || hasSpaceOrForbidden(raw) || raw == "." || raw == ".." ||
		raw[0] == '-' || strings.EqualFold(raw, "none") || strings.ContainsAny(raw, forbiddenIDChars) {
		return false
	}
	if forbidOpenSSH && (hasInvalidAssetIdentDots(raw) || (len(raw) >= 8 && strings.EqualFold(raw[:8], "openssh:")) || IsBareIPLiteral(raw)) {
		return false
	}
	return true
}

func validateAssetIdent(raw string, forbidOpenSSH bool, baseErr error) error {
	if raw == "" || len(raw) > maxIDLen || hasSpaceOrForbidden(raw) || raw == "." || raw == ".." ||
		raw[0] == '-' || strings.EqualFold(raw, "none") || strings.ContainsAny(raw, forbiddenIDChars) {
		return domi18n.EF(baseErr, domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", raw))
	}
	if forbidOpenSSH && (hasInvalidAssetIdentDots(raw) || (len(raw) >= 8 && strings.EqualFold(raw[:8], "openssh:")) || IsBareIPLiteral(raw)) {
		return domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "asset_id"), domi18n.BoundStr("value", raw))
	}
	return nil
}

func validateKeyFileSpec(raw string, baseErr error) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" || len(t) > maxKeyPathBytes || hasForbiddenText(raw) || strings.EqualFold(t, "none") ||
		strings.ContainsRune(t, '%') || strings.Contains(t, "${") ||
		(strings.HasPrefix(t, "~") && t != "~" && !strings.HasPrefix(t, "~/") && !strings.HasPrefix(t, `~\`)) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "key_path"), domi18n.BoundStr("value", raw))
	}
	return t, nil
}

func validateAgentSpec(raw string, baseErr error) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" || len(t) > maxAgentSpecBytes || hasForbiddenText(raw) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "agent_spec"), domi18n.BoundStr("value", raw))
	}
	return t, nil
}

func validateSyncText(raw string, maxBytes int, required bool, field string, baseErr error) (string, error) {
	if hasForbiddenText(raw) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", field))
	}
	t := strings.TrimSpace(raw)
	if t == "" {
		if required {
			return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", field))
		}
		return "", nil
	}
	if len(t) > maxBytes {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", field))
	}
	return t, nil
}

func formatKeyFingerprint(sum [sha256.Size]byte) string {
	return sha256FingerprintTag + base64.RawStdEncoding.EncodeToString(sum[:])
}

func parseKeyFingerprintRaw(raw string, baseErr error) ([sha256.Size]byte, string, error) {
	var sum [sha256.Size]byte
	b64, ok := strings.CutPrefix(raw, sha256FingerprintTag)
	if !ok || hasSpaceOrForbidden(raw) || len(b64) != sha256FingerprintB64 {
		return sum, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "fingerprint"), domi18n.BoundStr("value", raw))
	}
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(b64)
	if err != nil || len(decoded) != sha256.Size {
		return sum, "", domi18n.EF(baseErr, domi18n.KeyCommonBase64DecodeFailed)
	}
	copy(sum[:], decoded)
	return sum, formatKeyFingerprint(sum), nil
}

func canonicalizeStores(raw []string, baseErr error) ([]string, error) {
	out, err := secret.NormalizeStoreNames(raw)
	if err != nil {
		return nil, domi18n.WrapS(baseErr, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "known_stores"))
	}
	return out, nil
}

func compileBoundedRegex(pat string, required bool, baseErr error) (*regexp.Regexp, error) {
	return compileBoundedRegexMax(pat, required, maxPatternBytes, baseErr)
}

func compileBoundedRegexMax(pat string, required bool, maxBytes int, baseErr error) (*regexp.Regexp, error) {
	if pat == "" {
		if required {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "pattern"))
		}
		return nil, nil
	}
	if maxBytes <= 0 || len(pat) > maxBytes || hasForbiddenText(pat) {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "pattern"))
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, domi18n.WrapS(baseErr, err, domi18n.KeyInventoryRegexCompileFailed)
	}
	return re, nil
}

func validateChallengeCommand(command string, args []string, baseErr error) (string, []string, error) {
	cmd := strings.TrimSpace(command)
	if cmd == "" || len(cmd) > maxCommandBytes || hasForbiddenText(command) || strings.ContainsAny(cmd, forbiddenCmdShellMeta) || len(args) > maxCommandArgs ||
		slices.ContainsFunc(args, func(a string) bool { return len(a) > maxCommandBytes || hasForbiddenText(a) }) {
		return "", nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "command/args"))
	}
	return cmd, slices.Clone(args), nil
}

func mapSliceErr[A, B any](in []A, fn func(A) (B, error)) ([]B, error) {
	out := make([]B, len(in))
	for i, item := range in {
		v, err := fn(item)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

func allMatch[T any](items []T, fn func(T) bool) bool {
	for _, x := range items {
		if !fn(x) {
			return false
		}
	}
	return true
}

func enumName(idx uint8, fallback string, names ...string) string {
	if int(idx) < len(names) {
		return names[idx]
	}
	return fallback
}

func parseEnumByName[T ~uint8](raw string, lo, hi, zero T, nameFn func(T) string, baseErr error) (T, error) {
	if !hasForbiddenText(raw) {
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

func unmarshalTextVia[T any](dst *T, text []byte, nilErr error, parse func(string) (T, error)) error {
	if dst == nil {
		return nilErr
	}
	var zero T
	parsed, err := parse(string(text))
	if err != nil {
		*dst = zero
		return err
	}
	*dst = parsed
	return nil
}

func unmarshalJSONVia[T, W any](dst *T, dec *jsontext.Decoder, nilErr, baseErr error, build func(W) (T, error)) error {
	return unmarshalJSONWithOpts(dst, dec, nilErr, baseErr, build)
}

func unmarshalJSONStrictVia[T, W any](dst *T, dec *jsontext.Decoder, nilErr, baseErr error, build func(W) (T, error)) error {
	return unmarshalJSONWithOpts(dst, dec, nilErr, baseErr, build, jsonv2.RejectUnknownMembers(true))
}

func unmarshalJSONWithOpts[T, W any](dst *T, dec *jsontext.Decoder, nilErr, baseErr error, build func(W) (T, error), opts ...jsonv2.Options) error {
	if dst == nil || dec == nil {
		return nilErr
	}
	var zero T
	*dst = zero
	if dec.PeekKind() == 'n' {
		if _, err := dec.ReadToken(); err != nil {
			return err
		}
		return domi18n.EF(baseErr, domi18n.KeyCommonJSONNullForbidden)
	}
	var wire W
	if err := jsonv2.UnmarshalDecode(dec, &wire, opts...); err != nil {
		return err
	}
	parsed, err := build(wire)
	if err == nil {
		*dst = parsed
	}
	return err
}

func unmarshalJSONValVia[T, W any](dec *jsontext.Decoder, nilErr, baseErr error, build func(W) (T, error)) (T, error) {
	var out T
	return out, unmarshalJSONVia(&out, dec, nilErr, baseErr, build)
}

func marshalWire[T, W any](enc *jsontext.Encoder, v T, nilWriterErr error, build func(T) (W, error)) error {
	if enc == nil {
		return nilWriterErr
	}
	w, err := build(v)
	return marshalValidWire(enc, err == nil, err, w)
}

func marshalValidWire[W any](enc *jsontext.Encoder, valid bool, invalidErr error, wire W) error {
	if !valid {
		return invalidErr
	}
	return jsonv2.MarshalEncode(enc, wire)
}

func indexUniqueWithDup[T any, K comparable](raw []T, valid func(T) bool, keyOf func(T) K, cmpKey func(K, K) int, badErr, dupErr error) ([]T, map[K]bool, error) {
	out, seen := make([]T, len(raw)), make(map[K]bool, len(raw))
	for i, item := range raw {
		if !valid(item) {
			return nil, nil, domi18n.EF(badErr, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "items"), domi18n.Int("index", i))
		}
		k := keyOf(item)
		if seen[k] {
			return nil, nil, domi18n.EF(dupErr, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "asset_id"), domi18n.BoundStr("value", fmt.Sprint(k)))
		}
		seen[k], out[i] = true, item
	}
	slices.SortFunc(out, func(a, b T) int { return cmpKey(keyOf(a), keyOf(b)) })
	return out, seen, nil
}

func maskFlags(flags ...bool) uint8 {
	var m uint8
	for i, f := range flags {
		if f {
			m |= 1 << i
		}
	}
	return m
}

type canonicalEncoder struct {
	w   io.Writer
	err error
}

func newCanonicalEncoder(w io.Writer) *canonicalEncoder { return &canonicalEncoder{w: w} }

func (e *canonicalEncoder) Err() error { return e.err }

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

func (e *canonicalEncoder) writeUint64(v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	e.writeRaw(buf[:])
}

func (e *canonicalEncoder) writeString(s string) {
	e.writeUint64(uint64(len(s)))
	e.writeRaw([]byte(s))
}

func writeStringers[T fmt.Stringer](e *canonicalEncoder, items []T) {
	e.writeUint64(uint64(len(items)))
	for _, x := range items {
		e.writeString(x.String())
	}
}
