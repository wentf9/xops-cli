package security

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

type bindingParam struct {
	key, value string
}

func compareValidity(a, b bool) int {
	if a == b {
		return 0
	}
	if !a {
		return -1
	}
	return 1
}

func compareToken(a, b string) int {
	if a == "" || b == "" {
		return compareValidity(a != "", b != "")
	}
	return cmp.Compare(a, b)
}

func appendValidToken(b []byte, val string, baseErr error) ([]byte, error) {
	if val == "" {
		return nil, baseErr
	}
	return append(b, val...), nil
}

func parseToken(raw string, baseErr error) (string, error) {
	if !isValidASCIIToken(raw, maxOperationIDLen) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", raw))
	}
	return raw, nil
}

func readExact16Bytes(entropy io.Reader, nilEntropyErr error) ([operationIDEntropyBytes]byte, error) {
	var buf [operationIDEntropyBytes]byte
	if entropy == nil {
		return buf, nilEntropyErr
	}
	if _, err := io.ReadFull(entropy, buf[:]); err != nil {
		return [operationIDEntropyBytes]byte{}, err
	}
	return buf, nil
}

func readHexID(entropy io.Reader, baseErr, nilEntropyErr error) (string, error) {
	raw, err := readExact16Bytes(entropy, nilEntropyErr)
	if err != nil {
		return "", domi18n.WrapSentinel(baseErr, err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func parseSHA256Digest(raw string, baseErr error) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	hexPart, ok := strings.CutPrefix(raw, sha256DigestPrefix)
	if !ok || len(hexPart) != sha256HexLen || !isLowerHexString(hexPart) {
		return sum, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "digest"), domi18n.BoundStr("value", raw))
	}
	if _, err := hex.Decode(sum[:], []byte(hexPart)); err != nil {
		return [sha256.Size]byte{}, domi18n.WrapSentinel(baseErr, err)
	}
	return sum, nil
}

func newApprovalNonceFrom(entropy io.Reader, baseErr, nilEntropyErr error) ([approvalNonceBytes]byte, error) {
	raw, err := readExact16Bytes(entropy, nilEntropyErr)
	if err != nil {
		return [approvalNonceBytes]byte{}, domi18n.WrapSentinel(baseErr, err)
	}
	if isAllZero16(raw) {
		return [approvalNonceBytes]byte{}, domi18n.EF(baseErr, domi18n.KeyCommonZeroEntropy)
	}
	return raw, nil
}

func parseApprovalNonceHex(raw string, baseErr error) ([approvalNonceBytes]byte, error) {
	var out [approvalNonceBytes]byte
	if len(raw) != approvalNonceHexLen || !isLowerHexString(raw) {
		return out, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "nonce"), domi18n.BoundStr("value", raw))
	}
	_, err := hex.Decode(out[:], []byte(raw))
	return out, err
}

func isAllZero16(b [16]byte) bool { return b == ([16]byte{}) }

func isValidASCIIToken(raw string, maxLen int) bool {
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

func isLowerHexString(raw string) bool {
	for i := range len(raw) {
		if c := raw[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func IsValidRFC3339Time(t time.Time) bool {
	return !t.IsZero() && t.UTC().Year() >= 1 && t.UTC().Year() <= 9999
}

func isValidApprovalWindow(issuedUTC time.Time, ttl algebraic.Duration) bool {
	if !IsValidRFC3339Time(issuedUTC) || !ttl.IsPositive() {
		return false
	}
	exp := issuedUTC.Add(ttl.Std())
	return exp.After(issuedUTC) && IsValidRFC3339Time(exp)
}

func canonicalizeUniqueStrings(items []string, field string, baseErr error) ([]string, error) {
	return canonicalizeUniqueFiltered(items, field, baseErr, func(s string) bool {
		return s != "" && !hasInvalidUTF8OrControl(s)
	})
}

func canonicalizeUniqueFiltered(items []string, field string, baseErr error, valid func(string) bool) ([]string, error) {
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

func canonicalizeBindingParams(raw map[string]string, baseErr error) ([]bindingParam, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]bindingParam, 0, len(raw))
	for _, k := range slices.Sorted(maps.Keys(raw)) {
		v := raw[k]
		if k == "" || hasInvalidUTF8OrControl(k) {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "parameter"), domi18n.BoundStr("value", k))
		}
		if !utf8.ValidString(v) || strings.IndexByte(v, 0) >= 0 {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.BoundStr("field", k))
		}
		out = append(out, bindingParam{key: k, value: v})
	}
	return out, nil
}

func lookupBindingParam(params []bindingParam, key string) (string, bool) {
	if len(params) == 0 {
		return "", false
	}
	idx, found := slices.BinarySearchFunc(params, key, func(item bindingParam, target string) int {
		return cmp.Compare(item.key, target)
	})
	if !found {
		return "", false
	}
	return params[idx].value, true
}

func bindingParamsToMap(params []bindingParam) map[string]string {
	if len(params) == 0 {
		return nil
	}
	out := make(map[string]string, len(params))
	for _, kv := range params {
		out[kv.key] = kv.value
	}
	return out
}
