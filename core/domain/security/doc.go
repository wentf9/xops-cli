// Package security 提供风险评级、静态规则判定与文本脱敏净化内核。
package security

import (
	"cmp"
	"crypto/sha256"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	operationIDEntropyBytes = 16
	maxOperationIDLen       = 128
	sha256DigestPrefix      = "sha256:"
	sha256HexLen            = sha256.Size * 2
	approvalNonceBytes      = 16
	approvalNonceHexLen     = approvalNonceBytes * 2
)

var (
	ErrInvalidVerdict          = domi18n.Sentinel(domi18n.KeySecurityInvalidVerdict)
	ErrInvalidRiskLevel        = domi18n.Sentinel(domi18n.KeySecurityInvalidRiskLevel)
	ErrInvalidDecision         = domi18n.Sentinel(domi18n.KeySecurityInvalidDecision)
	ErrInvalidCapability       = domi18n.Sentinel(domi18n.KeySecurityInvalidCapability)
	ErrInvalidGlob             = domi18n.Sentinel(domi18n.KeySecurityInvalidGlob)
	ErrInvalidNodeOverride     = domi18n.Sentinel(domi18n.KeySecurityInvalidNodeOverride)
	ErrInvalidTraceID          = domi18n.Sentinel(domi18n.KeySecurityInvalidTraceID)
	ErrInvalidOperationID      = domi18n.Sentinel(domi18n.KeySecurityInvalidOperationID)
	ErrNilEntropy              = errors.New("security: entropy reader must not be nil")
	ErrInvalidDigest           = domi18n.Sentinel(domi18n.KeySecurityInvalidDigest)
	ErrInvalidOperationBinding = domi18n.Sentinel(domi18n.KeySecurityInvalidBinding)
	ErrInvalidApprovalEnvelope = domi18n.Sentinel(domi18n.KeySecurityInvalidEnvelope)
	ErrInvalidScopeSnapshot    = domi18n.Sentinel(domi18n.KeySecurityInvalidScope)
	ErrInvalidAuditCommandMode = domi18n.Sentinel(domi18n.KeySecurityInvalidAuditCmdMode)
	ErrNilWriter               = errors.New("security: canonical writer must not be nil")
	ErrNilReceiver             = errors.New("security: unmarshal receiver must not be nil")
)

func optInvalid[T interface{ IsValid() bool }](opt algebraic.Option[T]) bool {
	v, ok := opt.Get()
	return ok && !v.IsValid()
}

func equalOpt[T interface{ Equal(T) bool }](a, b algebraic.Option[T]) bool {
	va, oka := a.Get()
	vb, okb := b.Get()
	return oka == okb && (!oka || va.Equal(vb))
}

func enumName(idx uint8, fallback string, names ...string) string {
	if int(idx) < len(names) {
		return names[idx]
	}
	return fallback
}

func appendValidText(b []byte, valid bool, text string, baseErr error, raw uint8) ([]byte, error) {
	if !valid {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonValueInvalid, domi18n.Uint64("value", uint64(raw)))
	}
	return append(b, text...), nil
}

func parseEnumByName[T ~uint8](raw string, lo, hi, zero T, nameFn func(T) string, baseErr error) (T, error) {
	for v := lo; v <= hi; v++ {
		if nameFn(v) == raw {
			return v, nil
		}
	}
	return zero, domi18n.EF(baseErr, domi18n.KeyCommonValueInvalid, domi18n.BoundStr("value", raw))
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

func unmarshalJSONWithNullReject[T, W any](dst *T, dec *jsontext.Decoder, baseErr error, build func(W) (T, error)) error {
	return algebraic.UnmarshalJSONNoNull(dst, dec, ErrNilReceiver, baseErr, build, jsonv2.RejectUnknownMembers(true))
}

func sortAndMergeByKey[T any](items []T, key func(T) string, merge func(T, T) T) []T {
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

func mergeSortedUniqueStrings(a, b []string) []string {
	merged := append(slices.Clone(a), b...)
	slices.Sort(merged)
	return slices.Compact(merged)
}

func compareNonEmptyFirst(a, b string) int {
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

func pickCanonicalText(a, b string) string {
	if compareNonEmptyFirst(a, b) <= 0 {
		return a
	}
	return b
}

func pickCanonicalDenyMeta(cA, rA, cB, rB string) (string, string) {
	if c := compareNonEmptyFirst(cA, cB); c > 0 || (c == 0 && compareNonEmptyFirst(rA, rB) > 0) {
		return cB, rB
	}
	return cA, rA
}
