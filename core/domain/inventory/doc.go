// Package inventory 提供资产实体模型（Host、Identity、Profile、Node、Graph）与认证和类型。
package inventory

import (
	"encoding/json/jsontext"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	DefaultMaxJumpDepth   = 16
	maxAuthCompositeDepth = 4
)

var (
	ErrInvalidID              = domi18n.Sentinel(domi18n.KeyInventoryInvalidID)
	ErrInvalidKeySpec         = domi18n.Sentinel(domi18n.KeyInventoryInvalidKeySpec)
	ErrInvalidChallengeRule   = domi18n.Sentinel(domi18n.KeyInventoryInvalidChallengeRule)
	ErrInvalidAuthMethod      = domi18n.Sentinel(domi18n.KeyInventoryInvalidAuthMethod)
	ErrAuthCompositeTooDeep   = domi18n.Sentinel(domi18n.KeyInventoryAuthCompositeTooDeep)
	ErrInvalidNodeOrigin      = domi18n.Sentinel(domi18n.KeyInventoryInvalidNodeOrigin)
	ErrInvalidHost            = domi18n.Sentinel(domi18n.KeyInventoryInvalidHost)
	ErrInvalidIdentity        = domi18n.Sentinel(domi18n.KeyInventoryInvalidIdentity)
	ErrInvalidNode            = domi18n.Sentinel(domi18n.KeyInventoryInvalidNode)
	ErrInvalidProfile         = domi18n.Sentinel(domi18n.KeyInventoryInvalidProfile)
	ErrInvalidSyncSource      = domi18n.Sentinel(domi18n.KeyInventoryInvalidSyncSource)
	ErrInvalidAdHocRule       = domi18n.Sentinel(domi18n.KeyInventoryInvalidAdHocRule)
	ErrInvalidGraph           = domi18n.Sentinel(domi18n.KeyInventoryInvalidGraph)
	ErrInvalidImportBundle    = domi18n.Sentinel(domi18n.KeyInventoryInvalidImportBundle)
	ErrDuplicateAssetID       = domi18n.Sentinel(domi18n.KeyInventoryDuplicateAssetID)
	ErrMissingAssetRef        = domi18n.Sentinel(domi18n.KeyInventoryMissingAssetRef)
	ErrMissingProxyHop        = domi18n.Sentinel(domi18n.KeyInventoryMissingProxyHop)
	ErrProxyJumpCycle         = domi18n.Sentinel(domi18n.KeyInventoryProxyJumpCycle)
	ErrProxyJumpDepthExceeded = domi18n.Sentinel(domi18n.KeyInventoryProxyJumpDepth)
	ErrUnknownSecretStore     = domi18n.Sentinel(domi18n.KeyInventoryUnknownSecretStore)
	ErrNilWriter              = errors.New("inventory: canonical writer must not be nil")
	ErrNilReceiver            = errors.New("inventory: unmarshal receiver must not be nil")
)

type validatable interface{ IsValid() bool }

func kindIf[T ~uint8](ok bool, yes T) T {
	if ok {
		return yes
	}
	return 0
}

func getValid[P validatable, T any](p P, fn func(P) T) (zero T) {
	if p.IsValid() {
		return fn(p)
	}
	return zero
}

func equalOptionFunc[T any](a, b algebraic.Option[T], eq func(T, T) bool) bool {
	va, oka := a.Get()
	vb, okb := b.Get()
	return oka == okb && (!oka || eq(va, vb))
}

func unmarshalText[T any](dst *T, text []byte, parse func(string) (T, error)) error {
	return unmarshalTextVia(dst, text, ErrNilReceiver, parse)
}

func unmarshalJSON[T, W any](dst *T, dec *jsontext.Decoder, baseErr error, build func(W) (T, error)) error {
	return unmarshalJSONVia(dst, dec, ErrNilReceiver, baseErr, build)
}

func unmarshalJSONStrict[T, W any](dst *T, dec *jsontext.Decoder, baseErr error, build func(W) (T, error)) error {
	return unmarshalJSONStrictVia(dst, dec, ErrNilReceiver, baseErr, build)
}

func unmarshalJSONVal[T, W any](dec *jsontext.Decoder, baseErr error, build func(W) (T, error)) (T, error) {
	return unmarshalJSONValVia(dec, ErrNilReceiver, baseErr, build)
}

func indexUnique[T any, K comparable](raw []T, valid func(T) bool, keyOf func(T) K, cmpKey func(K, K) int, badErr error) ([]T, map[K]bool, error) {
	return indexUniqueWithDup(raw, valid, keyOf, cmpKey, badErr, ErrDuplicateAssetID)
}
