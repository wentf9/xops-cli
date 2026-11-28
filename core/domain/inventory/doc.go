// Package inventory 提供 XOps v2 纯函数领域核的资产实体模型、封闭认证/来源代数和类型、
// 跨命名空间 Tarjan ProxyJump DAG 环路校验器、5 位置引用检查器与格式无关导入包 ImportBundle。
//
// 本包及无环内部叶包 internal/invgraph 恪守 100% 纯数学与零副作用铁律（零 os、零 net、零 context、
// 零 sync/sync/atomic、零反射），并严格遵循 ADR-006（100% 零 v1 兼容与迁移代码）。
package inventory

import (
	"encoding/json/jsontext"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
)

const (
	// DefaultMaxJumpDepth 表示默认允许的最大 ProxyJump 跳板深度。
	DefaultMaxJumpDepth   = invgraph.DefaultMaxJumpDepth
	maxAuthCompositeDepth = invgraph.MaxAuthCompositeDepth
)

// 本包导出的规范哨兵错误，所有非法输入、环路、缺失引用与 JSON null 均严格失败关闭。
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
	ErrInvalidGraph           = domi18n.Sentinel(domi18n.KeyInventoryInvalidGraph)
	ErrDuplicateAssetID       = domi18n.Sentinel(domi18n.KeyInventoryDuplicateAssetID)
	ErrMissingAssetRef        = domi18n.Sentinel(domi18n.KeyInventoryMissingAssetRef)
	ErrMissingProxyHop        = domi18n.Sentinel(domi18n.KeyInventoryMissingProxyHop)
	ErrProxyJumpCycle         = domi18n.Sentinel(domi18n.KeyInventoryProxyJumpCycle)
	ErrProxyJumpDepthExceeded = domi18n.Sentinel(domi18n.KeyInventoryProxyJumpDepth)
	ErrUnknownSecretStore     = domi18n.Sentinel(domi18n.KeyInventoryUnknownSecretStore)
	ErrInvalidImportBundle    = domi18n.Sentinel(domi18n.KeyInventoryInvalidImportBundle)
	ErrNilWriter              = domi18n.Sentinel(domi18n.KeyInventoryNilWriter)
	ErrNilReceiver            = domi18n.Sentinel(domi18n.KeyInventoryNilReceiver)
)

type validatable interface{ IsValid() bool }

func pickIf[T any](ok bool, yes, no T) T {
	if ok {
		return yes
	}
	return no
}
func kindIf[T ~uint8](ok bool, yes T) T {
	if ok {
		return yes
	}
	return 0
}

// getValid 先验证 p.IsValid() 后再求值 fn(p)，保证对 nil 指针接收者零解引用且失败关闭。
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
	return invgraph.UnmarshalText(dst, text, ErrNilReceiver, parse)
}
func unmarshalJSON[T, W any](dst *T, dec *jsontext.Decoder, baseErr error, build func(W) (T, error)) error {
	return invgraph.UnmarshalJSON(dst, dec, ErrNilReceiver, baseErr, build)
}
func unmarshalJSONStrict[T, W any](dst *T, dec *jsontext.Decoder, baseErr error, build func(W) (T, error)) error {
	return invgraph.UnmarshalJSONStrict(dst, dec, ErrNilReceiver, baseErr, build)
}
func unmarshalJSONVal[T, W any](dec *jsontext.Decoder, baseErr error, build func(W) (T, error)) (T, error) {
	return invgraph.UnmarshalJSONVal(dec, ErrNilReceiver, baseErr, build)
}
func indexUnique[T any, K comparable](raw []T, valid func(T) bool, keyOf func(T) K, cmpKey func(K, K) int, badErr error) ([]T, map[K]bool, error) {
	return invgraph.IndexUnique(raw, valid, keyOf, cmpKey, badErr, ErrDuplicateAssetID)
}
