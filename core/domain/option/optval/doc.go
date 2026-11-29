// Package optval 提供 core/domain/option 拆分的不可变 OpenSSH 转发、多路复用与认证/会话领域值对象子包。
//
// 本包为公开只读叶包，恪守 core/domain/** 纯数学零副作用铁律（零 os/net/context/sync/reflect），
// 全部导出类型、常量、哨兵错误与构造器均由父包 core/domain/option 通过零开销类型别名与薄转发函数完整重导出。
package optval

import (
	"encoding/json/jsontext"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option/internal/optparse"
)

// 共享包级哨兵错误（由父包 core/domain/option 同源重导出，保证 errors.Is 指针同一性）。
var (
	ErrInvalidOption        = domi18n.Sentinel(domi18n.KeyOptionInvalidOption)
	ErrInvalidProxyRoute    = domi18n.Sentinel(domi18n.KeyOptionInvalidProxyRoute)
	ErrInvalidControlPolicy = domi18n.Sentinel(domi18n.KeyOptionInvalidControlPolicy)
	ErrInvalidEnvFilter     = domi18n.Sentinel(domi18n.KeyOptionInvalidEnvFilter)
	ErrInvalidPercentInput  = domi18n.Sentinel(domi18n.KeyOptionInvalidPercentInput)
	ErrNilReceiver          = domi18n.Sentinel(domi18n.KeyOptionNilReceiver)
)

func um[T any](dst *T, t []byte, fn func(string) (T, error)) error {
	return optparse.UnmarshalTextVia(dst, t, ErrNilReceiver, fn)
}

func unJSON[T, W any](dst *T, dec *jsontext.Decoder, unset func() T, decode func(W) (T, error)) error {
	return optparse.UnmarshalNullableJSON(dst, dec, ErrNilReceiver, unset, decode)
}

func mNull(enc *jsontext.Encoder, unset, valid bool, badErr error, wire any) error {
	return optparse.MarshalNullOrWire(enc, unset, valid, badErr, wire)
}

func pickIf[T any](ok bool, yes, no T) T {
	if ok {
		return yes
	}
	return no
}

func setFW[T any](dst *algebraic.FirstWins[T], v T, ok bool) {
	if ok {
		*dst = algebraic.NewFirstWins(v)
	}
}

func appVal[T interface {
	IsValid() bool
	String() string
}](b []byte, v T) ([]byte, error) {
	return optparse.AppendValidText(b, v.String(), v.IsValid(), ErrInvalidOption)
}
