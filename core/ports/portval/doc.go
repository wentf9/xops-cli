// Package portval 提供 core/ports 拆分的交互、系统、诊断、多路复用快照与存储出站契约不可变值对象子包。
//
// 本包为公开只读叶包（归属 LayerCorePorts），严格遵守 core/ports 依赖边界（仅依赖 core/domain/**、
// core/ports/internal/portscheck 与受控标准库，零 OS/net/实现库/反射），全部导出类型、哨兵错误
// 与构造器均由父包 core/ports 通过零开销类型别名与薄转发函数完整重导出。
package portval

import (
	"encoding/json/jsontext"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

const (
	maxPortTokenLen    = pc.MaxTokenLen
	maxPortDetailBytes = pc.MaxDetailBytes
)

// 共享包级哨兵错误（由父包 core/ports 同源重导出，保证 errors.Is 指针同一性）。
var (
	ErrNilReceiver       = domi18n.Sentinel(domi18n.KeyPortsNilReceiver)
	ErrInvalidArgument   = domi18n.Sentinel(domi18n.KeyPortsInvalidArgument)
	ErrCorruptData       = domi18n.Sentinel(domi18n.KeyPortsCorruptData)
	ErrInvalidRevision   = domi18n.Sentinel(domi18n.KeyPortsInvalidRevision)
	ErrInvalidDurability = domi18n.Sentinel(domi18n.KeyPortsInvalidDurability)
	ErrInvalidTTYSize    = domi18n.Sentinel(domi18n.KeyPortsInvalidTTYSize)
)

type (
	jEnc = *jsontext.Encoder
	jDec = *jsontext.Decoder
)

func enc[W any](e jEnc, ok bool, w W) error {
	return pc.MarshalValidJSON(e, ok, ErrInvalidArgument, ErrInvalidArgument, w)
}

func dec[T, W any](d *T, c jDec, fn func(W) (T, error)) error {
	return pc.UnmarshalJSONWithNullReject(d, c, ErrNilReceiver, ErrInvalidArgument, fn)
}

func encE[W any](e jEnc, ok bool, err error, w W) error {
	return pc.MarshalValidJSON(e, ok, ErrInvalidArgument, err, w)
}

func decE[T, W any](d *T, c jDec, err error, fn func(W) (T, error)) error {
	return pc.UnmarshalJSONWithNullReject(d, c, ErrNilReceiver, err, fn)
}

func decReq[T, W any](d *T, c jDec, err error, field string, ok func(W) bool, fn func(W) (T, error)) error {
	return pc.UnmarshalJSONReq(d, c, ErrNilReceiver, err, field, ok, fn)
}
