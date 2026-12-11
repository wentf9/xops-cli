package i18n

import (
	"errors"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	KeyStdContextCanceled  domi18n.MessageID = "std.context.canceled"
	KeyStdDeadlineExceeded domi18n.MessageID = "std.context.deadline_exceeded"

	KeyConcTaskPanicked domi18n.MessageID = "conc.task_panicked"
	KeyConcPanic        domi18n.MessageID = "conc.panic_value"
)

var (
	ErrCatalogCorrupt = errors.New("i18n: catalog data is corrupt")
)

func Sentinel(id domi18n.MessageID) error {
	return domi18n.SentinelWithFallback(id, fallbackForID(id))
}

func NewMessage(id domi18n.MessageID, params ...domi18n.Param) domi18n.Message {
	return domi18n.NewMessageWithFallback(id, fallbackForID(id), params...)
}

func NewPluralMessage(id domi18n.MessageID, count int64, params ...domi18n.Param) domi18n.Message {
	return domi18n.NewPluralMessageWithFallback(id, fallbackForID(id), count, params...)
}

func E(id domi18n.MessageID, params ...domi18n.Param) error {
	return domi18n.NewErrorWithFallback(nil, nil, id, fallbackForID(id), params...)
}

func EF(sentinel error, id domi18n.MessageID, params ...domi18n.Param) error {
	return domi18n.NewErrorWithFallback(sentinel, nil, id, fallbackForID(id), params...)
}

func Wrap(cause error, id domi18n.MessageID, params ...domi18n.Param) error {
	return domi18n.NewErrorWithFallback(nil, cause, id, fallbackForID(id), params...)
}

func WrapS(sentinel, cause error, id domi18n.MessageID, params ...domi18n.Param) error {
	return domi18n.NewErrorWithFallback(sentinel, cause, id, fallbackForID(id), params...)
}

func Str(k, v string) domi18n.Param {
	return domi18n.Str(k, v)
}

func BoundStr(k, v string) domi18n.Param {
	return domi18n.BoundStr(k, v)
}

func Int(k string, v int) domi18n.Param {
	return domi18n.Int(k, v)
}

func Int64(k string, v int64) domi18n.Param {
	return domi18n.Int64(k, v)
}

func Uint64(k string, v uint64) domi18n.Param {
	return domi18n.Uint64(k, v)
}

func Float(k string, v float64, prec int) domi18n.Param {
	return domi18n.Float(k, v, prec)
}

func Bool(k string, v bool) domi18n.Param {
	return domi18n.Bool(k, v)
}

func Dur(k string, d time.Duration) domi18n.Param {
	return domi18n.Dur(k, d)
}

func DurNanos(k string, nanos int64) domi18n.Param {
	return domi18n.DurNanos(k, nanos)
}

func Msg(k string, m domi18n.Message) domi18n.Param {
	return domi18n.Msg(k, m)
}
