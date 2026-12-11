// Package events 提供作用域化操作事件流、审计派发器与封闭事件代数和类型。
package events

import (
	"context"
	"errors"
	"iter"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	maxCodeBytes           = 128
	maxLabelKeyBytes       = 64
	maxLabelValBytes       = 512
	maxMapEntries          = 32
	maxTextBytes           = 4096
	maxOutputChunkBytes    = 1 << 20
	DefaultMaxCoalesceKeys = 256
	defaultMaxCoalesceKeys = DefaultMaxCoalesceKeys
)

var (
	ErrNilContext                    = errors.New("events: context must not be nil")
	ErrNilReceiver                   = errors.New("events: unmarshal receiver must not be nil")
	ErrNilWriter                     = errors.New("events: output writer must not be nil")
	ErrInvalidEvent                  = errors.New("events: invalid event instance or variant fields")
	ErrInvalidEventMeta              = errors.New("events: invalid EventMeta")
	ErrInvalidEventKind              = errors.New("events: invalid EventKind")
	ErrInvalidEventClass             = errors.New("events: invalid EventClass")
	ErrInvalidBackpressure           = errors.New("events: invalid BackpressurePolicy")
	ErrInvalidSeverity               = errors.New("events: invalid Severity")
	ErrInvalidOutputStream           = errors.New("events: invalid OutputStreamKind")
	ErrInvalidAuditStage             = errors.New("events: invalid AuditStage")
	ErrInvalidPoolAction             = errors.New("events: invalid PoolEventAction")
	ErrInvalidDiagnosticScope        = errors.New("events: invalid DiagnosticScope")
	ErrInvalidFSMMachine             = errors.New("events: invalid FSMMachineKind")
	ErrUnsupportedEventClass         = errors.New("events: event class is not supported by this channel")
	ErrOperationMismatch             = errors.New("events: event TraceID or OperationID mismatches stream binding")
	ErrInvalidStreamConfig           = errors.New("events: invalid OperationStream configuration")
	ErrStreamNotInitialized          = errors.New("events: OperationStream is not initialized")
	ErrStreamClosed                  = errors.New("events: OperationStream is closed")
	ErrInvalidFoldFunc               = errors.New("events: Fold reducer function must not be nil")
	ErrInvalidAuditConfig            = errors.New("events: invalid AuditDispatcher configuration")
	ErrNilAuditWriter                = errors.New("events: AuditWriter must not be nil")
	ErrAuditDispatcherNotInitialized = errors.New("events: AuditDispatcher is not initialized")
	ErrAuditHalted                   = domi18n.Sentinel(domi18n.KeyEventsAuditHalted)
	ErrAuditDispatchFailed           = errors.New("events: synchronous audit dispatch failed")
	ErrInvalidBusConfig              = errors.New("events: invalid SystemBus configuration")
	ErrBusNotInitialized             = errors.New("events: SystemBus is not initialized")
	ErrBusClosed                     = errors.New("events: SystemBus is closed")
	ErrBusSubscriberLimit            = errors.New("events: SystemBus subscriber limit reached")
	ErrSubscriptionNotInitialized    = errors.New("events: SystemSubscription is not initialized")
)

func iterNextStream(ctx context.Context, next func(context.Context) (Event, bool, error)) iter.Seq2[Event, error] {
	return func(yield func(Event, error) bool) {
		for {
			ev, ok, err := next(ctx)
			if err != nil {
				yield(nil, err)
				return
			}
			if !ok || !yield(ev, nil) {
				return
			}
		}
	}
}
