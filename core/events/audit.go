package events

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type AuditWriter interface {
	WriteAudit(ctx context.Context, ev *AuditRecordEvent) error
}

type AuditWriterFunc func(ctx context.Context, ev *AuditRecordEvent) error

func (f AuditWriterFunc) WriteAudit(ctx context.Context, ev *AuditRecordEvent) error {
	if f == nil {
		return ErrNilAuditWriter
	}
	return f(ctx, ev)
}

// OnAuditHaltFunc runs at most once outside locks on first Halt (concurrent Halt callers block until it finishes); must not re-enter Halt.
type OnAuditHaltFunc func(reason string, cause error)

type AuditDispatcherConfig struct {
	Writer           AuditWriter
	HaltOnWriteError bool
	OnHalt           OnAuditHaltFunc
	DiagnosticBus    *SystemBus
}

type AuditDispatcherStats struct {
	Dispatched, Failed uint64
	Halted             bool
}

//xops:opaque
//xops:failclosed
type AuditDispatcher struct {
	writer            AuditWriter
	haltOnWriteError  bool
	onHalt            OnAuditHaltFunc
	diagBus           *SystemBus
	mu                sync.Mutex
	initialized       bool
	halted            bool
	haltReason        string
	haltCause         error
	haltOnce          sync.Once
	dispatched, fails atomic.Uint64
}

func NewAuditDispatcher(cfg AuditDispatcherConfig) (*AuditDispatcher, error) {
	if cfg.Writer == nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidAuditConfig, ErrNilAuditWriter)
	}
	if fn, ok := cfg.Writer.(AuditWriterFunc); ok && fn == nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidAuditConfig, ErrNilAuditWriter)
	}
	if cfg.DiagnosticBus != nil && !cfg.DiagnosticBus.initialized {
		return nil, fmt.Errorf("%w: diagnostic_bus is not initialized or already closed", ErrInvalidAuditConfig)
	}
	return &AuditDispatcher{
		writer: cfg.Writer, haltOnWriteError: cfg.HaltOnWriteError,
		onHalt: cfg.OnHalt, diagBus: cfg.DiagnosticBus, initialized: true,
	}, nil
}

func (d *AuditDispatcher) Dispatch(ctx context.Context, ev *AuditRecordEvent) error {
	if d == nil || !d.initialized {
		return ErrAuditDispatcherNotInitialized
	}
	if ctx == nil {
		return ErrNilContext
	}
	if ev == nil || !ev.IsValid() {
		return ErrInvalidEvent
	}
	if err := d.haltedErr(); err != nil {
		d.fails.Add(1)
		return err
	}
	if err := ctx.Err(); err != nil {
		d.fails.Add(1)
		return err
	}
	if err := d.writer.WriteAudit(ctx, ev); err != nil {
		d.fails.Add(1)
		if d.haltOnWriteError {
			d.Halt("audit_write_failed", err)
		}
		d.mirrorFailureDiag(ev, err)
		return fmt.Errorf("%w: %w", ErrAuditDispatchFailed, err)
	}
	d.dispatched.Add(1)
	return nil
}

func (d *AuditDispatcher) DispatchEvent(ctx context.Context, ev Event) error {
	if d == nil || !d.initialized {
		return ErrAuditDispatcherNotInitialized
	}
	if ev == nil || !ev.IsValid() {
		return ErrInvalidEvent
	}
	switch v := ev.(type) {
	case *AuditRecordEvent:
		return d.Dispatch(ctx, v)
	case *OperationStartedEvent, *OperationCompletedEvent, *OutputChunkEvent, *StepEvent,
		*FSMTransitionEvent, *ApprovalChallengeEvent, *TransferProgressEvent, *MetricSampleEvent,
		*PoolStateEvent, *DiagnosticEvent, *BusDroppedEvent:
		return fmt.Errorf("%w: channel requires %s event, got %s", ErrUnsupportedEventClass, EventKindAuditRecord.String(), v.Kind().String())
	default:
		return ErrInvalidEvent
	}
}

func (d *AuditDispatcher) Halt(reason string, cause error) {
	if d == nil || !d.initialized {
		return
	}
	clean := sanitizeText(reason, maxCodeBytes)
	if clean == "" {
		clean = "audit_halted"
	}
	d.mu.Lock()
	if !d.halted {
		d.halted, d.haltReason, d.haltCause = true, clean, cause
	}
	winReason, winCause := d.haltReason, d.haltCause
	d.mu.Unlock()
	if d.onHalt != nil {
		d.haltOnce.Do(func() { d.onHalt(winReason, winCause) })
	}
}

func (d *AuditDispatcher) IsHalted() bool {
	if d == nil || !d.initialized {
		return true
	}
	d.mu.Lock()
	halted := d.halted
	d.mu.Unlock()
	return halted
}
func (d *AuditDispatcher) HaltReason() string {
	if d == nil || !d.initialized {
		return ""
	}
	d.mu.Lock()
	reason := d.haltReason
	d.mu.Unlock()
	return reason
}
func (d *AuditDispatcher) Stats() AuditDispatcherStats {
	if d == nil || !d.initialized {
		return AuditDispatcherStats{Halted: true}
	}
	return AuditDispatcherStats{d.dispatched.Load(), d.fails.Load(), d.IsHalted()}
}

func (d *AuditDispatcher) haltedErr() error {
	d.mu.Lock()
	halted, reason, cause := d.halted, d.haltReason, d.haltCause
	d.mu.Unlock()
	if !halted {
		return nil
	}
	switch reason {
	case "audit_write_failed":
		return domi18n.WrapS(ErrAuditHalted, cause, domi18n.KeyEventsAuditHaltWriteFailed)
	case "", "audit_halted":
		if cause != nil {
			return domi18n.WrapSentinel(ErrAuditHalted, cause)
		}
		return ErrAuditHalted
	default:
		return domi18n.WrapS(ErrAuditHalted, cause, domi18n.KeyEventsAuditHaltReason, domi18n.BoundStr("reason", reason))
	}
}

func (d *AuditDispatcher) mirrorFailureDiag(ev *AuditRecordEvent, writeErr error) {
	if d.diagBus == nil || d.diagBus.IsClosed() {
		return
	}
	diag, err := NewDiagnosticEvent(DiagnosticSpec{
		Meta: ev.Meta(), Scope: DiagnosticScopeGate, Severity: SeverityError,
		Code: "audit_dispatch_failed", Message: "synchronous audit dispatch failed: " + writeErr.Error(),
		Attrs: map[string]string{"stage": ev.Stage().String(), "halted": strconv.FormatBool(d.IsHalted())},
	})
	if err == nil {
		_ = d.diagBus.Publish(diag)
	}
}
