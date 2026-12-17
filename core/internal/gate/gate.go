package gate

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type HaltInfo struct {
	processID   ports.ProcessInstanceID
	operationID algebraic.Option[security.OperationID]
	reason      string
	cause       error
	haltedAt    time.Time
	valid       bool
}

func (h HaltInfo) IsValid() bool {
	return h.valid && h.processID.IsValid() && h.reason != "" && isValidRFC3339Time(h.haltedAt)
}
func (h HaltInfo) IsZero() bool                                        { return !h.IsValid() }
func (h HaltInfo) ProcessID() ports.ProcessInstanceID                  { return h.processID }
func (h HaltInfo) OperationID() algebraic.Option[security.OperationID] { return h.operationID }
func (h HaltInfo) Reason() string                                      { return h.reason }
func (h HaltInfo) Cause() error                                        { return h.cause }
func (h HaltInfo) HaltedAt() time.Time                                 { return h.haltedAt }

type OnHaltFunc func(info HaltInfo)

type GateStats struct {
	Authorized      uint64
	Denied          uint64
	Finalized       uint64
	PostWriteErrors uint64
	ActiveHandles   int
	Halted          bool
}

type GateConfig struct {
	Profile    PolicyProfileKind
	Policy     GuardrailPolicy
	AuditSink  ports.AuditSink
	Reconciler ports.AuditReconciler
	Approver   ports.ApprovalPort
	Clock      ports.Clock
	Entropy    ports.Entropy
	OnHalt     OnHaltFunc
	SystemBus  *events.SystemBus
}

//xops:opaque
//xops:failclosed
type Gate struct {
	profile    PolicyProfileKind
	policy     GuardrailPolicy
	sink       ports.AuditSink
	reconciler ports.AuditReconciler
	approver   ports.ApprovalPort
	clock      ports.Clock
	entropy    ports.Entropy
	onHalt     OnHaltFunc
	bus        *events.SystemBus
	procID     ports.ProcessInstanceID

	mu                  sync.Mutex
	deniedWriteMu       sync.RWMutex
	initialized         bool
	halted              bool
	haltInfo            HaltInfo
	haltOnce            sync.Once
	haltDiagOnce        sync.Once
	nextHandleSeq       uint64
	activeHandles       map[uint64]*atomic.Bool
	consumedDig         map[security.Digest]consumedRecord
	consumedNonce       map[[16]byte]time.Time
	consumedOrder       []consumedEntry
	consumedHead        int
	earliestConsumedExp time.Time

	authorizedCount     atomic.Uint64
	deniedCount         atomic.Uint64
	finalizedCount      atomic.Uint64
	postWriteErrorCount atomic.Uint64
}

func NewGate(cfg GateConfig) (*Gate, error) {
	if !cfg.Profile.IsValid() {
		return nil, domi18n.WrapSentinel(ErrInvalidConfig, ErrInvalidProfile)
	}
	if !cfg.Policy.IsValid() {
		return nil, domi18n.WrapSentinel(ErrInvalidConfig, ErrInvalidPolicy)
	}
	if cfg.AuditSink == nil {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldNil, domi18n.Str("field", "AuditSink"))
	}
	procID := cfg.AuditSink.ProcessInstanceID()
	if !procID.IsValid() {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "AuditSink.ProcessInstanceID"))
	}
	if cfg.Clock == nil {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldNil, domi18n.Str("field", "Clock"))
	}
	if cfg.Entropy == nil {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldNil, domi18n.Str("field", "Entropy"))
	}
	if cfg.SystemBus != nil && cfg.SystemBus.IsClosed() {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "SystemBus"))
	}
	g := &Gate{
		profile:       cfg.Profile,
		policy:        cfg.Policy,
		sink:          cfg.AuditSink,
		reconciler:    cfg.Reconciler,
		approver:      cfg.Approver,
		clock:         cfg.Clock,
		entropy:       cfg.Entropy,
		onHalt:        cfg.OnHalt,
		bus:           cfg.SystemBus,
		procID:        procID,
		initialized:   true,
		activeHandles: make(map[uint64]*atomic.Bool),
		consumedDig:   make(map[security.Digest]consumedRecord),
		consumedNonce: make(map[[16]byte]time.Time),
	}
	if reg, ok := cfg.AuditSink.(dirtyCloseHookRegistrar); ok {
		reg.RegisterBeforeDirtyClose(func() {
			g.triggerHalt(algebraic.None[security.OperationID](), "audit_sink_closed_with_active_ops", ports.ErrClosed)
		})
	}
	return g, nil
}

type dirtyCloseHookRegistrar interface {
	RegisterBeforeDirtyClose(fn func())
}

func (g *Gate) IsHalted() bool { return g.isHalted() }

func (g *Gate) isHalted() bool {
	if g == nil || !g.initialized {
		return true
	}
	g.mu.Lock()
	halted := g.halted
	g.mu.Unlock()
	return halted
}

func (g *Gate) Profile() PolicyProfileKind {
	if g == nil || !g.initialized {
		return PolicyProfileInvalid
	}
	return g.profile
}

func (g *Gate) Policy() GuardrailPolicy {
	if g == nil || !g.initialized {
		return GuardrailPolicy{}
	}
	return g.policy
}

func (g *Gate) MatchesBlockedCommands(commandTexts []string) bool {
	if g == nil || !g.initialized || g.isHalted() {
		return true
	}
	return g.policy.MatchesBlockedCommands(commandTexts)
}

func (g *Gate) ProcessInstanceID() ports.ProcessInstanceID {
	if g == nil || !g.initialized {
		return algebraic.Zero[ports.ProcessInstanceID]()
	}
	return g.procID
}

func (g *Gate) HaltInfo() (HaltInfo, bool) {
	if g == nil || !g.initialized {
		return HaltInfo{}, false
	}
	g.mu.Lock()
	halted, info := g.halted, g.haltInfo
	g.mu.Unlock()
	return info, halted && info.IsValid()
}

func (g *Gate) Stats() GateStats {
	if g == nil || !g.initialized {
		return GateStats{Halted: true}
	}
	g.mu.Lock()
	active, halted := len(g.activeHandles), g.halted
	g.mu.Unlock()
	return GateStats{
		Authorized:      g.authorizedCount.Load(),
		Denied:          g.deniedCount.Load(),
		Finalized:       g.finalizedCount.Load(),
		PostWriteErrors: g.postWriteErrorCount.Load(),
		ActiveHandles:   active,
		Halted:          halted,
	}
}

func (g *Gate) Halt(reason string, cause error) {
	g.triggerHalt(algebraic.None[security.OperationID](), reason, cause)
}

func (g *Gate) triggerHalt(opID algebraic.Option[security.OperationID], reason string, cause error) {
	if g == nil || !g.initialized {
		return
	}
	now := g.clock.Now().UTC().Round(0)
	cleanReason := sanitizeReason(reason, "gate_halted")

	g.deniedWriteMu.Lock()
	g.mu.Lock()
	if !g.halted {
		g.halted = true
		g.haltInfo = HaltInfo{
			processID:   g.procID,
			operationID: opID,
			reason:      cleanReason,
			cause:       cause,
			haltedAt:    now,
			valid:       true,
		}
	}
	for _, flag := range g.activeHandles {
		flag.Store(true)
	}
	info := g.haltInfo
	g.mu.Unlock()
	g.deniedWriteMu.Unlock()

	if g.onHalt != nil {
		g.haltOnce.Do(func() {
			g.onHalt(info)
		})
	}
	g.haltDiagOnce.Do(func() {
		g.emitDiagnostic(info.operationID, events.SeverityError, "gate_halted", info.reason, map[string]string{
			"profile": g.profile.String(),
			"halted":  "true",
		})
	})
}

func (g *Gate) ReconcileCrashedAudits(ctx context.Context) (ports.CrashReconcileReport, error) {
	zRep := algebraic.Zero[ports.CrashReconcileReport]()
	if g == nil || !g.initialized {
		return zRep, ErrGateNotInitialized
	}
	if ctx == nil {
		return zRep, ErrNilContext
	}
	if err := g.haltedErr(); err != nil {
		return zRep, err
	}
	if err := ctx.Err(); err != nil {
		return zRep, err
	}
	if g.reconciler == nil {
		return zRep, ErrReconcilerUnavailable
	}
	now := g.clock.Now().UTC().Round(0)
	if !isValidRFC3339Time(now) {
		return zRep, domi18n.EF(ErrInvalidConfig, domi18n.KeyGateInvalidClockTime)
	}
	report, err := g.reconciler.ReconcileCrashedAudits(ctx, now)
	if err != nil {
		g.emitDiagnostic(algebraic.None[security.OperationID](), events.SeverityError, "audit_reconcile_failed", err.Error(), nil)
		if report.IsValid() {
			return report, err
		}
		return zRep, err
	}
	if !report.IsValid() {
		return zRep, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CrashReconcileReport"))
	}
	g.emitReconcileDiagnostic(report)
	return report, nil
}

func (g *Gate) haltedErr() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.haltedErrLocked()
}

func (g *Gate) haltedErrLocked() error {
	if !g.halted {
		return nil
	}
	return domi18n.WrapSentinelDetail(ErrGateHalted, g.haltInfo.cause, g.haltInfo.reason)
}

func (g *Gate) emitReconcileDiagnostic(report ports.CrashReconcileReport) {
	aborted := report.AbortedOperations()
	attrs := map[string]string{
		"scanned_locks":      strconv.Itoa(report.ScannedLocks()),
		"live_locks_skipped": strconv.Itoa(report.LiveLocksSkipped()),
		"dead_locks_claimed": strconv.Itoa(report.DeadLocksClaimed()),
		"aborted_count":      strconv.Itoa(len(aborted)),
	}
	if report.DeadLocksClaimed() > 0 || len(aborted) > 0 {
		attrs["mode"] = "slow_path"
		g.emitDiagnostic(algebraic.None[security.OperationID](), events.SeverityWarn, "audit_crash_reconciled",
			fmt.Sprintf("reconciled %d dead lock(s) and finalized %d crashed operation(s)", report.DeadLocksClaimed(), len(aborted)), attrs)
		return
	}
	attrs["mode"] = "fast_path_o1"
	g.emitDiagnostic(algebraic.None[security.OperationID](), events.SeverityInfo, "audit_reconcile_clean",
		"startup crash reconciliation clean (O(1) fast path)", attrs)
}

func (g *Gate) emitDiagnostic(
	opID algebraic.Option[security.OperationID],
	sev events.Severity,
	code, msg string,
	attrs map[string]string,
) {
	if g.bus == nil || g.bus.IsClosed() {
		return
	}
	tid, err := security.ParseTraceID("gate-" + g.procID.String())
	if err != nil {
		return
	}
	meta, err := events.NewEventMeta(events.EventMetaSpec{
		TraceID:     tid,
		OperationID: opID,
		OccurredAt:  g.clock.Now().UTC().Round(0),
	})
	if err != nil {
		return
	}
	ev, err := events.NewDiagnosticEvent(events.DiagnosticSpec{
		Meta:     meta,
		Scope:    events.DiagnosticScopeGate,
		Severity: sev,
		Code:     code,
		Message:  msg,
		Attrs:    attrs,
	})
	if err == nil {
		_ = g.bus.Publish(ev)
	}
}
