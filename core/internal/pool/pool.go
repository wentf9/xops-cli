package pool

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/foundation/actor"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/ports"
)

var errFastPathMiss = errors.New("pool: full-chain fast path missed")

//xops:opaque
//xops:failclosed
type Pool struct {
	initialized                                                  bool
	halted, closed                                               atomic.Bool
	haltMu                                                       sync.Mutex
	haltErr                                                      error
	haltCtx                                                      context.Context
	haltCancel                                                   context.CancelCauseFunc
	dialer                                                       ports.DialerPort
	clock                                                        ports.Clock
	entropy                                                      ports.Entropy
	bus                                                          *events.SystemBus
	domain                                                       string
	poolTraceID                                                  security.TraceID
	maxConns                                                     int
	teardownGrace                                                time.Duration
	idleTTL                                                      time.Duration
	defaultKeepaliveInterval                                     time.Duration
	workNursery                                                  *conc.Nursery
	teardownNursery                                              *conc.Nursery
	actor                                                        *actor.DualActor[acquireMsg, controlMsg]
	slots                                                        *slotMap
	active                                                       map[plan.HopDigest]*hopInstance
	byPlan                                                       map[plan.PlanDigest]plan.HopDigest
	dialing                                                      map[plan.HopDigest]*dialInflight
	nextEpoch                                                    uint64
	activeConns, dialingConns, activeLeases                      atomic.Int64
	totalDials, dialErrors, cacheHits, parentCASRejects          atomic.Uint64
	coalescedWaiters                                             atomic.Uint64
	teardownCompleted, teardownEscalated, nextLeaseSeq, eventSeq atomic.Uint64
	tdMu                                                         sync.Mutex
	tdPending                                                    int64
	tdSealed                                                     bool
	tdIdleCh                                                     chan struct{}
	finalCleanupOnce, closeOnce                                  sync.Once
	closeErr                                                     error
}

func NewPool(ctx context.Context, cfg PoolConfig) (*Pool, error) {
	if ctx == nil {
		return nil, ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	norm, err := normalizePoolConfig(cfg)
	if err != nil {
		return nil, err
	}
	poolTID, err := trace.NewTraceIDFrom(norm.Entropy)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to generate TraceID: %w", ErrInvalidPoolConfig, err)
	}
	return buildAndStartPool(ctx, norm, poolTID)
}
func normalizePoolConfig(cfg PoolConfig) (PoolConfig, error) {
	if err := validatePoolPorts(cfg); err != nil {
		return PoolConfig{}, err
	}
	if err := validatePoolLimits(cfg); err != nil {
		return PoolConfig{}, err
	}
	if cfg.Domain == "" {
		cfg.Domain = DefaultDomain
	}
	if _, err := trace.NewLeaseScope(cfg.Domain, "init"); err != nil {
		return PoolConfig{}, fmt.Errorf("%w: Domain is invalid: %w", ErrInvalidPoolConfig, err)
	}
	if cfg.AcquireBuffer == 0 {
		cfg.AcquireBuffer = DefaultAcquireBuffer
	}
	if cfg.TeardownGrace == 0 {
		cfg.TeardownGrace = DefaultTeardownGrace
	}
	return cfg, nil
}
func validatePoolPorts(cfg PoolConfig) error {
	switch {
	case cfg.Dialer == nil:
		return fmt.Errorf("%w: Dialer must not be nil", ErrInvalidPoolConfig)
	case cfg.Clock == nil:
		return fmt.Errorf("%w: Clock must not be nil", ErrInvalidPoolConfig)
	case cfg.Entropy == nil:
		return fmt.Errorf("%w: Entropy must not be nil", ErrInvalidPoolConfig)
	case cfg.Bus != nil && cfg.Bus.IsClosed():
		return fmt.Errorf("%w: SystemBus is not initialized or already closed", ErrInvalidPoolConfig)
	default:
		return nil
	}
}
func validatePoolLimits(cfg PoolConfig) error {
	if cfg.AcquireBuffer < 0 || cfg.MaxConns < 0 || cfg.MaxHandles < 0 ||
		cfg.TeardownGrace < 0 || cfg.IdleTTL < 0 || cfg.DefaultKeepaliveInterval < 0 {
		return fmt.Errorf("%w: pool_limit cannot be negative", ErrInvalidPoolConfig)
	}
	return nil
}
func buildAndStartPool(ctx context.Context, cfg PoolConfig, poolTID security.TraceID) (*Pool, error) {
	workNursery, err := conc.NewNursery(ctx)
	if err != nil {
		return nil, err
	}
	teardownNursery, err := conc.NewNursery(context.Background())
	if err != nil {
		_ = workNursery.Close()
		return nil, err
	}
	haltCtx, haltCancel := context.WithCancelCause(workNursery.Context())
	idleCh := make(chan struct{})
	close(idleCh)
	p := &Pool{
		initialized: true, haltCtx: haltCtx, haltCancel: haltCancel,
		dialer: cfg.Dialer, clock: cfg.Clock, entropy: cfg.Entropy, bus: cfg.Bus,
		domain: cfg.Domain, poolTraceID: poolTID, maxConns: cfg.MaxConns,
		teardownGrace: cfg.TeardownGrace, idleTTL: cfg.IdleTTL,
		defaultKeepaliveInterval: cfg.DefaultKeepaliveInterval,
		workNursery:              workNursery, teardownNursery: teardownNursery,
		slots:   newSlotMap(cfg.MaxHandles),
		active:  make(map[plan.HopDigest]*hopInstance),
		byPlan:  make(map[plan.PlanDigest]plan.HopDigest),
		dialing: make(map[plan.HopDigest]*dialInflight), tdIdleCh: idleCh,
	}
	da, err := actor.NewDualActor(actor.DualActorConfig[acquireMsg, controlMsg]{
		AcquireBuffer:  cfg.AcquireBuffer,
		OnRequest:      p.handleAcquireReq,
		OnControl:      p.handleControlMsg,
		OnDrainRequest: p.handleDrainAcquireReq,
	})
	if err != nil {
		haltCancel(nil)
		_ = workNursery.Close()
		_ = teardownNursery.Close()
		return nil, err
	}
	p.actor = da
	if err := p.startBackgroundLoops(); err != nil {
		haltCancel(nil)
		_ = workNursery.Close()
		_ = teardownNursery.Close()
		return nil, err
	}
	return p, nil
}
func (p *Pool) startBackgroundLoops() error {
	if err := p.workNursery.Go(p.runActor); err != nil {
		return err
	}
	if p.idleTTL > 0 {
		if err := p.workNursery.Go(p.runIdleSweeper); err != nil {
			p.actor.Stop()
			return err
		}
	}
	return nil
}
func (p *Pool) nextLeaseID() string { return "lease-" + strconv.FormatUint(p.nextLeaseSeq.Add(1), 10) }
func (p *Pool) terminalStateError() error {
	if p.halted.Load() {
		return p.haltCause()
	}
	return ErrPoolClosed
}

func (p *Pool) GateHalted(reason error) {
	if p == nil || !p.initialized {
		return
	}
	cause := p.recordHaltReason(reason)
	p.haltCancel(cause)
	p.revokeAllSlots(events.PoolActionGateHalted, cause)
	doneCh := make(chan struct{})
	if p.actor.SendControl(controlMsg{kind: ctrlGateHalted, err: cause, doneCh: doneCh}) {
		select {
		case <-doneCh:
		case <-p.actor.Done():
		}
	}
}
func (p *Pool) recordHaltReason(reason error) error {
	p.haltMu.Lock()
	defer p.haltMu.Unlock()
	if p.haltErr != nil {
		return p.haltErr
	}
	switch {
	case reason == nil:
		p.haltErr = ErrGateHalted
	case errors.Is(reason, ErrGateHalted):
		p.haltErr = reason
	default:
		p.haltErr = fmt.Errorf("%w: %w", ErrGateHalted, reason)
	}
	p.halted.Store(true)
	return p.haltErr
}
func (p *Pool) haltCause() error {
	p.haltMu.Lock()
	err := p.haltErr
	p.haltMu.Unlock()
	return cmp.Or(err, ErrGateHalted)
}

func (p *Pool) RetireHop(digest plan.HopDigest) error {
	return p.sendSyncControl(digest.IsValid(), controlMsg{kind: ctrlRetireHop, hopDigest: digest})
}

func (p *Pool) RetirePlan(planDigest plan.PlanDigest) error {
	return p.sendSyncControl(planDigest.IsValid(), controlMsg{kind: ctrlRetirePlan, planDigest: planDigest})
}
func (p *Pool) sendSyncControl(validArg bool, msg controlMsg) error {
	if p == nil || !p.initialized {
		return ErrPoolNotInitialized
	}
	if !validArg {
		return ErrInvalidPlan
	}
	msg.doneCh = make(chan struct{})
	if !p.actor.SendControl(msg) {
		return p.terminalStateError()
	}
	select {
	case <-msg.doneCh:
		return nil
	case <-p.actor.Done():
		return p.terminalStateError()
	}
}

func (p *Pool) EvictIdle() int {
	if p == nil || !p.initialized {
		return 0
	}
	countCh := make(chan int, 1)
	if !p.actor.SendControl(controlMsg{kind: ctrlEvictIdle, cutoff: p.clock.Now(), forceIdle: true, countCh: countCh}) {
		return 0
	}
	select {
	case n := <-countCh:
		return n
	case <-p.actor.Done():
		return 0
	}
}

func (p *Pool) WaitPendingTeardowns(ctx context.Context) error {
	if p == nil || !p.initialized {
		return ErrPoolNotInitialized
	}
	if ctx == nil {
		return ErrNilContext
	}
	p.tdMu.Lock()
	ch := p.tdIdleCh
	p.tdMu.Unlock()
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *Pool) IsHalted() bool { return p == nil || !p.initialized || p.halted.Load() }
func (p *Pool) IsClosed() bool { return p == nil || !p.initialized || p.closed.Load() }

func (p *Pool) Stats() PoolStats {
	if p == nil || !p.initialized {
		return PoolStats{Closed: true}
	}
	return PoolStats{
		ActiveConns: int(p.activeConns.Load()), DialingConns: int(p.dialingConns.Load()),
		ActiveLeases: p.activeLeases.Load(), ActiveHandles: p.slots.len(),
		TotalDials: p.totalDials.Load(), DialErrors: p.dialErrors.Load(),
		CacheHits: p.cacheHits.Load(), ParentCASRejections: p.parentCASRejects.Load(),
		TeardownCompleted: p.teardownCompleted.Load(), TeardownEscalations: p.teardownEscalated.Load(),
		Halted: p.halted.Load(), Closed: p.closed.Load(),
	}
}

func (p *Pool) Close() error {
	if p == nil || !p.initialized {
		return ErrPoolNotInitialized
	}
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		p.haltCancel(ErrPoolClosed)
		p.revokeAllSlots(events.PoolActionRetired, ErrPoolClosed)
		p.actor.Stop()
		<-p.actor.Done()
		workErr := p.workNursery.Close()
		p.cleanupAfterActorExit()
		p.sealTeardownPending()
		_ = p.WaitPendingTeardowns(context.Background())
		tdErr := p.teardownNursery.Wait()
		p.closeErr = errors.Join(workErr, tdErr)
	})
	return p.closeErr
}
