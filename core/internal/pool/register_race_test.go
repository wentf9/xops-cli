package pool

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
)

type blockingNowClock struct {
	*simClock
	mu      sync.Mutex
	arm     bool
	entered chan struct{}
	release chan struct{}
}

func newBlockingNowClock() *blockingNowClock {
	return &blockingNowClock{simClock: newSimClock()}
}

func (c *blockingNowClock) armNextNow() (<-chan struct{}, func()) {
	ent := make(chan struct{})
	rel := make(chan struct{})
	c.mu.Lock()
	c.arm = true
	c.entered = ent
	c.release = rel
	c.mu.Unlock()
	var once sync.Once
	return ent, func() { once.Do(func() { close(rel) }) }
}

func (c *blockingNowClock) Now() time.Time {
	c.mu.Lock()
	var ent, rel chan struct{}
	if c.arm {
		c.arm = false
		ent, rel = c.entered, c.release
	}
	c.mu.Unlock()
	if ent != nil {
		close(ent)
		<-rel
	}
	return c.simClock.Now()
}

func waitPoolCond(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal(msg)
		}
		runtime.Gosched()
	}
}

func pauseActorOnRelease(t *testing.T, p *Pool, clk *blockingNowClock, plOther plan.SealedConnectionPlan) (func(), <-chan struct{}) {
	t.Helper()
	dummyInst, err := p.acquirePlan(context.Background(), plOther)
	requireNoErr(t, err, "acquirePlan(pause dummy)")
	entered, resume := clk.armNextNow()
	doneCh := make(chan struct{})
	requireTrue(t, p.actor.SendControl(controlMsg{kind: ctrlReleaseLease, inst: dummyInst, doneCh: doneCh}), "SendControl(pause actor)")
	<-entered
	return resume, doneCh
}

type prePinRaceCase struct {
	name          string
	useLease      bool
	withActiveHop bool
	disruptor     string
	wantErr       error
}

func TestRegisterHandleTwoPhasePrePinEvictionNeverClosesResource(t *testing.T) {
	cases := []prePinRaceCase{
		{name: "RegisterHandle_WithHop_RevokeHandlesByPlan", useLease: false, withActiveHop: true, disruptor: "revokePlan", wantErr: ErrHandleRevoked},
		{name: "RegisterHandle_NoHop_RevokeHandlesByPlan", useLease: false, withActiveHop: false, disruptor: "revokePlan", wantErr: ErrHandleRevoked},
		{name: "RegisterHandle_WithHop_GateHalted", useLease: false, withActiveHop: true, disruptor: "halt", wantErr: ErrGateHalted},
		{name: "RegisterHandle_NoHop_GateHalted", useLease: false, withActiveHop: false, disruptor: "halt", wantErr: ErrGateHalted},
		{name: "RegisterHandle_WithHop_PoolClose", useLease: false, withActiveHop: true, disruptor: "close", wantErr: ErrPoolClosed},
		{name: "RegisterLeaseHandle_RevokeHandlesByPlan", useLease: true, withActiveHop: true, disruptor: "revokePlan", wantErr: ErrHandleRevoked},
		{name: "RegisterLeaseHandle_GateHalted", useLease: true, withActiveHop: true, disruptor: "halt", wantErr: ErrGateHalted},
		{name: "RegisterLeaseHandle_PoolClose", useLease: true, withActiveHop: true, disruptor: "close", wantErr: ErrPoolClosed},
		{name: "RegisterLeaseHandle_RetireHopAheadOfPin", useLease: true, withActiveHop: true, disruptor: "retireAhead", wantErr: ErrLeaseRevoked},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer goleak.VerifyNone(t)
			runPrePinRaceCase(t, tc)
		})
	}
}

func runPrePinRaceCase(t *testing.T, tc prePinRaceCase) {
	t.Helper()
	ctx := context.Background()
	clk := newBlockingNowClock()
	p, _, _ := newTestPool(t, PoolConfig{Clock: clk})
	defer func() { _ = p.Close() }()

	pl := mustPlan(t, mustHop(t, 0, "prepin-target", "198.51.100.201", 22, 0, 0))
	plOther := mustPlan(t, mustHop(t, 0, "prepin-pause", "198.51.100.202", 22, 0, 0))
	hopDig, _ := pl.HopDigestAt(0)
	binding := mustBindingForPlan(t, pl.PlanDigest(), "tunnel", "prepin")

	var lease *Lease
	var heldInst *hopInstance
	if tc.withActiveHop {
		inst, err := p.acquirePlan(ctx, pl)
		requireNoErr(t, err, "acquirePlan(target)")
		if tc.useLease {
			heldInst = inst
			lease = newLease(p, inst, pl.PlanDigest(), "prepin-lease")
		} else {
			p.releaseHopLease(inst)
		}
	}

	resumeActor, pauseDone := pauseActorOnRelease(t, p, clk, plOther)
	var retireDone chan struct{}
	if tc.disruptor == "retireAhead" {
		retireDone = make(chan struct{})
		requireTrue(t, p.actor.SendControl(controlMsg{kind: ctrlRetireHop, hopDigest: hopDig, doneCh: retireDone}), "SendControl(retireAhead)")
	}
	res := &mockManagedRes{label: tc.name}
	var regErr error

	runErr := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			if tc.useLease {
				_, regErr = RegisterLeaseHandle[plan.KindTunnel](p, lease, binding, res)
			} else {
				_, regErr = RegisterHandle[plan.KindTunnel](p, pl.PlanDigest(), binding, res)
			}
			return nil
		}); err != nil {
			return err
		}
		waitPoolCond(t, func() bool { return p.slots.len() == 1 }, "slot allocation did not reach pre-pin window")
		return triggerPrePinDisruptor(t, n, p, pl, tc.disruptor, resumeActor)
	})
	requireNoErr(t, runErr, "conc.RunWait(pre-pin race)")
	<-pauseDone
	if retireDone != nil {
		<-retireDone
	}

	if heldInst != nil {
		lease.invalidate()
		p.releaseHopLease(heldInst)
	}

	requireErrIs(t, regErr, tc.wantErr, "registration error")
	requireTrue(t, res.closeCount.Load() == 0, "pool must NEVER close resource when registration returns error")
	requireTrue(t, p.Stats().ActiveHandles == 0, "failed registration must not leak slot")

	if tc.disruptor != "close" {
		requireNoErr(t, p.WaitPendingTeardowns(ctx), "WaitPendingTeardowns")
		requireTrue(t, res.closeCount.Load() == 0, "resource must stay unclosed after pending teardowns")
		if tc.disruptor == "revokePlan" {
			_ = p.EvictIdle()
			requireNoErr(t, p.WaitPendingTeardowns(ctx), "WaitPendingTeardowns(evict)")
			requireTrue(t, p.Stats().ActiveConns == 0, "no leaked hop pin may block EvictIdle")
		}
		requireNoErr(t, p.Close(), "Pool.Close")
	}
	requireTrue(t, res.closeCount.Load() == 0, "resource must STILL be unclosed even after Pool.Close")
	st := p.Stats()
	requireTrue(t, st.Closed && st.ActiveHandles == 0 && st.ActiveConns == 0 && st.ActiveLeases == 0, "post-close pool counters must be zero")
}

func triggerPrePinDisruptor(t *testing.T, n *conc.Nursery, p *Pool, pl plan.SealedConnectionPlan, disruptor string, resumeActor func()) error {
	t.Helper()
	switch disruptor {
	case "revokePlan":
		_ = p.RevokeHandlesByPlan(pl.PlanDigest())
		waitPoolCond(t, func() bool { return p.slots.len() == 0 }, "RevokeHandlesByPlan did not evict pre-pin slot")
		resumeActor()
		return nil
	case "halt":
		if err := n.Go(func(context.Context) error {
			p.GateHalted(errors.New("pre-pin halt"))
			return nil
		}); err != nil {
			resumeActor()
			return err
		}
		waitPoolCond(t, func() bool { return p.IsHalted() && p.slots.len() == 0 }, "GateHalted did not evict pre-pin slot")
		resumeActor()
		return nil
	case "close":
		if err := n.Go(func(context.Context) error {
			return p.Close()
		}); err != nil {
			resumeActor()
			return err
		}
		waitPoolCond(t, func() bool { return p.IsClosed() && p.slots.len() == 0 }, "Pool.Close did not evict pre-pin slot")
		resumeActor()
		return nil
	case "retireAhead":
		resumeActor()
		return nil
	default:
		resumeActor()
		return errors.New("unknown disruptor")
	}
}

type ownershipRecord struct {
	res    *mockManagedRes
	handle plan.ManagedHandle[plan.KindTunnel]
	err    error
}

func TestRegisterHandleConcurrentOwnershipStressRace(t *testing.T) {
	disruptors := []string{"halt", "close", "retireHop", "revokePlan"}
	for _, d := range disruptors {
		t.Run(d, func(t *testing.T) {
			defer goleak.VerifyNone(t)
			for range 12 {
				runRegisterOwnershipStressRound(t, d)
			}
		})
	}
}

func runRegisterOwnershipStressRound(t *testing.T, disruptor string) {
	t.Helper()
	ctx := context.Background()
	p, _, _ := newTestPool(t, PoolConfig{MaxConns: 8})
	defer func() { _ = p.Close() }()

	pl := mustPlan(t,
		mustHop(t, 0, "own-root", "198.51.100.210", 22, 0, 0),
		mustHop(t, 1, "own-leaf", "198.51.100.211", 22, 0, 0),
	)
	leafDig, _ := pl.HopDigestAt(1)
	binding := mustBindingForPlan(t, pl.PlanDigest(), "tunnel", "stress")
	requireNoErr(t, p.WithLease(ctx, pl, func(context.Context, *Lease) error { return nil }), "warmup dial")

	var mu sync.Mutex
	var records []ownershipRecord
	var attempts atomic.Int64

	recordResult := func(res *mockManagedRes, h plan.ManagedHandle[plan.KindTunnel], err error) {
		if err != nil && res.closeCount.Load() != 0 {
			t.Errorf("%s: registration returned error (%v) but pool already closed resource (closeCount=%d)", disruptor, err, res.closeCount.Load())
		}
		mu.Lock()
		records = append(records, ownershipRecord{res: res, handle: h, err: err})
		mu.Unlock()
	}

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		start := make(chan struct{})
		for w := range 6 {
			workerID := w
			if gErr := n.Go(func(c context.Context) error {
				<-start
				return runOwnershipStressWorker(c, p, pl, binding, workerID, &attempts, recordResult)
			}); gErr != nil {
				return gErr
			}
		}
		if gErr := n.Go(func(context.Context) error {
			<-start
			return runOwnershipStressDisruptor(p, pl, leafDig, disruptor, &attempts)
		}); gErr != nil {
			return gErr
		}
		close(start)
		return nil
	})
	requireNoErr(t, err, "stress RunWait")
	verifyOwnershipStressPostRun(t, ctx, p, disruptor, records)
}

func verifyOwnershipStressPostRun(t *testing.T, ctx context.Context, p *Pool, disruptor string, records []ownershipRecord) {
	t.Helper()
	if disruptor == "retireHop" || disruptor == "revokePlan" {
		for _, rec := range records {
			if rec.err == nil {
				_ = ReleaseHandle[plan.KindTunnel](p, rec.handle)
			}
		}
		requireNoErr(t, p.WaitPendingTeardowns(ctx), "WaitPendingTeardowns(non-terminal)")
		requireTrue(t, p.Stats().ActiveHandles == 0, "all handles must be cleared after release")
		_ = p.EvictIdle()
		requireNoErr(t, p.WaitPendingTeardowns(ctx), "WaitPendingTeardowns(evict)")
		requireTrue(t, p.Stats().ActiveConns == 0 && p.Stats().ActiveLeases == 0, "zero leaked pins or leases after non-terminal race")
	}

	requireNoErr(t, p.Close(), "Pool.Close")
	for i, rec := range records {
		got := rec.res.closeCount.Load()
		if rec.err == nil && got != 1 {
			t.Fatalf("%s record[%d]: err==nil requires pool to close resource exactly once, got closeCount=%d", disruptor, i, got)
		}
		if rec.err != nil && got != 0 {
			t.Fatalf("%s record[%d]: err==%v requires pool to NEVER close resource, got closeCount=%d", disruptor, i, rec.err, got)
		}
	}
	st := p.Stats()
	requireTrue(t, st.Closed && st.ActiveHandles == 0 && st.ActiveConns == 0 && st.ActiveLeases == 0, "post-close stats must be zero")
}

func runOwnershipStressWorker(
	ctx context.Context,
	p *Pool,
	pl plan.SealedConnectionPlan,
	binding security.OperationBinding,
	workerID int,
	attempts *atomic.Int64,
	record func(*mockManagedRes, plan.ManagedHandle[plan.KindTunnel], error),
) error {
	for range 12 {
		attempts.Add(1)
		if workerID%2 == 0 {
			res := &mockManagedRes{label: "reg-handle"}
			h, err := RegisterHandle[plan.KindTunnel](p, pl.PlanDigest(), binding, res)
			record(res, h, err)
			continue
		}
		var res *mockManagedRes
		var h plan.ManagedHandle[plan.KindTunnel]
		var regErr error
		called := false
		_ = p.WithLease(ctx, pl, func(_ context.Context, lease *Lease) error {
			res = &mockManagedRes{label: "reg-lease-handle"}
			called = true
			h, regErr = RegisterLeaseHandle[plan.KindTunnel](p, lease, binding, res)
			return regErr
		})
		if called {
			record(res, h, regErr)
		}
	}
	return nil
}

func runOwnershipStressDisruptor(p *Pool, pl plan.SealedConnectionPlan, leafDig plan.HopDigest, disruptor string, attempts *atomic.Int64) error {
	for attempts.Load() < 3 {
		runtime.Gosched()
	}
	switch disruptor {
	case "halt":
		p.GateHalted(errors.New("stress halt"))
	case "close":
		_ = p.Close()
	case "retireHop":
		for range 8 {
			_ = p.RetireHop(leafDig)
			runtime.Gosched()
		}
	case "revokePlan":
		for range 12 {
			_ = p.RevokeHandlesByPlan(pl.PlanDigest())
			runtime.Gosched()
		}
	}
	return nil
}

type postPinRaceCase struct {
	name      string
	pinStrict bool
	disruptor string
	wantErr   error
}

func TestRegisterHandlePostPinPreAttachEvictionUnpinsAndNeverClosesResource(t *testing.T) {
	cases := []postPinRaceCase{
		{name: "AutoPin_RevokeHandlesByPlan", pinStrict: false, disruptor: "revokePlan", wantErr: ErrHandleRevoked},
		{name: "StrictPin_RevokeHandlesByPlan", pinStrict: true, disruptor: "revokePlan", wantErr: ErrHandleRevoked},
		{name: "AutoPin_RetireHop", pinStrict: false, disruptor: "retireHop", wantErr: ErrHandleRevoked},
		{name: "StrictPin_RetireHop", pinStrict: true, disruptor: "retireHop", wantErr: ErrHandleRevoked},
		{name: "AutoPin_GateHalted", pinStrict: false, disruptor: "halt", wantErr: ErrGateHalted},
		{name: "StrictPin_GateHalted", pinStrict: true, disruptor: "halt", wantErr: ErrGateHalted},
		{name: "AutoPin_HaltedFlagBeforeRevokeAllSlots", pinStrict: false, disruptor: "haltFlagOnly", wantErr: ErrGateHalted},
		{name: "StrictPin_PoolClose", pinStrict: true, disruptor: "close", wantErr: ErrPoolClosed},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer goleak.VerifyNone(t)
			runPostPinPreAttachCase(t, tc)
		})
	}
}

func runPostPinPreAttachCase(t *testing.T, tc postPinRaceCase) {
	t.Helper()
	ctx := context.Background()
	p, _, _ := newTestPool(t, PoolConfig{})
	defer func() { _ = p.Close() }()

	pl := mustPlan(t, mustHop(t, 0, "postpin-hop", "198.51.100.220", 22, 0, 0))
	hopDig, _ := pl.HopDigestAt(0)
	binding := mustBindingForPlan(t, pl.PlanDigest(), "tunnel", "postpin")

	var hopEpoch uint64
	requireNoErr(t, p.WithLease(ctx, pl, func(_ context.Context, lease *Lease) error {
		hopEpoch = lease.Epoch()
		return nil
	}), "WithLease(warmup)")

	id, err := plan.NewHandleIDFrom(p.entropy)
	requireNoErr(t, err, "NewHandleIDFrom")
	meta, err := p.slots.allocateHandle(p, id, pl.PlanDigest(), binding, plan.HandleKindOf[plan.KindTunnel]())
	requireNoErr(t, err, "allocateHandle")
	typed, err := plan.NewManagedHandle[plan.KindTunnel](meta.id, meta.gen, pl.PlanDigest(), binding)
	requireNoErr(t, err, "NewManagedHandle")

	// Before attachResource commits, handle lookup APIs must fail-closed with ErrHandleNotFound.
	_, err = InspectHandle[plan.KindTunnel](p, typed)
	requireErrIs(t, err, ErrHandleNotFound, "InspectHandle before attachResource")
	err = WithManagedHandle[plan.KindTunnel, *mockManagedRes](ctx, p, typed, func(context.Context, *mockManagedRes) error { return nil })
	requireErrIs(t, err, ErrHandleNotFound, "WithManagedHandle before attachResource")
	err = ReleaseHandle[plan.KindTunnel](p, typed)
	requireErrIs(t, err, ErrHandleNotFound, "ReleaseHandle before attachResource")

	var pinHop plan.HopDigest
	var pinEpoch uint64
	if tc.pinStrict {
		pinHop, pinEpoch = hopDig, hopEpoch
	}
	inst, err := p.pinHandleOnActor(meta.id, meta.gen, pl.PlanDigest(), pinHop, pinEpoch, tc.pinStrict)
	requireNoErr(t, err, "pinHandleOnActor")
	requireTrue(t, inst != nil, "expected hop pin to bind active hopInstance")
	requireTrue(t, p.EvictIdle() == 0, "pinned hop must resist EvictIdle before disruption")

	switch tc.disruptor {
	case "revokePlan":
		_ = p.RevokeHandlesByPlan(pl.PlanDigest())
	case "retireHop":
		requireNoErr(t, p.RetireHop(hopDig), "RetireHop")
	case "halt":
		p.GateHalted(errors.New("post-pin halt"))
	case "haltFlagOnly":
		// Simulates GateHalted having set halted=true right before revokeAllSlots acquires slots.mu.
		_ = p.recordHaltReason(errors.New("post-pin halt flag race"))
	case "close":
		requireNoErr(t, p.Close(), "Pool.Close")
	}

	res := &mockManagedRes{label: tc.name}
	attachErr := p.slots.attachResource(p, meta.id, meta.gen, res)
	requireErrIs(t, attachErr, tc.wantErr, "attachResource error")
	p.rollbackSlot(meta.id, meta.gen)
	if inst != nil {
		p.sendUnpinIfBound(inst.digest, inst.epoch, meta.id, meta.gen)
	}

	requireTrue(t, res.closeCount.Load() == 0, "failed attachResource must NEVER close caller resource")
	requireTrue(t, p.Stats().ActiveHandles == 0, "slot must be cleaned up after failed attachResource")
	if tc.disruptor == "revokePlan" || tc.disruptor == "haltFlagOnly" {
		requireTrue(t, p.EvictIdle() == 1, "unpinned hop must become immediately evictable with zero leaked pin")
		requireNoErr(t, p.WaitPendingTeardowns(ctx), "WaitPendingTeardowns(evict)")
		requireTrue(t, p.Stats().ActiveConns == 0, "ActiveConns must drop to 0 after unpin + EvictIdle")
	}
	if tc.disruptor != "close" {
		requireNoErr(t, p.WaitPendingTeardowns(ctx), "WaitPendingTeardowns")
		requireNoErr(t, p.Close(), "Pool.Close")
	}
	requireTrue(t, res.closeCount.Load() == 0, "caller resource must remain unclosed even after Pool.Close")
}
