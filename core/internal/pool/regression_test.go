package pool

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestKeepaliveRootEscalationConcurrentWithPoolClose(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := newSimClock()
	hop0 := mustHop(t, 0, "ka-root", "198.51.100.150", 22, 0, 3)
	hop1 := mustHop(t, 1, "ka-stuck-child", "198.51.100.151", 22, 0, 3)
	pl := mustPlan(t, hop0, hop1)
	dig0, _ := pl.HopDigestAt(0)
	dig1, _ := pl.HopDigestAt(1)

	bastionClosed := make(chan struct{})
	dialer := &mockDialer{
		hook: func(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
			mc := newMockConn(dig, hop.Endpoint())
			if dig.Equal(dig0) {
				mc.closeHook = func() error {
					close(bastionClosed)
					return nil
				}
			} else {
				mc.closeHook = func() error {
					<-bastionClosed
					return nil
				}
			}
			return mc, nil
		},
	}
	p, _, _ := newTestPool(t, PoolConfig{
		Dialer:                   dialer,
		Clock:                    clk,
		TeardownGrace:            90 * time.Millisecond,
		DefaultKeepaliveInterval: 500 * time.Millisecond,
	})

	ctx := context.Background()
	requireNoErr(t, p.WithLease(ctx, pl, func(context.Context, *Lease) error { return nil }), "dial 2-hop with keepalive")
	clk.WaitTimerCreated(t, 2)

	requireNoErr(t, p.RetireHop(dig1), "RetireHop(child)")
	clk.WaitTimerCreated(t, 3)

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			clk.Advance(90 * time.Millisecond)
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(context.Context) error {
			return p.Close()
		})
	})
	requireNoErr(t, err, "并发 90ms 升级与 Pool.Close")
	requireTrue(t, p.IsClosed() && p.Stats().ActiveLeases == 0 && p.Stats().ActiveConns == 0, "关闭后所有状态须归零")
}

func TestKeepaliveBlackholeTimeoutAndExplicitCountMaxZero(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := newSimClock()
	probeStarted := make(chan struct{}, 4)
	dialer := &mockDialer{
		hook: func(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
			mc := newMockConn(dig, hop.Endpoint())
			mc.kaHook = func(ctx context.Context) error {
				select {
				case probeStarted <- struct{}{}:
				default:
				}
				<-ctx.Done()
				return ctx.Err()
			}
			return mc, nil
		},
	}
	p, _, _ := newTestPool(t, PoolConfig{
		Dialer:                   dialer,
		Clock:                    clk,
		DefaultKeepaliveInterval: 20 * time.Millisecond,
	})
	defer func() { requireNoErr(t, p.Close(), "Pool.Close") }()

	hop0 := mustHopWithCountMax(t, 0, "blackhole-host", "198.51.100.152", 22, 0, algebraic.Some(uint32(0)))
	pl := mustPlan(t, hop0)
	ctx := context.Background()
	requireNoErr(t, p.WithLease(ctx, pl, func(context.Context, *Lease) error { return nil }), "dial blackhole-host")
	conn := dialer.lastConn()

	clk.WaitTimerCreated(t, 1)
	clk.Advance(20 * time.Millisecond)
	<-probeStarted

	clk.WaitTimerCreated(t, 2)
	clk.Advance(20 * time.Millisecond)

	waitConnClosedCh(t, conn, "黑洞保活首次超时即退役")
	requireNoErr(t, p.WaitPendingTeardowns(ctx), "WaitPendingTeardowns(blackhole)")
	requireTrue(t, conn.kaCount.Load() == 1 && p.Stats().ActiveConns == 0, "显式 ServerAliveCountMax=0 必须在首次超时后立即退役")
}

func TestPoolCloseInflightMultiHopDialConservesActiveLeases(t *testing.T) {
	defer goleak.VerifyNone(t)
	hop0 := mustHop(t, 0, "mh-root", "198.51.100.153", 22, 0, 0)
	hop1 := mustHop(t, 1, "mh-leaf", "198.51.100.154", 22, 0, 0)
	pl := mustPlan(t, hop0, hop1)
	dig1, _ := pl.HopDigestAt(1)

	hop1Entered := make(chan struct{}, 1)
	dialer := &mockDialer{
		hook: func(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
			if dig.Equal(dig1) {
				select {
				case hop1Entered <- struct{}{}:
				default:
				}
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return newMockConn(dig, hop.Endpoint()), nil
		},
	}
	p, _, _ := newTestPool(t, PoolConfig{Dialer: dialer})

	var leaseErr error
	err := conc.RunWait(context.Background(), func(ctx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			<-hop1Entered
			return p.Close()
		}); gErr != nil {
			return gErr
		}
		leaseErr = p.WithLease(ctx, pl, func(context.Context, *Lease) error { return nil })
		return nil
	})
	requireNoErr(t, err, "多跳在途拨号并发关闭驱动")
	requireErrIs(t, leaseErr, ErrPoolClosed, "关闭中断在途多跳拨号须返回 ErrPoolClosed")
	st := p.Stats()
	requireTrue(t, st.Closed && st.ActiveLeases == 0 && st.ActiveConns == 0 && st.DialingConns == 0, "多跳在途拨号被关闭后所有计数须严格归零")
}

func TestRetirePlanCancelsInflightDial(t *testing.T) {
	defer goleak.VerifyNone(t)
	pl := mustPlan(t, mustHop(t, 0, "rp-host", "198.51.100.155", 22, 0, 0))
	dialEntered := make(chan struct{}, 1)
	releaseDial := make(chan struct{})
	orphanCh := make(chan *mockConn, 1)

	dialer := &mockDialer{
		hook: func(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
			select {
			case dialEntered <- struct{}{}:
			default:
			}
			<-releaseDial
			mc := newMockConn(dig, hop.Endpoint())
			orphanCh <- mc
			return mc, nil
		},
	}
	p, _, _ := newTestPool(t, PoolConfig{Dialer: dialer})
	defer func() { requireNoErr(t, p.Close(), "Pool.Close") }()

	var leaseErr error
	err := conc.RunWait(context.Background(), func(ctx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			<-dialEntered
			if rErr := p.RetirePlan(pl.PlanDigest()); rErr != nil {
				return rErr
			}
			close(releaseDial)
			return nil
		}); gErr != nil {
			return gErr
		}
		leaseErr = p.WithLease(ctx, pl, func(context.Context, *Lease) error { return nil })
		return nil
	})
	requireNoErr(t, err, "RetirePlan 取消在途拨号驱动")
	requireErrIs(t, leaseErr, ErrHopRetired, "RetirePlan 取消在途拨号须返回 ErrHopRetired")
	waitMockConnFromCh(t, orphanCh, "RetirePlan 竞态返回孤儿连接关闭")
	requireNoErr(t, p.WaitPendingTeardowns(context.Background()), "WaitPendingTeardowns(retirePlan)")
	requireTrue(t, p.Stats().ActiveConns == 0 && p.Stats().DialingConns == 0, "已退役计划的在途拨号绝不可发布入池")
}

func TestGracefulCloseEmitsRetiredNotGateHaltedOnSystemBus(t *testing.T) {
	defer goleak.VerifyNone(t)
	bus, err := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 32})
	requireNoErr(t, err, "NewSystemBus")
	defer bus.Close()
	sub, err := bus.Subscribe()
	requireNoErr(t, err, "Subscribe")
	defer sub.Close()

	p, _, _ := newTestPool(t, PoolConfig{Bus: bus})
	pl := mustPlan(t, mustHop(t, 0, "ev-host", "198.51.100.156", 22, 0, 0))
	res := &mockManagedRes{label: "pty-close"}
	_, err = RegisterHandle[plan.KindPTY](p, pl.PlanDigest(), mustBindingForPlan(t, pl.PlanDigest(), "pty", "open"), res)
	requireNoErr(t, err, "RegisterHandle")

	requireNoErr(t, p.Close(), "Pool.Close")
	bus.Close()

	var sawRetired, sawGateHalted bool
	for {
		ev, ok, nErr := sub.Next(context.Background())
		if !ok || nErr != nil {
			break
		}
		if ps, isPS := ev.(*events.PoolStateEvent); isPS {
			if ps.Action() == events.PoolActionRetired && ps.HandleID().IsSome() {
				sawRetired = true
			}
			if ps.Action() == events.PoolActionGateHalted {
				sawGateHalted = true
			}
		}
	}
	requireTrue(t, sawRetired && !sawGateHalted, "正常 Pool.Close() 必须对句柄发布 PoolActionRetired 且严禁误报 PoolActionGateHalted")
}

type selfReleaseManagedRes struct {
	reaper   *conc.Nursery
	trigger  chan struct{}
	closed   atomic.Bool
	once     sync.Once
	release  func()
	relReady chan struct{}
}

func (r *selfReleaseManagedRes) IsValid() bool { return r != nil && !r.closed.Load() }
func (r *selfReleaseManagedRes) Close() error {
	r.once.Do(func() {
		r.closed.Store(true)
		r.reaper.Cancel(ErrHandleRevoked)
		_ = r.reaper.Close()
	})
	return nil
}

func TestReleaseHandleConcurrentWithPoolCloseLinearizedNoSyncSelfWait(t *testing.T) {
	defer goleak.VerifyNone(t)
	pl := mustPlan(t, mustHop(t, 0, "lin-host", "198.51.100.161", 22, 0, 0))
	binding := mustBindingForPlan(t, pl.PlanDigest(), "mux", "start")
	for range 40 {
		p, _, _ := newTestPool(t, PoolConfig{})
		reaper, err := conc.NewNursery(context.Background())
		requireNoErr(t, err, "NewNursery")
		res := &selfReleaseManagedRes{reaper: reaper, trigger: make(chan struct{}), relReady: make(chan struct{})}
		requireNoErr(t, reaper.Go(func(rCtx context.Context) error {
			select {
			case <-rCtx.Done():
				return nil
			case <-res.trigger:
			}
			select {
			case <-rCtx.Done():
				return nil
			case <-res.relReady:
			}
			res.release()
			return nil
		}), "reaper.Go")
		h, err := RegisterHandle[plan.KindMux](p, pl.PlanDigest(), binding, res)
		requireNoErr(t, err, "RegisterHandle")
		res.release = func() { _ = ReleaseHandle[plan.KindMux](p, h) }
		close(res.relReady)

		requireNoErr(t, conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
			start := make(chan struct{})
			if gErr := n.Go(func(context.Context) error { <-start; close(res.trigger); return nil }); gErr != nil {
				return gErr
			}
			if gErr := n.Go(func(context.Context) error { <-start; _ = p.Close(); return nil }); gErr != nil {
				return gErr
			}
			close(start)
			return nil
		}), "RunWait concurrent ReleaseHandle vs Pool.Close")
		requireTrue(t, res.closed.Load(), "资源必须已确定性关闭")
		requireNoErr(t, p.WaitPendingTeardowns(context.Background()), "WaitPendingTeardowns")
	}
}

func TestRetireAndGateHaltedActiveConnsLinearizedWithTeardown(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	for i := range 25 {
		p, dialer, _ := newTestPool(t, PoolConfig{})
		pl := mustPlan(t, mustHop(t, 0, "lin-td", "198.51.100.162", 22, 0, 0))
		dig, _ := pl.HopDigestAt(0)
		requireNoErr(t, p.WithLease(ctx, pl, func(context.Context, *Lease) error { return nil }), "WithLease")
		conn := dialer.lastConn()

		if i%2 == 0 {
			requireNoErr(t, p.RetireHop(dig), "RetireHop")
		} else {
			p.GateHalted(ErrGateHalted)
		}
		waitConnClosedCh(t, conn, "conn closed after retire/halt")
		requireTrue(t, p.Stats().ActiveConns == 0, "观测到 conn.Close() 后 Stats().ActiveConns 必须已为 0")
		requireNoErr(t, p.WaitPendingTeardowns(ctx), "WaitPendingTeardowns")
		requireTrue(t, p.Stats().ActiveConns == 0 && !conn.IsAlive(), "WaitPendingTeardowns 返回后计数归零且连接已关闭")
		requireNoErr(t, p.Close(), "Pool.Close")
	}
}

func TestHandleAcquireReqSkipsCanceledWaiterAndEmptyBatchTeardown(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	p, dialer, _ := newTestPool(t, PoolConfig{})
	defer func() { requireNoErr(t, p.Close(), "Pool.Close") }()

	pl := mustPlan(t, mustHop(t, 0, "zombie-waiter", "198.51.100.163", 22, 0, 0))
	dig, _ := pl.HopDigestAt(0)
	w := newAcquireWaiter(p.poolTraceID, algebraic.None[security.OperationID]())
	requireTrue(t, w.tryCancel(), "预取消 waiter 必须成功")
	requireNoErr(t, p.actor.SendAcquire(ctx, acquireMsg{
		kind: acqFastPlan, connPlan: pl, hopDigest: dig, waiter: w,
	}), "SendAcquire zombie waiter")
	_ = p.EvictIdle()
	requireTrue(t, dialer.dialCount.Load() == 0 && p.Stats().DialingConns == 0 && p.Stats().ActiveConns == 0,
		"已取消僵尸 waiter 不得触发拨号或残留活跃连接")

	p.incTeardownPending()
	p.scheduleTeardownBatchReserved(nil)
	requireNoErr(t, p.WaitPendingTeardowns(ctx), "空批 scheduleTeardownBatchReserved 必须归还 tdPending")
}

func TestSendBoundedKeepaliveArmsWatchdogTimerBeforeSendKeepalive(t *testing.T) {
	t.Run("SynchronousArmAndTimeoutBeforeSendKeepalive", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		clk := newSimClock()
		p, _, _ := newTestPool(t, PoolConfig{Clock: clk})
		defer func() { requireNoErr(t, p.Close(), "Pool.Close") }()

		ctx := context.Background()
		pl := mustPlan(t, mustHop(t, 0, "ka-arm-timeout", "198.51.100.164", 22, 0, 0))
		inst, err := p.acquirePlan(ctx, pl)
		requireNoErr(t, err, "acquirePlan")
		defer p.releaseHopLease(inst)

		mc, ok := inst.conn.(*mockConn)
		requireTrue(t, ok, "mockConn")
		beforeCreated, beforeArmed := clk.CreatedCount(), clk.ArmedCount()
		requireTrue(t, beforeCreated == 0 && beforeArmed == 0, "baseline timer counts must be zero")

		const timeout = 25 * time.Millisecond
		var seenCreated, seenArmed atomic.Int32
		mc.kaHook = func(probeCtx context.Context) error {
			seenCreated.Store(int32(clk.CreatedCount()))
			seenArmed.Store(int32(clk.ArmedCount()))
			clk.Advance(timeout)
			<-probeCtx.Done()
			return context.Cause(probeCtx)
		}

		probeErr := p.sendBoundedKeepalive(ctx, inst, timeout)
		requireErrIs(t, probeErr, context.DeadlineExceeded, "sendBoundedKeepalive timeout")
		requireTrue(t, int(seenCreated.Load()) == beforeCreated+1 && int(seenArmed.Load()) == beforeArmed+1,
			"sendBoundedKeepalive must arm watchdog timer synchronously before SendKeepalive")
	})

	t.Run("SynchronousArmBeforeSendKeepaliveSuccess", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		clk := newSimClock()
		p, _, _ := newTestPool(t, PoolConfig{Clock: clk})
		defer func() { requireNoErr(t, p.Close(), "Pool.Close") }()

		ctx := context.Background()
		pl := mustPlan(t, mustHop(t, 0, "ka-arm-ok", "198.51.100.165", 22, 0, 0))
		inst, err := p.acquirePlan(ctx, pl)
		requireNoErr(t, err, "acquirePlan")
		defer p.releaseHopLease(inst)

		mc, ok := inst.conn.(*mockConn)
		requireTrue(t, ok, "mockConn")
		beforeCreated, beforeArmed := clk.CreatedCount(), clk.ArmedCount()

		var seenCreated, seenArmed atomic.Int32
		mc.kaHook = func(context.Context) error {
			seenCreated.Store(int32(clk.CreatedCount()))
			seenArmed.Store(int32(clk.ArmedCount()))
			return nil
		}

		requireNoErr(t, p.sendBoundedKeepalive(ctx, inst, 25*time.Millisecond), "sendBoundedKeepalive success")
		requireTrue(t, int(seenCreated.Load()) == beforeCreated+1 && int(seenArmed.Load()) == beforeArmed+1,
			"sendBoundedKeepalive must arm watchdog timer synchronously before SendKeepalive on success")
	})
}

func TestActorDoneLateReplyConservesActiveLeases(t *testing.T) {
	t.Run("DeterministicActorDoneAfterClose", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		assertLateReplyDrainConservesLease(t, false, true, ErrPoolClosed)
	})

	t.Run("DeterministicActorDoneAfterGateHaltedAndClose", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		assertLateReplyDrainConservesLease(t, true, true, ErrGateHalted)
	})

	t.Run("DeterministicCancelWhileActorAlive", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		assertLateReplyDrainConservesLease(t, false, false, context.Canceled)
	})

	t.Run("ConcurrentPoolCloseAndGateHaltedAcquireReleaseRace", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		for i := range 24 {
			runLateReplyConservationRound(t, i%2 == 1)
		}
	})
}

func assertLateReplyDrainConservesLease(t *testing.T, haltBeforeClose, closePool bool, wantErr error) {
	t.Helper()
	p, _, _ := newTestPool(t, PoolConfig{})
	if closePool {
		defer func() { _ = p.Close() }()
	} else {
		defer func() { requireNoErr(t, p.Close(), "Pool.Close") }()
	}

	ctx := context.Background()
	pl := mustPlan(t, mustHop(t, 0, "late-reply", "198.51.100.166", 22, 0, 0))
	dig, _ := pl.HopDigestAt(0)
	inst, err := p.acquirePlan(ctx, pl)
	requireNoErr(t, err, "acquirePlan")
	requireTrue(t, p.Stats().ActiveLeases == 1, "active lease must be 1 before late-reply drain")

	w := newAcquireWaiter(p.poolTraceID, algebraic.None[security.OperationID]())
	requireTrue(t, w.tryGrant(inst, nil), "pre-grant waiter")

	fallbackErr := context.Canceled
	if haltBeforeClose {
		p.GateHalted(errors.New("late reply halt"))
	}
	if closePool {
		requireNoErr(t, p.Close(), "Pool.Close")
		fallbackErr = p.terminalStateError()
	}

	gotInst, gotErr := p.cancelOrDrainWaiter(acquireMsg{hopDigest: dig, waiter: w}, fallbackErr)
	requireTrue(t, gotInst == nil, "cancelOrDrainWaiter must return nil instance")
	requireErrIs(t, gotErr, wantErr, "cancelOrDrainWaiter error")
	requireTrue(t, p.Stats().ActiveLeases == 0, "ActiveLeases must conserve to 0 after late-reply drain")
	if !closePool {
		requireTrue(t, p.EvictIdle() == 1, "released cached hop must be evictable once lease is drained")
	}
}

func runLateReplyConservationRound(t *testing.T, haltFirst bool) {
	t.Helper()
	plCached := mustPlan(t, mustHop(t, 0, "race-cached", "198.51.100.167", 22, 0, 0))
	plDial := mustPlan(t, mustHop(t, 0, "race-dial", "198.51.100.168", 22, 0, 0))
	dialDig, _ := plDial.HopDigestAt(0)

	dialEntered := make(chan struct{}, 1)
	releaseDial := make(chan struct{})
	dialer := &mockDialer{
		hook: func(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
			if dig.Equal(dialDig) {
				select {
				case dialEntered <- struct{}{}:
				default:
				}
				select {
				case <-releaseDial:
					return newMockConn(dig, hop.Endpoint()), nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return newMockConn(dig, hop.Endpoint()), nil
		},
	}

	p, _, _ := newTestPool(t, PoolConfig{Dialer: dialer, AcquireBuffer: 2})
	ctx := context.Background()
	requireNoErr(t, p.WithLease(ctx, plCached, func(context.Context, *Lease) error { return nil }), "warmup cached plan")

	err := conc.RunWait(ctx, func(c context.Context, n *conc.Nursery) error {
		if gErr := spawnLateReplyWorkers(n, p, plCached, plDial); gErr != nil {
			return gErr
		}
		return n.Go(func(context.Context) error {
			<-dialEntered
			close(releaseDial)
			if haltFirst {
				p.GateHalted(errors.New("race halt"))
			}
			return p.Close()
		})
	})
	requireNoErr(t, err, "late-reply close/halt race driver")
	st := p.Stats()
	requireTrue(t, st.Closed && st.ActiveLeases == 0 && st.ActiveConns == 0 && st.DialingConns == 0,
		"ActiveLeases/ActiveConns/DialingConns must be 0 after close/halt race")
}

func spawnLateReplyWorkers(n *conc.Nursery, p *Pool, plCached, plDial plan.SealedConnectionPlan) error {
	for range 4 {
		if err := n.Go(func(c context.Context) error {
			for range 16 {
				if lErr := p.WithLease(c, plCached, func(context.Context, *Lease) error { return nil }); lErr != nil {
					return nil
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	for range 2 {
		if err := n.Go(func(c context.Context) error {
			_ = p.WithLease(c, plDial, func(context.Context, *Lease) error { return nil })
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func TestWaitPendingTeardowns90msEscalationAndABASafeInstanceRetire(t *testing.T) {
	t.Run("WaitPendingTeardowns90msRootEscalationUnblocksStuckLeaf", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		runWaitPendingTeardowns90msEscalation(t)
	})

	t.Run("ExactHopInstanceABASafeRetirementPreservesEpoch2", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		runExactHopInstanceABASafeRetirement(t)
	})
}

type stuck3HopFixture struct {
	rootConn *mockConn
	midConn  *mockConn
	leafConn *mockConn
	dialer   *mockDialer
}

func newStuck3HopFixture(dig0, dig1 plan.HopDigest) *stuck3HopFixture {
	fx := &stuck3HopFixture{}
	rootClosed := make(chan struct{})
	fx.dialer = &mockDialer{
		hook: func(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
			mc := newMockConn(dig, hop.Endpoint())
			switch {
			case dig.Equal(dig0):
				mc.closeHook = func() error { close(rootClosed); return nil }
				fx.rootConn = mc
			case dig.Equal(dig1):
				mc.closeHook = func() error { <-rootClosed; return nil }
				fx.midConn = mc
			default:
				mc.closeHook = func() error { <-rootClosed; return nil }
				fx.leafConn = mc
			}
			return mc, nil
		},
	}
	return fx
}

func runWaitPendingTeardowns90msEscalation(t *testing.T) {
	t.Helper()
	clk := newSimClock()
	pl := mustPlan(t,
		mustHop(t, 0, "esc-root", "198.51.100.169", 22, 0, 0),
		mustHop(t, 1, "esc-mid", "198.51.100.170", 22, 0, 0),
		mustHop(t, 2, "esc-leaf", "198.51.100.171", 22, 0, 0),
	)
	dig0, _ := pl.HopDigestAt(0)
	dig1, _ := pl.HopDigestAt(1)
	dig2, _ := pl.HopDigestAt(2)
	fx := newStuck3HopFixture(dig0, dig1)

	p, _, _ := newTestPool(t, PoolConfig{Dialer: fx.dialer, Clock: clk, TeardownGrace: 90 * time.Millisecond})
	defer func() { requireNoErr(t, p.Close(), "Pool.Close") }()

	ctx := context.Background()
	requireNoErr(t, p.WithLease(ctx, pl, func(context.Context, *Lease) error { return nil }), "dial 3-hop chain")
	requireTrue(t, fx.rootConn != nil && fx.midConn != nil && fx.leafConn != nil && p.Stats().ActiveConns == 3, "all 3 hops active")

	startVirtual := clk.Now()
	requireNoErr(t, p.RetireHop(dig2), "RetireHop(stuck leaf)")
	clk.WaitTimerCreated(t, 1)

	waitStarted := make(chan struct{})
	waitDone := make(chan error, 1)
	runErr := conc.RunWait(ctx, func(c context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			close(waitStarted)
			waitDone <- p.WaitPendingTeardowns(c)
			return nil
		}); gErr != nil {
			return gErr
		}
		<-waitStarted
		clk.Advance(89 * time.Millisecond)
		requireTrue(t, fx.rootConn.closeCount.Load() == 0 && p.Stats().TeardownEscalations == 0, "must not escalate before 90ms")
		assertNoWaitResult(t, waitDone, "WaitPendingTeardowns returned prematurely at 89ms")
		clk.Advance(1 * time.Millisecond)
		requireNoErr(t, awaitWaitResult(t, waitDone), "WaitPendingTeardowns at 90ms")
		return nil
	})
	requireNoErr(t, runErr, "90ms escalation driver")

	requireTrue(t, clk.Since(startVirtual) == 90*time.Millisecond, "root escalation must finish within 90ms virtual time")
	assertChanClosedNow(t, fx.rootConn.closedCh, "root.Close must complete before WaitPendingTeardowns returns")
	assertChanClosedNow(t, fx.midConn.closedCh, "mid.Close must complete before WaitPendingTeardowns returns")
	waitConnClosedCh(t, fx.leafConn, "stuck leaf must unblock via rootClosed")
	requireTrue(t, fx.rootConn.closeCount.Load() == 1 && fx.midConn.closeCount.Load() == 1 && fx.leafConn.closeCount.Load() == 1,
		"each hop must close exactly once")
	st := p.Stats()
	requireTrue(t, st.TeardownEscalations == 1 && st.ActiveConns == 0 && st.ActiveLeases == 0,
		"escalation stats and active counters must match")
}

func runExactHopInstanceABASafeRetirement(t *testing.T) {
	t.Helper()
	dialer := &mockDialer{}
	p, _, _ := newTestPool(t, PoolConfig{Dialer: dialer})
	defer func() { requireNoErr(t, p.Close(), "Pool.Close") }()

	ctx := context.Background()
	pl := mustPlan(t,
		mustHop(t, 0, "aba-root", "198.51.100.172", 22, 0, 0),
		mustHop(t, 1, "aba-leaf", "198.51.100.173", 22, 0, 0),
	)
	digRoot, _ := pl.HopDigestAt(0)

	instLeaf1, err := p.acquirePlan(ctx, pl)
	requireNoErr(t, err, "acquirePlan epoch1")
	instRoot1 := instLeaf1.parent
	lease1 := newLease(p, instLeaf1, pl.PlanDigest(), "aba-ep1")
	p.releaseHopLease(instLeaf1)

	requireNoErr(t, p.RetireHop(digRoot), "RetireHop epoch1 root")
	requireNoErr(t, p.WaitPendingTeardowns(ctx), "WaitPendingTeardowns epoch1")

	instLeaf2, err := p.acquirePlan(ctx, pl)
	requireNoErr(t, err, "acquirePlan epoch2")
	instRoot2 := instLeaf2.parent
	connRoot2, okR := instRoot2.conn.(*mockConn)
	connLeaf2, okL := instLeaf2.conn.(*mockConn)
	requireTrue(t, okR && okL && instRoot2 != instRoot1 && instLeaf2 != instLeaf1 && instLeaf2.epoch > instLeaf1.epoch,
		"reconnected epoch2 must allocate distinct hopInstance pointers and higher epoch")
	lease2 := newLease(p, instLeaf2, pl.PlanDigest(), "aba-ep2")
	p.releaseHopLease(instLeaf2)

	lease1.Retire()
	p.actor.SendControl(controlMsg{kind: ctrlRetireInstance, inst: instRoot1})
	p.actor.SendControl(controlMsg{kind: ctrlKeepaliveFailed, inst: instRoot1, err: errors.New("stale root ka")})
	p.actor.SendControl(controlMsg{kind: ctrlKeepaliveFailed, inst: instLeaf1, err: errors.New("stale leaf ka")})

	requireNoErr(t, p.WithLease(ctx, pl, func(_ context.Context, live *Lease) error {
		requireTrue(t, live.Epoch() == instLeaf2.epoch && live.IsAlive(), "epoch2 lease must remain intact")
		return nil
	}), "WithLease verify epoch2 unaffected by epoch1 retirement")
	requireTrue(t, connRoot2.IsAlive() && connRoot2.closeCount.Load() == 0 && connLeaf2.IsAlive() && connLeaf2.closeCount.Load() == 0,
		"stale epoch1 retirements must never close epoch2 connections")
	requireTrue(t, dialer.dialCount.Load() == 4 && p.Stats().ActiveConns == 2, "must not redial or evict epoch2")

	lease2.Retire()
	waitConnClosedCh(t, connLeaf2, "current epoch2 leaf retired")
	requireNoErr(t, p.WaitPendingTeardowns(ctx), "WaitPendingTeardowns epoch2 leaf")
	requireTrue(t, connLeaf2.closeCount.Load() == 1 && connRoot2.closeCount.Load() == 0 && p.Stats().ActiveConns == 1,
		"retiring current epoch2 leaf must close only leaf and keep healthy root")
}

func assertNoWaitResult(t *testing.T, ch <-chan error, msg string) {
	t.Helper()
	select {
	case err := <-ch:
		t.Fatalf("%s: %v", msg, err)
	default:
	}
}

func awaitWaitResult(t *testing.T, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("WaitPendingTeardowns deadlocked after 90ms escalation")
		return nil
	}
}

func assertChanClosedNow(t *testing.T, ch <-chan struct{}, msg string) {
	t.Helper()
	select {
	case <-ch:
	default:
		t.Fatal(msg)
	}
}

func TestThreeHopAncestorLivenessCASRejectsDeadGrandparent(t *testing.T) {
	t.Run("HandleHopAcquireRejectsDeadRootUnderLiveMid", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		runThreeHopDeadGrandparentAcquireTest(t)
	})
	t.Run("ValidateDialPublishRejectsDeadRootAndOrphanClosesLeaf", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		runThreeHopDeadGrandparentPublishTest(t)
	})
	t.Run("RegisterLeaseHandleWithReservesTdPendingOnAttachErr", func(t *testing.T) {
		defer goleak.VerifyNone(t)
		runAttachOrReserveCloseTeardownTest(t)
	})
}

func newThreeHopDeadRootSetup(t *testing.T) (plan.SealedConnectionPlan, plan.SealedConnectionPlan, plan.HopDigest, plan.HopDigest) {
	t.Helper()
	h0 := mustHop(t, 0, "gp-root", "198.51.100.174", 22, 0, 0)
	h1 := mustHop(t, 1, "gp-mid", "198.51.100.175", 22, 0, 0)
	h2 := mustHop(t, 2, "gp-leaf", "198.51.100.176", 22, 0, 0)
	midPlan := mustPlan(t, h0, h1)
	fullPlan := mustPlan(t, h0, h1, h2)
	dig0, _ := fullPlan.HopDigestAt(0)
	dig2, _ := fullPlan.HopDigestAt(2)
	return midPlan, fullPlan, dig0, dig2
}

func runThreeHopDeadGrandparentAcquireTest(t *testing.T) {
	t.Helper()
	midPlan, fullPlan, dig0, dig2 := newThreeHopDeadRootSetup(t)
	var rootConn *mockConn
	var leafDials atomic.Int32
	dialer := &mockDialer{
		hook: func(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
			mc := newMockConn(dig, hop.Endpoint())
			if dig.Equal(dig0) {
				rootConn = mc
			}
			if dig.Equal(dig2) {
				leafDials.Add(1)
			}
			return mc, nil
		},
	}
	p, _, _ := newTestPool(t, PoolConfig{Dialer: dialer})
	defer func() { requireNoErr(t, p.Close(), "Pool.Close") }()

	ctx := context.Background()
	midInst, err := p.acquirePlan(ctx, midPlan)
	requireNoErr(t, err, "acquirePlan(midPlan)")
	defer p.releaseHopLease(midInst)
	requireTrue(t, rootConn != nil && rootConn.IsAlive() && midInst.conn.IsAlive(), "root and mid must start alive")

	// Simulate async root transport death while mid.conn.IsAlive() remains true.
	rootConn.alive.Store(false)
	requireTrue(t, !rootConn.IsAlive() && midInst.conn.IsAlive(), "precondition: dead root, live mid")

	leafHop, _ := fullPlan.HopAt(2)
	_, err = p.acquireHop(ctx, leafHop, dig2, algebraic.Some(fullPlan.PlanDigest()), midInst, midInst.epoch)
	requireErrIs(t, err, ErrParentEpochChanged, "handleHopAcquire(leaf) must reject dead grandparent")
	requireTrue(t, leafDials.Load() == 0, "handleHopAcquire(leaf) must not dial leaf over dead root")
	requireTrue(t, p.Stats().ParentCASRejections >= 1, "ParentCASRejections must increment")
}

func runThreeHopDeadGrandparentPublishTest(t *testing.T) {
	t.Helper()
	midPlan, fullPlan, dig0, dig2 := newThreeHopDeadRootSetup(t)
	var rootConn *mockConn
	leafDialEntered := make(chan struct{}, 1)
	releaseLeafDial := make(chan struct{})
	leafConnCh := make(chan *mockConn, 1)

	dialer := &mockDialer{
		hook: func(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
			mc := newMockConn(dig, hop.Endpoint())
			if dig.Equal(dig0) {
				rootConn = mc
			}
			if dig.Equal(dig2) {
				select {
				case leafDialEntered <- struct{}{}:
				default:
				}
				<-releaseLeafDial
				leafConnCh <- mc
			}
			return mc, nil
		},
	}
	p, _, _ := newTestPool(t, PoolConfig{Dialer: dialer})
	defer func() { requireNoErr(t, p.Close(), "Pool.Close") }()

	ctx := context.Background()
	midInst, err := p.acquirePlan(ctx, midPlan)
	requireNoErr(t, err, "acquirePlan(midPlan)")
	defer p.releaseHopLease(midInst)
	requireTrue(t, rootConn != nil, "rootConn captured")

	leafHop, _ := fullPlan.HopAt(2)
	var acquireErr error
	runErr := conc.RunWait(ctx, func(c context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			<-leafDialEntered
			// Kill root transport asynchronously mid-dial while mid stays alive.
			rootConn.alive.Store(false)
			close(releaseLeafDial)
			return nil
		}); gErr != nil {
			return gErr
		}
		_, acquireErr = p.acquireHop(c, leafHop, dig2, algebraic.Some(fullPlan.PlanDigest()), midInst, midInst.epoch)
		return nil
	})
	requireNoErr(t, runErr, "conc.RunWait(3-hop mid-dial root death)")
	requireErrIs(t, acquireErr, ErrParentEpochChanged, "validateDialPublish(leaf) must reject dead grandparent")
	waitMockConnFromCh(t, leafConnCh, "orphan leaf connection must be closed")
	requireNoErr(t, p.WaitPendingTeardowns(ctx), "WaitPendingTeardowns(orphan leaf)")
	st := p.Stats()
	requireTrue(t, st.ActiveConns == 2 && st.ParentCASRejections >= 1, "leaf must not be published and CAS rejection must increment")
}

func runAttachOrReserveCloseTeardownTest(t *testing.T) {
	t.Helper()
	p, _, _ := newTestPool(t, PoolConfig{})
	defer func() { _ = p.Close() }()

	ctx := context.Background()
	pl := mustPlan(t, mustHop(t, 0, "res-td-node", "198.51.100.177", 22, 0, 0))
	binding := mustBindingForPlan(t, pl.PlanDigest(), "tunnel", "reserve-td")
	requireNoErr(t, p.WithLease(ctx, pl, func(context.Context, *Lease) error { return nil }), "warmup")

	id, err := plan.NewHandleIDFrom(p.entropy)
	requireNoErr(t, err, "NewHandleIDFrom")
	meta, err := p.slots.allocateHandle(p, id, pl.PlanDigest(), binding, plan.HandleKindOf[plan.KindTunnel]())
	requireNoErr(t, err, "allocateHandle")

	_ = p.RevokeHandlesByPlan(pl.PlanDigest())
	res := &mockManagedRes{label: "reserved-close"}
	reserved, attachErr := p.slots.attachResourceOrReserveClose(p, meta.id, meta.gen, res)
	requireErrIs(t, attachErr, ErrHandleRevoked, "attachResourceOrReserveClose must fail on revoked slot")
	requireTrue(t, reserved, "attachResourceOrReserveClose must reserve tdPending while pool is open")

	// tdPending is already reserved BEFORE scheduleResourceCloseReserved is called.
	waitStarted := make(chan struct{})
	waitDone := make(chan error, 1)
	runErr := conc.RunWait(ctx, func(c context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			close(waitStarted)
			waitDone <- p.WaitPendingTeardowns(c)
			return nil
		}); gErr != nil {
			return gErr
		}
		<-waitStarted
		assertNoWaitResult(t, waitDone, "WaitPendingTeardowns must block while attachResourceOrReserveClose reservation is active")
		p.scheduleResourceCloseReserved(res)
		requireNoErr(t, awaitWaitResult(t, waitDone), "WaitPendingTeardowns after scheduleResourceCloseReserved")
		return nil
	})
	requireNoErr(t, runErr, "conc.RunWait(attachResourceOrReserveClose)")
	requireTrue(t, res.closeCount.Load() == 1, "resource must be closed exactly once")
}

func TestRegisterLeaseHandleWithLateStartAfterPoolCloseKeepsPoolDrained(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	p, _, _ := newTestPool(t, PoolConfig{})
	defer func() { _ = p.Close() }()

	pl := mustPlan(t, mustHop(t, 0, "postclose-node", "198.51.100.178", 22, 0, 0))
	binding := mustBindingForPlan(t, pl.PlanDigest(), "tunnel", "postclose-drain")

	inStart := make(chan struct{})
	releaseStart := make(chan struct{})
	closeEntered := make(chan struct{})
	releaseClose := make(chan struct{})
	res := &mockManagedRes{
		label: "late-postclose-res",
		closeHook: func() error {
			close(closeEntered)
			<-releaseClose
			return nil
		},
	}

	var regErr error
	runErr := conc.RunWait(ctx, func(c context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(gc context.Context) error {
			return p.WithLease(gc, pl, func(_ context.Context, lease *Lease) error {
				_, regErr = RegisterLeaseHandleWith[plan.KindTunnel](p, lease, binding, func(revokeCtx context.Context, _ ports.TransportConn) (*mockManagedRes, error) {
					close(inStart)
					<-releaseStart
					<-revokeCtx.Done()
					return res, nil
				})
				return nil
			})
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(context.Context) error {
			<-inStart
			requireNoErr(t, p.Close(), "Pool.Close must return nil while external start() is still running")
			close(releaseStart)
			<-closeEntered
			p.tdMu.Lock()
			pending, sealed := p.tdPending, p.tdSealed
			p.tdMu.Unlock()
			requireTrue(t, sealed && pending == 0, "late post-Close attachResourceOrReserveClose must never resurrect tdPending")
			requireNoErr(t, p.WaitPendingTeardowns(c), "WaitPendingTeardowns must stay immediately drained after Pool.Close")
			close(releaseClose)
			return nil
		})
	})
	requireNoErr(t, runErr, "conc.RunWait(late post-Close start)")
	requireErrIs(t, regErr, ErrPoolClosed, "late RegisterLeaseHandleWith must fail with ErrPoolClosed")
	requireTrue(t, res.closeCount.Load() == 1, "late resource must be closed synchronously exactly once")
}

func TestThreeHopFastPathDeadGrandparentRetiresEntireSubtree(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, fullPlan, dig0, _ := newThreeHopDeadRootSetup(t)
	var firstChain []*mockConn
	var mu sync.Mutex
	dialer := &mockDialer{
		hook: func(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
			mc := newMockConn(dig, hop.Endpoint())
			mu.Lock()
			if len(firstChain) < 3 {
				firstChain = append(firstChain, mc)
			}
			mu.Unlock()
			return mc, nil
		},
	}
	p, _, _ := newTestPool(t, PoolConfig{Dialer: dialer, MaxConns: 3})
	defer func() { requireNoErr(t, p.Close(), "Pool.Close") }()

	ctx := context.Background()
	var ep1 uint64
	requireNoErr(t, p.WithLease(ctx, fullPlan, func(_ context.Context, l *Lease) error {
		ep1 = l.Epoch()
		return nil
	}), "warmup 3-hop chain")
	requireTrue(t, p.Stats().ActiveConns == 3 && len(firstChain) == 3, "all 3 hops must be active")
	requireTrue(t, firstChain[0].HopDigest().Equal(dig0), "firstChain[0] must be root")

	// Kill root asynchronously while mid and leaf remain alive.
	firstChain[0].alive.Store(false)
	requireTrue(t, !firstChain[0].IsAlive() && firstChain[1].IsAlive() && firstChain[2].IsAlive(), "precondition: dead root, live mid & leaf")

	var ep2 uint64
	requireNoErr(t, p.WithLease(ctx, fullPlan, func(_ context.Context, l *Lease) error {
		ep2 = l.Epoch()
		return nil
	}), "fast-path detect dead root and redial 3-hop chain")
	requireTrue(t, ep2 > ep1, "must redial fresh leaf epoch after retiring dead root subtree")
	requireNoErr(t, p.WaitPendingTeardowns(ctx), "WaitPendingTeardowns")
	for i, c := range firstChain {
		requireTrue(t, c.closeCount.Load() == 1, "old 3-hop chain member must be closed once")
		_ = i
	}
	requireTrue(t, p.Stats().ActiveConns == 3 && dialer.dialCount.Load() == 6, "fresh 3-hop chain must replace retired 3-hop chain")
}

func TestCloseCloserBoundedGraceTimeoutAndCloseInstanceDirectReentry(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := newSimClock()
	p, _, _ := newTestPool(t, PoolConfig{Dialer: &mockDialer{}, Clock: clk})
	defer func() { requireNoErr(t, p.Close(), "Pool.Close") }()

	// Verify closeInstanceDirect closes the underlying conn exactly once on repeated calls.
	hop0 := mustHop(t, 0, "reentry", "198.51.100.160", 22, 0, 3)
	pl := mustPlan(t, hop0)
	dig0, _ := pl.HopDigestAt(0)
	mc := newMockConn(dig0, hop0.Endpoint())
	inst := &hopInstance{conn: mc, closeDone: make(chan struct{})}
	p.closeInstanceDirect(inst)
	p.closeInstanceDirect(inst)
	requireTrue(t, mc.closeCount.Load() == 1, "closeInstanceDirect must be idempotent via closeOnce")
	select {
	case <-inst.closeDone:
	default:
		t.Fatal("closeInstanceDirect must close closeDone")
	}

	// Verify closeCloserBounded escalates when a managed resource exceeds teardownGrace (90ms).
	closeEntered := make(chan struct{})
	releaseClose := make(chan struct{})
	defer close(releaseClose)
	res := &mockManagedRes{
		label: "stuck-res",
		closeHook: func() error {
			close(closeEntered)
			<-releaseClose
			return nil
		},
	}
	requireTrue(t, p.tryIncTeardownPending(), "tryIncTeardownPending")
	p.scheduleResourceCloseReserved(res)
	<-closeEntered
	clk.WaitTimerCreated(t, 1)
	clk.Advance(p.teardownGrace + time.Millisecond)
	waitCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	requireNoErr(t, p.WaitPendingTeardowns(waitCtx), "WaitPendingTeardowns must return after grace escalation")
	requireTrue(t, p.teardownEscalated.Load() == 1, "expected teardownEscalated == 1 on stuck resource")
}
