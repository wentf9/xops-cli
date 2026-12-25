package pool

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestEvictIdleMultiHopSequentialLeavesFirst(t *testing.T) {
	defer goleak.VerifyNone(t)
	synctest.Test(t, func(t *testing.T) {
		clk := newSimClock()
		pl := mustPlan(t,
			mustHop(t, 0, "ev-root", "198.51.100.230", 22, 0, 0),
			mustHop(t, 1, "ev-mid", "198.51.100.231", 22, 0, 0),
			mustHop(t, 2, "ev-leaf", "198.51.100.232", 22, 0, 0),
		)
		dig0, _ := pl.HopDigestAt(0)
		dig1, _ := pl.HopDigestAt(1)
		dig2, _ := pl.HopDigestAt(2)

		var mu sync.Mutex
		var closeOrder []string
		h2Entered := make(chan struct{})
		h1Entered := make(chan struct{})
		releaseH2 := make(chan struct{})
		releaseH1 := make(chan struct{})
		var h0Conn, h1Conn, h2Conn *mockConn

		dialer := &mockDialer{
			hook: func(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
				mc := newMockConn(dig, hop.Endpoint())
				switch {
				case dig.Equal(dig0):
					h0Conn = mc
					mc.closeHook = func() error {
						mu.Lock()
						closeOrder = append(closeOrder, "H0")
						mu.Unlock()
						return nil
					}
				case dig.Equal(dig1):
					h1Conn = mc
					mc.closeHook = func() error {
						mu.Lock()
						closeOrder = append(closeOrder, "H1")
						mu.Unlock()
						close(h1Entered)
						<-releaseH1
						return nil
					}
				case dig.Equal(dig2):
					h2Conn = mc
					mc.closeHook = func() error {
						mu.Lock()
						closeOrder = append(closeOrder, "H2")
						mu.Unlock()
						close(h2Entered)
						<-releaseH2
						return nil
					}
				}
				return mc, nil
			},
		}

		p, _, _ := newTestPool(t, PoolConfig{Dialer: dialer, Clock: clk, TeardownGrace: 90 * time.Millisecond})
		defer func() {
			select {
			case <-releaseH2:
			default:
				close(releaseH2)
			}
			select {
			case <-releaseH1:
			default:
				close(releaseH1)
			}
			requireNoErr(t, p.Close(), "Pool.Close")
		}()

		ctx := context.Background()
		requireNoErr(t, p.WithLease(ctx, pl, func(context.Context, *Lease) error { return nil }), "warmup 3-hop chain")
		requireTrue(t, h0Conn != nil && h1Conn != nil && h2Conn != nil && p.Stats().ActiveConns == 3, "3-hop chain active")

		evicted := p.EvictIdle()
		requireTrue(t, evicted == 3, "EvictIdle must evict all 3 cascading idle hops")
		<-h2Entered
		synctest.Wait()
		if h1Conn.closeCount.Load() != 0 || h0Conn.closeCount.Load() != 0 {
			t.Fatalf("onEvictIdle broke leaves-first teardown while H2 was closing: H1.close=%d H0.close=%d",
				h1Conn.closeCount.Load(), h0Conn.closeCount.Load())
		}

		close(releaseH2)
		<-h1Entered
		synctest.Wait()
		if h0Conn.closeCount.Load() != 0 {
			t.Fatalf("onEvictIdle broke leaves-first teardown while H1 was closing: H0.close=%d", h0Conn.closeCount.Load())
		}

		close(releaseH1)
		requireNoErr(t, p.WaitPendingTeardowns(ctx), "WaitPendingTeardowns")
		mu.Lock()
		got := slices.Clone(closeOrder)
		mu.Unlock()
		want := []string{"H2", "H1", "H0"}
		if !slices.Equal(got, want) {
			t.Fatalf("close order = %v, want strict leaves-first %v", got, want)
		}
	})
}

func TestOnAbortRootAlreadyDetachedEmitsNoDuplicateEvictedEvent(t *testing.T) {
	cases := []struct {
		name      string
		trigger   func(t *testing.T, p *Pool, dig0 plan.HopDigest)
		wantEvict int
	}{
		{
			name: "RetireRootThenStuckLeafEscalates",
			trigger: func(t *testing.T, p *Pool, dig0 plan.HopDigest) {
				requireNoErr(t, p.RetireHop(dig0), "RetireHop(root)")
			},
			wantEvict: 0,
		},
		{
			name: "GateHaltedThenStuckLeafEscalates",
			trigger: func(_ *testing.T, p *Pool, _ plan.HopDigest) {
				p.GateHalted(errors.New("halt before stuck leaf escalation"))
			},
			wantEvict: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer goleak.VerifyNone(t)
			clk := newSimClock()
			bus, err := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 64})
			requireNoErr(t, err, "NewSystemBus")
			defer bus.Close()
			sub, err := bus.Subscribe()
			requireNoErr(t, err, "Subscribe")
			defer sub.Close()

			pl := mustPlan(t,
				mustHop(t, 0, "ab-root", "198.51.100.233", 22, 0, 0),
				mustHop(t, 1, "ab-leaf", "198.51.100.234", 22, 0, 0),
			)
			dig0, _ := pl.HopDigestAt(0)
			rootClosed := make(chan struct{})
			var rootConn, leafConn *mockConn
			dialer := &mockDialer{
				hook: func(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
					mc := newMockConn(dig, hop.Endpoint())
					if dig.Equal(dig0) {
						rootConn = mc
						mc.closeHook = func() error { close(rootClosed); return nil }
					} else {
						leafConn = mc
						mc.closeHook = func() error { <-rootClosed; return nil }
					}
					return mc, nil
				},
			}
			p, _, _ := newTestPool(t, PoolConfig{Dialer: dialer, Clock: clk, Bus: bus, TeardownGrace: 90 * time.Millisecond})

			ctx := context.Background()
			requireNoErr(t, p.WithLease(ctx, pl, func(context.Context, *Lease) error { return nil }), "warmup 2-hop")
			tc.trigger(t, p, dig0)
			clk.WaitTimerCreated(t, 1)
			clk.Advance(90 * time.Millisecond)
			requireNoErr(t, p.WaitPendingTeardowns(ctx), "WaitPendingTeardowns")
			waitConnClosedCh(t, leafConn, "stuck leaf unblocked by root abort")
			requireTrue(t, rootConn.closeCount.Load() == 1 && leafConn.closeCount.Load() == 1, "both conns closed once")
			requireNoErr(t, p.Close(), "Pool.Close")
			bus.Close()

			evictedCount := 0
			for {
				ev, ok, nErr := sub.Next(ctx)
				if !ok || nErr != nil {
					break
				}
				if ps, isPS := ev.(*events.PoolStateEvent); isPS && ps.Action() == events.PoolActionEvicted {
					evictedCount++
				}
			}
			if evictedCount != tc.wantEvict {
				t.Fatalf("%s: emitted %d duplicate PoolActionEvicted events, want %d", tc.name, evictedCount, tc.wantEvict)
			}
		})
	}
}

func TestLeaseAndPinnedConnPreserveHaltCause(t *testing.T) {
	defer goleak.VerifyNone(t)
	p, _, _ := newTestPool(t, PoolConfig{})
	defer func() { requireNoErr(t, p.Close(), "Pool.Close") }()

	ctx := context.Background()
	pl := mustPlan(t, mustHop(t, 0, "halt-cause", "198.51.100.235", 22, 0, 0))
	binding := mustBindingForPlan(t, pl.PlanDigest(), "tunnel", "halt-cause")
	hp, err := netaddr.ParseHostPort("10.0.0.9:8080")
	requireNoErr(t, err, "ParseHostPort")

	rootCause := errors.New("audit enospc root cause")
	var pinnedConn ports.TransportConn
	var leaseErr error

	requireNoErr(t, p.WithLease(ctx, pl, func(_ context.Context, lease *Lease) error {
		_, rErr := RegisterLeaseHandleWith[plan.KindTunnel](p, lease, binding, func(revokeCtx context.Context, conn ports.TransportConn) (*pinnedTransportRes, error) {
			pinnedConn = conn
			return &pinnedTransportRes{conn: conn, revokeCtx: revokeCtx, valid: true}, nil
		})
		requireNoErr(t, rErr, "RegisterLeaseHandleWith")
		p.GateHalted(rootCause)
		_, leaseErr = lease.OpenSession(ctx)
		return nil
	}), "WithLease")

	requireErrIs(t, leaseErr, ErrGateHalted, "Lease.OpenSession after GateHalted")
	requireErrIs(t, leaseErr, rootCause, "Lease.OpenSession must preserve underlying haltCause")

	_, pinnedErr := pinnedConn.DialTCP(ctx, hp)
	requireErrIs(t, pinnedErr, ErrGateHalted, "pinnedTransportConn.DialTCP after GateHalted")
	requireErrIs(t, pinnedErr, rootCause, "pinnedTransportConn.DialTCP must preserve underlying haltCause")
}
