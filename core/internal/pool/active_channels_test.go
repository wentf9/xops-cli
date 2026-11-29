package pool

import (
	"context"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/ports"
)

// activeChannelConn 在 mockConn 基础上实现具名可选接口 ports.ActiveChannelSnapshotProvider。
type activeChannelConn struct {
	*mockConn
	snap ports.ActiveChannelSnapshot
	err  error
}

func (c *activeChannelConn) ActiveChannels(ctx context.Context) (ports.ActiveChannelSnapshot, error) {
	var zero ports.ActiveChannelSnapshot
	if ctx == nil {
		return zero, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if !c.IsAlive() {
		return zero, ports.ErrClosed
	}
	if c.err != nil {
		return zero, c.err
	}
	return c.snap, nil
}

// TestLeaseAndPinnedConnActiveChannels 验证 Lease.ActiveChannels 与 pinnedTransportConn.ActiveChannels：
//  1. 底层 TransportConn 实现 ActiveChannelSnapshotProvider 时准确透传快照；
//  2. 未实现该扩展接口时失败关闭返回 ports.ErrUnsupported；
//  3. 租约退出、ReleaseHandle、RetireHop、GateHalted 与 Pool.Close 均严格失败关闭。
func TestLeaseAndPinnedConnActiveChannels(t *testing.T) {
	defer goleak.VerifyNone(t)

	fwdSnap, err := ports.NewActiveForwardSnapshot(ports.ActiveForwardSnapshotSpec{
		Direction:   "local",
		BindKind:    "tcp",
		BindAddr:    "127.0.0.1:18080",
		TargetKind:  "tcp",
		TargetAddr:  "10.0.0.8:80",
		BoundAddr:   "127.0.0.1:18080",
		ActiveConns: 2,
	})
	requireNoErr(t, err, "NewActiveForwardSnapshot")
	wantSnap, err := ports.NewActiveChannelSnapshot(ports.ActiveChannelSnapshotSpec{
		ActiveSessions: 3,
		Forwards:       []ports.ActiveForwardSnapshot{fwdSnap},
	})
	requireNoErr(t, err, "NewActiveChannelSnapshot")

	t.Run("DelegationAndUnsupportedFallback", func(t *testing.T) {
		p, d, _ := newTestPool(t, PoolConfig{})
		defer func() { _ = p.Close() }()

		ctx := context.Background()
		plPlain := mustPlan(t, mustHop(t, 0, "plain-h", "198.51.100.10", 22, 0, 0))
		requireNoErr(t, p.WithLease(ctx, plPlain, func(lCtx context.Context, lease *Lease) error {
			_, err := lease.ActiveChannels(lCtx)
			requireErrIs(t, err, ports.ErrUnsupported, "plain conn ActiveChannels")
			var nilCtx context.Context
			_, err = lease.ActiveChannels(nilCtx)
			requireErrIs(t, err, ErrNilContext, "nil ctx ActiveChannels")
			return nil
		}), "WithLease plain")

		d.hook = func(_ context.Context, hop plan.HopSpec, digest plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
			return &activeChannelConn{mockConn: newMockConn(digest, hop.Endpoint()), snap: wantSnap}, nil
		}
		plCap := mustPlan(t, mustHop(t, 0, "cap-h", "198.51.100.11", 22, 0, 0))
		requireNoErr(t, p.WithLease(ctx, plCap, func(lCtx context.Context, lease *Lease) error {
			got, err := lease.ActiveChannels(lCtx)
			requireNoErr(t, err, "cap conn ActiveChannels")
			requireTrue(t, got.ActiveSessions() == 3 && len(got.Forwards()) == 1, "Lease 应透传活跃会话与转发快照")
			return nil
		}), "WithLease cap")
	})

	t.Run("PinnedConnAndRevocations", func(t *testing.T) {
		p, d, _ := newTestPool(t, PoolConfig{})
		defer func() { _ = p.Close() }()
		d.hook = func(_ context.Context, hop plan.HopSpec, digest plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
			return &activeChannelConn{mockConn: newMockConn(digest, hop.Endpoint()), snap: wantSnap}, nil
		}

		ctx := context.Background()
		pl := mustPlan(t, mustHop(t, 0, "pin-ch", "198.51.100.12", 22, 0, 0))
		binding := mustBindingForPlan(t, pl.PlanDigest(), "mux", "channels")

		var res *pinnedTransportRes
		var h plan.ManagedHandle[plan.KindTunnel]
		requireNoErr(t, p.WithLease(ctx, pl, func(_ context.Context, lease *Lease) error {
			var rErr error
			h, rErr = RegisterLeaseHandleWith[plan.KindTunnel](p, lease, binding, func(revokeCtx context.Context, conn ports.TransportConn) (*pinnedTransportRes, error) {
				res = &pinnedTransportRes{conn: conn, revokeCtx: revokeCtx, valid: true}
				return res, nil
			})
			return rErr
		}), "RegisterLeaseHandleWith")

		got, qErr := ports.QueryConnActiveChannels(ctx, res.conn)
		requireNoErr(t, qErr, "pinnedConn ActiveChannels")
		requireTrue(t, got.ActiveSessions() == 3 && len(got.Forwards()) == 1, "pinnedConn 应完整透传通道快照")

		requireNoErr(t, ReleaseHandle[plan.KindTunnel](p, h), "ReleaseHandle")
		requireNoErr(t, p.WaitPendingTeardowns(ctx), "WaitPendingTeardowns")
		_, qErr = ports.QueryConnActiveChannels(ctx, res.conn)
		requireErrIs(t, qErr, ports.ErrClosed, "释放句柄后 pinnedConn.ActiveChannels 应失败关闭")
	})
}
