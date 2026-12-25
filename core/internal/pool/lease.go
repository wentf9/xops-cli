package pool

import (
	"context"
	"io"
	"net"
	"strings"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/ports"
)

var (
	_ ports.SessionOpener                 = (*Lease)(nil)
	_ ports.TunnelTransport               = (*Lease)(nil)
	_ ports.ActiveChannelSnapshotProvider = (*Lease)(nil)
)

//xops:opaque
//xops:failclosed
type Lease struct {
	pool       *Pool
	inst       *hopInstance
	planDigest plan.PlanDigest
	epoch      uint64
	leaseID    string
	valid      bool
	active     atomic.Bool
}

func newLease(p *Pool, inst *hopInstance, pd plan.PlanDigest, leaseID string) *Lease {
	l := &Lease{pool: p, inst: inst, planDigest: pd, epoch: inst.epoch, leaseID: leaseID, valid: true}
	l.active.Store(true)
	return l
}
func (l *Lease) invalidate() {
	if l != nil {
		l.active.Store(false)
	}
}

func (l *Lease) checkDataPlane(ctx context.Context) error {
	if l == nil || !l.valid || l.pool == nil || l.inst == nil {
		return ErrLeaseInvalid
	}
	if ctx == nil {
		return ErrNilContext
	}
	if l.pool.halted.Load() {
		return l.pool.haltCause()
	}
	if !l.active.Load() {
		return ErrLeaseExpired
	}
	if l.pool.closed.Load() {
		return ErrPoolClosed
	}
	if !l.inst.isValidEpoch(l.epoch) {
		return ErrLeaseRevoked
	}
	return ctx.Err()
}

func (l *Lease) IsValid() bool {
	return l != nil && l.valid && l.pool != nil && l.inst != nil &&
		l.active.Load() && !l.pool.halted.Load() && !l.pool.closed.Load() && l.inst.isValidEpoch(l.epoch)
}
func (l *Lease) IsZero() bool  { return !l.IsValid() }
func (l *Lease) IsAlive() bool { return l.IsValid() && l.inst.conn.IsAlive() }

func (l *Lease) PlanDigest() plan.PlanDigest {
	if !l.IsValid() {
		return algebraic.Zero[plan.PlanDigest]()
	}
	if sum, ok := l.planDigest.Bytes(); ok {
		return plan.PlanDigestFromSHA256(sum)
	}
	return algebraic.Zero[plan.PlanDigest]()
}
func (l *Lease) HopDigest() plan.HopDigest {
	if !l.IsValid() {
		return algebraic.Zero[plan.HopDigest]()
	}
	if sum, ok := l.inst.digest.Bytes(); ok {
		return plan.HopDigestFromSHA256(sum)
	}
	return algebraic.Zero[plan.HopDigest]()
}
func (l *Lease) Endpoint() netaddr.Endpoint {
	if !l.IsValid() {
		return algebraic.Zero[netaddr.Endpoint]()
	}
	return l.inst.hopSpec.Endpoint()
}
func (l *Lease) Epoch() uint64 {
	if !l.IsValid() {
		return 0
	}
	return l.inst.epochAtom.Load()
}
func (l *Lease) LeaseID() string {
	if !l.IsValid() {
		return ""
	}
	return strings.Clone(l.leaseID)
}

func (l *Lease) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	return dpCall(l.checkDataPlane(ctx), func() (ports.RemoteSession, error) { return l.inst.conn.OpenSession(ctx) })
}
func (l *Lease) DialTCP(ctx context.Context, target netaddr.HostPort) (net.Conn, error) {
	return dpCall(l.checkDataPlane(ctx), func() (net.Conn, error) { return l.inst.conn.DialTCP(ctx, target) })
}
func (l *Lease) ListenTCP(ctx context.Context, bindAddr string) (net.Listener, error) {
	return dpCall(l.checkDataPlane(ctx), func() (net.Listener, error) { return l.inst.conn.ListenTCP(ctx, bindAddr) })
}
func (l *Lease) DialStreamLocal(ctx context.Context, remoteSocket pathalg.RemotePath) (net.Conn, error) {
	return dpCall(l.checkDataPlane(ctx), func() (net.Conn, error) { return l.inst.conn.DialStreamLocal(ctx, remoteSocket) })
}
func (l *Lease) ListenStreamLocal(ctx context.Context, remoteSocket pathalg.RemotePath) (net.Listener, error) {
	return dpCall(l.checkDataPlane(ctx), func() (net.Listener, error) { return l.inst.conn.ListenStreamLocal(ctx, remoteSocket) })
}
func (l *Lease) OpenTUN(ctx context.Context, spec ports.TUNSpec) (io.ReadWriteCloser, error) {
	return dpCall(l.checkDataPlane(ctx), func() (io.ReadWriteCloser, error) { return l.inst.conn.OpenTUN(ctx, spec) })
}
func (l *Lease) OpenRemoteFS(ctx context.Context) (ports.RemoteFSPort, error) {
	return dpCall(l.checkDataPlane(ctx), func() (ports.RemoteFSPort, error) { return l.inst.conn.OpenRemoteFS(ctx) })
}

func (l *Lease) ActiveChannels(ctx context.Context) (ports.ActiveChannelSnapshot, error) {
	return dpCall(l.checkDataPlane(ctx), func() (ports.ActiveChannelSnapshot, error) { return ports.QueryConnActiveChannels(ctx, l.inst.conn) })
}

func (l *Lease) Retire() {
	if l == nil || !l.valid || l.pool == nil || l.inst == nil {
		return
	}
	l.pool.actor.SendControl(controlMsg{kind: ctrlRetireInstance, inst: l.inst})
}

func deriveRevocableContext(parent, revokeCtx context.Context) (context.Context, func()) {
	derived, cancel := context.WithCancelCause(parent)
	if revokeCtx == nil {
		return derived, func() { cancel(nil) }
	}
	if revokeCtx.Err() != nil {
		cancel(context.Cause(revokeCtx))
		return derived, func() { cancel(nil) }
	}
	done := make(chan struct{})
	stop := context.AfterFunc(revokeCtx, func() {
		defer close(done)
		cancel(context.Cause(revokeCtx))
	})
	return derived, func() {
		if !stop() {
			<-done
		}
		cancel(nil)
	}
}
