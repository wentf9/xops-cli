package xfrsess_test

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrsess"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubPinnedConn struct {
	dig          plan.HopDigest
	ep           netaddr.Endpoint
	alive        atomic.Bool
	waitDone     chan struct{}
	waitDoneOnce sync.Once
	openCalls    atomic.Int64
	mu           sync.Mutex
	onKeepAlive  func(ctx context.Context) error
	openRFS      func(ctx context.Context) (ports.RemoteFSPort, error)
}

func newStubPinnedConn(t *testing.T, clk *sim.SimClock) *stubPinnedConn {
	t.Helper()
	ch, err := netaddr.ParseCanonicalHost("198.51.100.77")
	if err != nil {
		t.Fatalf("ParseCanonicalHost: %v", err)
	}
	ep, err := netaddr.NewEndpoint(ch, 22)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	c := &stubPinnedConn{
		ep:       ep,
		waitDone: make(chan struct{}),
		openRFS: func(context.Context) (ports.RemoteFSPort, error) {
			return sim.NewSimRemoteFS(clk), nil
		},
	}
	c.alive.Store(true)
	return c
}

func (c *stubPinnedConn) HopDigest() plan.HopDigest  { return c.dig }
func (c *stubPinnedConn) Endpoint() netaddr.Endpoint { return c.ep }
func (c *stubPinnedConn) IsAlive() bool              { return c.alive.Load() }
func (c *stubPinnedConn) WaitDone() <-chan struct{}  { return c.waitDone }
func (c *stubPinnedConn) dropTransport() {
	c.alive.Store(false)
	c.waitDoneOnce.Do(func() { close(c.waitDone) })
}
func (c *stubPinnedConn) Close() error {
	c.dropTransport()
	return nil
}
func (c *stubPinnedConn) SendKeepalive(ctx context.Context) error {
	c.mu.Lock()
	fn := c.onKeepAlive
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return nil
}
func (c *stubPinnedConn) OpenRemoteFS(ctx context.Context) (ports.RemoteFSPort, error) {
	c.openCalls.Add(1)
	if !c.alive.Load() {
		return nil, ports.ErrClosed
	}
	c.mu.Lock()
	fn := c.openRFS
	c.mu.Unlock()
	return fn(ctx)
}
func (c *stubPinnedConn) OpenSession(context.Context) (ports.RemoteSession, error) {
	return nil, ports.ErrUnsupported
}
func (c *stubPinnedConn) DialTCP(context.Context, netaddr.HostPort) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *stubPinnedConn) ListenTCP(context.Context, string) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *stubPinnedConn) DialStreamLocal(context.Context, pathalg.RemotePath) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *stubPinnedConn) ListenStreamLocal(context.Context, pathalg.RemotePath) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *stubPinnedConn) OpenTUN(context.Context, ports.TUNSpec) (io.ReadWriteCloser, error) {
	return nil, ports.ErrUnsupported
}

type stubPrivRFS struct {
	openCalls atomic.Int64
	clk       *sim.SimClock
}

func (s *stubPrivRFS) WithPrivilegedRemoteFS(context.Context, ports.SessionOpener, ports.PrivilegeStreamRequest, *secret.SecretBox, func(context.Context, ports.RemoteFSPort) error) error {
	return ports.ErrUnsupported
}
func (s *stubPrivRFS) OpenPrivilegedRemoteFS(_ context.Context, _ ports.SessionOpener, _ ports.PrivilegeStreamRequest, _ *secret.SecretBox) (ports.RemoteFSPort, error) {
	s.openCalls.Add(1)
	return sim.NewSimRemoteFS(s.clk), nil
}

func mustTestPlan(t *testing.T) plan.SealedConnectionPlan {
	t.Helper()
	ch, err := netaddr.ParseCanonicalHost("198.51.100.77")
	if err != nil {
		t.Fatalf("ParseCanonicalHost: %v", err)
	}
	ep, err := netaddr.NewEndpoint(ch, 22)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	u, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	unset := option.UnsetOptionLayer()
	eff, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "node-sess-1", u, auth, eff)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	pl, err := plan.SealConnectionPlan(hop)
	if err != nil {
		t.Fatalf("SealConnectionPlan: %v", err)
	}
	return pl
}

func TestSessionResource_ZeroFailClosedAndInvalidConfig(t *testing.T) {
	defer goleak.VerifyNone(t)
	var zeroRes xfrsess.SessionResource
	var nilRes *xfrsess.SessionResource
	var zeroObs xfrsess.Observer
	if zeroRes.IsValid() || nilRes.IsValid() {
		t.Fatal("零值或 nil SessionResource 必须返回 IsValid() == false")
	}
	select {
	case <-zeroRes.Disconnected():
	default:
		t.Fatal("零值 Disconnected() 必须立即返回已关闭通道")
	}
	select {
	case <-zeroObs.Disconnected():
	default:
		t.Fatal("零值 Observer.Disconnected() 必须立即返回已关闭通道")
	}
	if !errors.Is(zeroRes.DisconnectErr(), ports.ErrClosed) || !errors.Is(zeroObs.DisconnectErr(), ports.ErrClosed) {
		t.Fatal("零值 DisconnectErr 必须返回 ports.ErrClosed")
	}
	if err := zeroRes.WithRemoteFS(context.Background(), func(context.Context, ports.RemoteFSPort) error { return nil }); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("零值 WithRemoteFS 应失败关闭，实际=%v", err)
	}
	if _, err := xfrsess.New(xfrsess.Config{}); !errors.Is(err, xfrcore.ErrInvalidRequest) {
		t.Fatalf("空 Config 应拒绝，实际=%v", err)
	}
}

func TestSessionResource_ConcurrentDrainAndAutoRebuild(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	pl := mustTestPlan(t)
	conn := newStubPinnedConn(t, clk)
	revokeCtx, cancelRevoke := context.WithCancelCause(context.Background())
	defer cancelRevoke(nil)

	initialRFS := sim.NewSimRemoteFS(clk)
	res, err := xfrsess.New(xfrsess.Config{
		PlanDigest: pl.PlanDigest(),
		PinnedConn: conn,
		RevokeCtx:  revokeCtx,
		Clock:      clk,
		RFS:        initialRFS,
	})
	if err != nil {
		t.Fatalf("xfrsess.New: %v", err)
	}
	defer func() { _ = res.Close() }()

	if err := res.WithRemoteFS(context.Background(), func(context.Context, ports.RemoteFSPort) error {
		return ports.ErrNotFound
	}); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("期望 ErrNotFound，实际=%v", err)
	}
	if conn.openCalls.Load() != 0 {
		t.Fatalf("普通业务错误不应重建子系统，openCalls=%d", conn.openCalls.Load())
	}

	rebuiltRFS := verifyDrainAndRebuild(t, res, initialRFS)
	if conn.openCalls.Load() != 1 || rebuiltRFS == nil {
		t.Fatalf("期望仅重建 1 次子系统，实际 openCalls=%d", conn.openCalls.Load())
	}

	verifyConcurrentReuseRFS(t, res, rebuiltRFS, 8)
	if conn.openCalls.Load() != 1 {
		t.Fatalf("健康并发复用期间不得再次重建，openCalls=%d", conn.openCalls.Load())
	}
}

func verifyDrainAndRebuild(t *testing.T, res *xfrsess.SessionResource, initialRFS ports.RemoteFSPort) ports.RemoteFSPort {
	t.Helper()
	entered := make(chan struct{})
	releaseHolder := make(chan struct{})
	holderDone := make(chan struct{})
	var rebuiltPtr atomic.Pointer[ports.RemoteFSPort]
	err := conc.RunWait(context.Background(), func(wCtx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			return holdInFlightRFS(c, res, initialRFS, entered, releaseHolder)
		}); gErr != nil {
			return gErr
		}
		<-entered
		if errB := res.WithRemoteFS(wCtx, func(context.Context, ports.RemoteFSPort) error { return ports.ErrClosed }); !errors.Is(errB, ports.ErrClosed) {
			return errors.New("expected ErrClosed from broken subsystem call")
		}
		if gErr := n.Go(func(c context.Context) error {
			return waitAndCaptureRebuiltRFS(c, res, initialRFS, holderDone, &rebuiltPtr)
		}); gErr != nil {
			return gErr
		}
		close(holderDone)
		close(releaseHolder)
		return nil
	})
	if err != nil {
		t.Fatalf("并发排空与重建失败: %v", err)
	}
	if p := rebuiltPtr.Load(); p != nil {
		return *p
	}
	return nil
}

func holdInFlightRFS(ctx context.Context, res *xfrsess.SessionResource, want ports.RemoteFSPort, entered chan struct{}, release <-chan struct{}) error {
	return res.WithRemoteFS(ctx, func(_ context.Context, rfs ports.RemoteFSPort) error {
		if rfs != want {
			return errors.New("unexpected rfs")
		}
		close(entered)
		<-release
		return nil
	})
}

func waitAndCaptureRebuiltRFS(ctx context.Context, res *xfrsess.SessionResource, oldRFS ports.RemoteFSPort, holderDone <-chan struct{}, dst *atomic.Pointer[ports.RemoteFSPort]) error {
	return res.WithRemoteFS(ctx, func(_ context.Context, rfs ports.RemoteFSPort) error {
		select {
		case <-holderDone:
		default:
			return errors.New("rebuilt before inFlight drained")
		}
		if rfs == oldRFS {
			return errors.New("expected rebuilt RemoteFSPort")
		}
		dst.Store(&rfs)
		return nil
	})
}

func verifyConcurrentReuseRFS(t *testing.T, res *xfrsess.SessionResource, want ports.RemoteFSPort, workers int) {
	t.Helper()
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		for range workers {
			if gErr := n.Go(func(c context.Context) error {
				return res.WithRemoteFS(c, func(_ context.Context, rfs ports.RemoteFSPort) error {
					if rfs != want {
						return errors.New("concurrent callers did not share rebuilt rfs")
					}
					return nil
				})
			}); gErr != nil {
				return gErr
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("并发复用重建子系统失败: %v", err)
	}
}

type armedClock struct {
	*sim.SimClock
	mu      sync.Mutex
	armed   int
	armedCh chan struct{}
}

func newArmedClock(clk *sim.SimClock) *armedClock {
	return &armedClock{SimClock: clk, armedCh: make(chan struct{}, 64)}
}
func (c *armedClock) bumpArmed() {
	c.mu.Lock()
	c.armed++
	c.mu.Unlock()
	select {
	case c.armedCh <- struct{}{}:
	default:
	}
}
func (c *armedClock) waitArmed(t *testing.T, want int) {
	t.Helper()
	for {
		c.mu.Lock()
		n := c.armed
		c.mu.Unlock()
		if n >= want {
			return
		}
		<-c.armedCh
	}
}
func (c *armedClock) NewTimer(d time.Duration) ports.Timer {
	tm := c.SimClock.NewTimer(d)
	c.bumpArmed()
	return &armedTimer{Timer: tm, clk: c}
}

type armedTimer struct {
	ports.Timer
	clk *armedClock
}

func (t *armedTimer) Reset(d time.Duration) bool {
	ok := t.Timer.Reset(d)
	t.clk.bumpArmed()
	return ok
}

func TestSessionResource_KeepAliveResetTimeoutAndBlackhole(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := newArmedClock(sim.NewSimClock(sim.DefaultBaseTime()))
	pl := mustTestPlan(t)
	conn := newStubPinnedConn(t, clk.SimClock)
	revokeCtx, cancelRevoke := context.WithCancelCause(context.Background())
	defer cancelRevoke(nil)

	var attempt atomic.Int32
	kaDone := make(chan int32, 16)
	blackholeEntered := make(chan struct{})
	conn.onKeepAlive = func(ctx context.Context) error {
		n := attempt.Add(1)
		defer func() { kaDone <- n }()
		switch n {
		case 1, 2:
			return ports.ErrDialFailed
		case 3:
			return nil
		case 4, 5:
			return ports.ErrDialFailed
		default:
			close(blackholeEntered)
			<-ctx.Done()
			return ctx.Err()
		}
	}

	var retired atomic.Bool
	res, err := xfrsess.New(xfrsess.Config{
		PlanDigest:        pl.PlanDigest(),
		PinnedConn:        conn,
		RevokeCtx:         revokeCtx,
		Clock:             clk,
		RFS:               sim.NewSimRemoteFS(clk.SimClock),
		KeepAliveInterval: 100 * time.Millisecond,
		KeepAliveCountMax: 3,
		OnDisconnect:      func() { retired.Store(true) },
	})
	if err != nil {
		t.Fatalf("xfrsess.New: %v", err)
	}
	defer func() { _ = res.Close() }()

	for step := int32(1); step <= 5; step++ {
		clk.waitArmed(t, 1+2*int(step-1))
		clk.Advance(100 * time.Millisecond)
		if got := <-kaDone; got != step {
			t.Fatalf("期望心跳序号 %d，实际=%d", step, got)
		}
		select {
		case <-res.Disconnected():
			t.Fatalf("第 %d 次心跳不应提前断连", step)
		default:
		}
	}

	clk.waitArmed(t, 1+2*5)
	clk.Advance(100 * time.Millisecond)
	<-blackholeEntered
	clk.Advance(100 * time.Millisecond)
	if got := <-kaDone; got != 6 {
		t.Fatalf("期望第 6 次心跳完成，实际=%d", got)
	}
	<-res.Disconnected()
	if !retired.Load() {
		t.Fatal("KeepAlive 耗尽必须触发 OnDisconnect 回调")
	}
	if !errors.Is(res.DisconnectErr(), ports.ErrClosed) || !errors.Is(res.DisconnectErr(), context.DeadlineExceeded) {
		t.Fatalf("DisconnectErr 应包含 ports.ErrClosed 与 DeadlineExceeded，实际=%v", res.DisconnectErr())
	}
}

func TestSessionResource_PrivilegedRebuildPolicy(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	pl := mustTestPlan(t)
	privRFS := &stubPrivRFS{clk: clk}

	connNI := newStubPinnedConn(t, clk)
	revokeCtx1, cancel1 := context.WithCancelCause(context.Background())
	defer cancel1(nil)
	sReqNI, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo, Mode: ports.PrivilegeStreamModeSFTPServer, NonInteractive: true,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeStreamRequest: %v", err)
	}
	resNI, err := xfrsess.New(xfrsess.Config{
		PlanDigest:   pl.PlanDigest(),
		PinnedConn:   connNI,
		RevokeCtx:    revokeCtx1,
		Clock:        clk,
		RFS:          sim.NewSimRemoteFS(clk),
		Privilege:    xfrcore.ResolvedTransferPrivilege{Active: true, NonInteractive: true, StreamReq: sReqNI},
		PrivRemoteFS: privRFS,
	})
	if err != nil {
		t.Fatalf("xfrsess.New(NI): %v", err)
	}
	defer func() { _ = resNI.Close() }()
	_ = resNI.WithRemoteFS(context.Background(), func(context.Context, ports.RemoteFSPort) error { return ports.ErrClosed })
	if err := resNI.WithRemoteFS(context.Background(), func(context.Context, ports.RemoteFSPort) error { return nil }); err != nil {
		t.Fatalf("非交互提权子系统应可静默重建，实际=%v", err)
	}
	if privRFS.openCalls.Load() != 1 {
		t.Fatalf("期望非交互重建调用 OpenPrivilegedRemoteFS 1 次，实际=%d", privRFS.openCalls.Load())
	}

	connInt := newStubPinnedConn(t, clk)
	revokeCtx2, cancel2 := context.WithCancelCause(context.Background())
	defer cancel2(nil)
	sReqInt, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo, Mode: ports.PrivilegeStreamModeSFTPServer, NonInteractive: false,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeStreamRequest(Int): %v", err)
	}
	resInt, err := xfrsess.New(xfrsess.Config{
		PlanDigest:   pl.PlanDigest(),
		PinnedConn:   connInt,
		RevokeCtx:    revokeCtx2,
		Clock:        clk,
		RFS:          sim.NewSimRemoteFS(clk),
		Privilege:    xfrcore.ResolvedTransferPrivilege{Active: true, NonInteractive: false, StreamReq: sReqInt},
		PrivRemoteFS: privRFS,
	})
	if err != nil {
		t.Fatalf("xfrsess.New(Int): %v", err)
	}
	defer func() { _ = resInt.Close() }()
	_ = resInt.WithRemoteFS(context.Background(), func(context.Context, ports.RemoteFSPort) error { return ports.ErrClosed })
	if err := resInt.WithRemoteFS(context.Background(), func(context.Context, ports.RemoteFSPort) error { return nil }); !errors.Is(err, ports.ErrInteractionUnavailable) {
		t.Fatalf("需口令提权子系统不可静默重建，期望 ErrInteractionUnavailable，实际=%v", err)
	}
	if privRFS.openCalls.Load() != 1 {
		t.Fatalf("需口令提权重建不得调用 OpenPrivilegedRemoteFS，实际=%d", privRFS.openCalls.Load())
	}
}
