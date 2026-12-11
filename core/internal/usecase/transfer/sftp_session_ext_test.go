package transfer_test

import (
	"bytes"
	"context"
	"io"
	"io/fs"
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
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

type sessTestConn struct {
	dialer       *sessTestDialer
	dig          plan.HopDigest
	ep           netaddr.Endpoint
	alive        atomic.Bool
	waitDone     chan struct{}
	waitDoneOnce sync.Once
}

func (c *sessTestConn) HopDigest() plan.HopDigest  { return c.dig }
func (c *sessTestConn) Endpoint() netaddr.Endpoint { return c.ep }
func (c *sessTestConn) IsAlive() bool              { return c.alive.Load() }
func (c *sessTestConn) WaitDone() <-chan struct{}  { return c.waitDone }
func (c *sessTestConn) simulateDrop() {
	c.alive.Store(false)
	c.waitDoneOnce.Do(func() { close(c.waitDone) })
}
func (c *sessTestConn) Close() error {
	c.simulateDrop()
	return nil
}
func (c *sessTestConn) SendKeepalive(ctx context.Context) error {
	c.dialer.mu.Lock()
	fn := c.dialer.onKeepAlive
	c.dialer.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return nil
}
func (c *sessTestConn) OpenRemoteFS(ctx context.Context) (ports.RemoteFSPort, error) {
	if !c.alive.Load() {
		return nil, ports.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.dialer.openRFSCalls.Add(1)
	return &breakableRFS{inner: c.dialer.rfs, dialer: c.dialer}, nil
}
func (c *sessTestConn) OpenSession(context.Context) (ports.RemoteSession, error) {
	return &noopRemoteSession{}, nil
}
func (c *sessTestConn) DialTCP(context.Context, netaddr.HostPort) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *sessTestConn) ListenTCP(context.Context, string) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *sessTestConn) DialStreamLocal(context.Context, pathalg.RemotePath) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *sessTestConn) ListenStreamLocal(context.Context, pathalg.RemotePath) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *sessTestConn) OpenTUN(context.Context, ports.TUNSpec) (io.ReadWriteCloser, error) {
	return nil, ports.ErrUnsupported
}

type breakableRFS struct {
	inner  *sim.SimRemoteFS
	dialer *sessTestDialer
	closed atomic.Bool
}

func (b *breakableRFS) checkBroken() error {
	if b.closed.Load() {
		return ports.ErrClosed
	}
	if b.dialer.breakNextOp.CompareAndSwap(true, false) {
		b.closed.Store(true)
		return ports.ErrClosed
	}
	return nil
}
func (b *breakableRFS) RealPath(ctx context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
	if err := b.checkBroken(); err != nil {
		var z pathalg.RemotePath
		return z, err
	}
	return b.inner.RealPath(ctx, p)
}
func (b *breakableRFS) Stat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	if err := b.checkBroken(); err != nil {
		var z ports.RemoteFileStat
		return z, err
	}
	return b.inner.Stat(ctx, p)
}
func (b *breakableRFS) Lstat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	if err := b.checkBroken(); err != nil {
		var z ports.RemoteFileStat
		return z, err
	}
	return b.inner.Lstat(ctx, p)
}
func (b *breakableRFS) ReadLink(ctx context.Context, p pathalg.RemotePath) (string, error) {
	if err := b.checkBroken(); err != nil {
		return "", err
	}
	return b.inner.ReadLink(ctx, p)
}
func (b *breakableRFS) ReadDir(ctx context.Context, dir pathalg.RemotePath) ([]ports.RemoteDirEntry, error) {
	if err := b.checkBroken(); err != nil {
		return nil, err
	}
	return b.inner.ReadDir(ctx, dir)
}
func (b *breakableRFS) StatVFS(ctx context.Context, p pathalg.RemotePath) (ports.RemoteStatVFS, error) {
	if err := b.checkBroken(); err != nil {
		var z ports.RemoteStatVFS
		return z, err
	}
	return b.inner.StatVFS(ctx, p)
}

//xops:syncclosure
//xops:borrowed
func (b *breakableRFS) WithReadFile(ctx context.Context, p pathalg.RemotePath, lim ports.ReadLimits, fn func(io.Reader, int64) error) error {
	if err := b.checkBroken(); err != nil {
		return err
	}
	return b.inner.WithReadFile(ctx, p, lim, func(r io.Reader, sz int64) error { return fn(r, sz) })
}
func (b *breakableRFS) ReadChunk(ctx context.Context, p pathalg.RemotePath, off int64, dst io.Writer, n int64) (int64, error) {
	if err := b.checkBroken(); err != nil {
		return 0, err
	}
	return b.inner.ReadChunk(ctx, p, off, dst, n)
}
func (b *breakableRFS) WriteFileAtomic(ctx context.Context, p pathalg.RemotePath, spec ports.RemoteWriteSpec, r io.Reader) (ports.RemoteFileStat, error) {
	if err := b.checkBroken(); err != nil {
		var z ports.RemoteFileStat
		return z, err
	}
	return b.inner.WriteFileAtomic(ctx, p, spec, r)
}
func (b *breakableRFS) WriteChunk(ctx context.Context, p pathalg.RemotePath, off int64, r io.Reader, n int64) error {
	if err := b.checkBroken(); err != nil {
		return err
	}
	return b.inner.WriteChunk(ctx, p, off, r, n)
}
func (b *breakableRFS) RenameAtomic(ctx context.Context, oldP, newP pathalg.RemotePath, spec ports.RemoteRenameSpec) error {
	if err := b.checkBroken(); err != nil {
		return err
	}
	return b.inner.RenameAtomic(ctx, oldP, newP, spec)
}
func (b *breakableRFS) Chmod(ctx context.Context, p pathalg.RemotePath, perm fs.FileMode) error {
	if err := b.checkBroken(); err != nil {
		return err
	}
	return b.inner.Chmod(ctx, p, perm)
}
func (b *breakableRFS) Chtimes(ctx context.Context, p pathalg.RemotePath, a, m time.Time) error {
	if err := b.checkBroken(); err != nil {
		return err
	}
	return b.inner.Chtimes(ctx, p, a, m)
}
func (b *breakableRFS) MkdirAll(ctx context.Context, dir pathalg.RemotePath, perm fs.FileMode) error {
	if err := b.checkBroken(); err != nil {
		return err
	}
	return b.inner.MkdirAll(ctx, dir, perm)
}
func (b *breakableRFS) Remove(ctx context.Context, p pathalg.RemotePath) error {
	if err := b.checkBroken(); err != nil {
		return err
	}
	return b.inner.Remove(ctx, p)
}
func (b *breakableRFS) RemoveDir(ctx context.Context, dir pathalg.RemotePath) error {
	if err := b.checkBroken(); err != nil {
		return err
	}
	return b.inner.RemoveDir(ctx, dir)
}
func (b *breakableRFS) Close() error { b.closed.Store(true); return nil }

type sessTestDialer struct {
	rfs          *sim.SimRemoteFS
	openRFSCalls atomic.Int64
	breakNextOp  atomic.Bool
	mu           sync.Mutex
	lastConn     *sessTestConn
	onKeepAlive  func(ctx context.Context) error
}

func (d *sessTestDialer) DialHop(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
	c := &sessTestConn{dialer: d, dig: dig, ep: hop.Endpoint(), waitDone: make(chan struct{})}
	c.alive.Store(true)
	d.mu.Lock()
	d.lastConn = c
	d.mu.Unlock()
	return c, nil
}
func (d *sessTestDialer) currentConn() *sessTestConn {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lastConn
}

type sessPrivOpener struct {
	dialer    *sessTestDialer
	esc       *sim.SimPrivilegeEscalator
	openCalls atomic.Int64
}

func (p *sessPrivOpener) OpenPrivilegedRemoteFS(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
) (ports.RemoteFSPort, error) {
	return p.OpenPrivilegedRemoteFSOnReady(ctx, opener, req, password, nil)
}

func (p *sessPrivOpener) OpenPrivilegedRemoteFSOnReady(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	onReady func(secretSubmitted bool),
) (ports.RemoteFSPort, error) {
	p.openCalls.Add(1)
	simPriv := sim.NewSimPrivilegedRemoteFS(p.esc, p.dialer.rfs)
	inner, err := simPriv.OpenPrivilegedRemoteFSOnReady(ctx, opener, req, password, onReady)
	if err != nil {
		return nil, err
	}
	_ = inner.Close()
	return &breakableRFS{inner: p.dialer.rfs, dialer: p.dialer}, nil
}

//xops:syncclosure
func (p *sessPrivOpener) WithPrivilegedRemoteFS(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	fn func(context.Context, ports.RemoteFSPort) error,
) error {
	return p.WithPrivilegedRemoteFSOnReady(ctx, opener, req, password, nil, fn)
}

//xops:syncclosure
func (p *sessPrivOpener) WithPrivilegedRemoteFSOnReady(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	onReady func(secretSubmitted bool),
	fn func(context.Context, ports.RemoteFSPort) error,
) error {
	rfs, err := p.OpenPrivilegedRemoteFSOnReady(ctx, opener, req, password, onReady)
	if err != nil {
		return err
	}
	defer func() { _ = rfs.Close() }()
	return fn(ctx, rfs)
}

type testArmedClock struct {
	*sim.SimClock
	mu      sync.Mutex
	armed   int
	armedCh chan struct{}
}

func newTestArmedClock(clk *sim.SimClock) *testArmedClock {
	return &testArmedClock{SimClock: clk, armedCh: make(chan struct{}, 64)}
}
func (c *testArmedClock) bumpArmed() {
	c.mu.Lock()
	c.armed++
	c.mu.Unlock()
	select {
	case c.armedCh <- struct{}{}:
	default:
	}
}
func (c *testArmedClock) waitArmed(t *testing.T, want int) {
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
func (c *testArmedClock) NewTimer(d time.Duration) ports.Timer {
	tm := c.SimClock.NewTimer(d)
	c.bumpArmed()
	return &testArmedTimer{Timer: tm, clk: c}
}

type testArmedTimer struct {
	ports.Timer
	clk *testArmedClock
}

func (t *testArmedTimer) Reset(d time.Duration) bool {
	ok := t.Timer.Reset(d)
	t.clk.bumpArmed()
	return ok
}

type sessTestRig struct {
	clk        *testArmedClock
	rng        *sim.SeededRand
	bus        *events.SystemBus
	auditClust *sim.SimAuditCluster
	auditSink  *sim.SimAuditSink
	rfs        *sim.SimRemoteFS
	dialer     *sessTestDialer
	privRFS    *sessPrivOpener
	vault      *sim.SimVault
	inter      *countingPromptInteraction
	pool       *pool.Pool
	gate       *gate.Gate
	svc        *transfer.Service
	plan       plan.SealedConnectionPlan
}

func newSessTestRig(t *testing.T, prof gate.PolicyProfileKind, sudoPass []byte) *sessTestRig {
	t.Helper()
	clk := newTestArmedClock(sim.NewSimClock(sim.DefaultBaseTime()))
	rng := sim.NewSeededRand(20261205)
	bus, err := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 64})
	requireNoErr(t, err, "NewSystemBus")
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng)
	requireNoErr(t, err, "NewSinkFromEntropy")
	rfs := sim.NewSimRemoteFS(clk.SimClock)
	dialer := &sessTestDialer{rfs: rfs}
	p, err := pool.NewPool(context.Background(), pool.PoolConfig{Dialer: dialer, Clock: clk, Entropy: rng, Bus: bus})
	requireNoErr(t, err, "NewPool")
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
	})
	requireNoErr(t, err, "NewGuardrailPolicy")
	g, err := gate.NewGate(gate.GateConfig{
		Profile: prof, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng, SystemBus: bus,
		OnHalt: func(info gate.HaltInfo) { p.GateHalted(info.Cause()) },
	})
	requireNoErr(t, err, "NewGate")
	esc := sim.NewSimPrivilegeEscalator()
	if sudoPass != nil {
		esc.SetRequiredPassword(sudoPass)
	}
	privOp := &sessPrivOpener{dialer: dialer, esc: esc}
	vault := sim.NewSimVault(rng.Fork())
	inter := &countingPromptInteraction{secretBytes: sudoPass}
	scoped := sim.NewSimScopedRootFS(clk.SimClock)
	svc, err := transfer.NewService(transfer.ServiceConfig{
		Gate: g, Pool: p, Clock: clk, Entropy: rng, SystemBus: bus,
		ScopedFS: scoped, PrivilegedRemoteFS: privOp, Vault: vault, Interaction: inter,
		DefaultChunkSize: 4096, DefaultConcurrency: 4,
	})
	requireNoErr(t, err, "NewService")
	return &sessTestRig{
		clk: clk, rng: rng, bus: bus, auditClust: cluster, auditSink: sink,
		rfs: rfs, dialer: dialer, privRFS: privOp, vault: vault, inter: inter,
		pool: p, gate: g, svc: svc, plan: mustTestPlan(t, "198.51.100.88"),
	}
}

func (r *sessTestRig) close() {
	_ = r.pool.Close()
	_ = r.auditSink.Close()
	r.bus.Close()
}

func TestSFTPSession_MCPRejectAndExplicitCLIGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newSessTestRig(t, gate.PolicyProfileDirectOperator, nil)
	defer rig.close()
	ctx := context.Background()

	_, err := rig.svc.OpenSFTPSession(ctx, transfer.OpenSFTPSessionRequest{
		CallBase: transfer.CallBase{Plan: rig.plan, NodeID: "node-transfer-1"},
	})
	requireErrIs(t, err, ports.ErrPermissionDenied, "ExplicitCLI=false 必须拒绝")

	mcpSvc := rig.svc.WithoutOperatorReadFS()
	_, err = mcpSvc.OpenSFTPSession(ctx, transfer.OpenSFTPSessionRequest{
		CallBase:    transfer.CallBase{Plan: rig.plan, NodeID: "node-transfer-1"},
		ExplicitCLI: true,
	})
	requireErrIs(t, err, ports.ErrPermissionDenied, "MCP 沙箱视图必须物理拒绝 OpenSFTPSession")
}

func TestSFTPSession_ReusePinRebuildAndStatVFS(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newSessTestRig(t, gate.PolicyProfileDirectOperator, nil)
	defer rig.close()
	ctx := context.Background()

	mustWriteRemote(t, rig.rfs, "/data/a.txt", []byte("hello-session"))
	wantVFS, err := ports.NewRemoteStatVFS(ports.RemoteStatVFSSpec{
		BlockSize: 4096, TotalBlocks: 1000, FreeBlocks: 600, AvailableBlocks: 500,
	})
	requireNoErr(t, err, "NewRemoteStatVFS")
	rig.rfs.SetStatVFS(algebraic.Some(wantVFS))

	lease, err := rig.svc.OpenSFTPSession(ctx, transfer.OpenSFTPSessionRequest{
		CallBase:    transfer.CallBase{Plan: rig.plan, NodeID: "node-transfer-1"},
		ExplicitCLI: true,
	})
	requireNoErr(t, err, "OpenSFTPSession")
	handle := lease.Handle()
	if rig.dialer.openRFSCalls.Load() != 1 {
		t.Fatalf("打开常驻会话期望 OpenRemoteFS=1，实际=%d", rig.dialer.openRFSCalls.Load())
	}

	if evicted := rig.pool.EvictIdle(); evicted != 0 {
		t.Fatalf("活跃常驻会话跳板不得被空闲驱逐，evicted=%d", evicted)
	}

	base := transfer.CallBase{Plan: rig.plan, NodeID: "node-transfer-1", SessionHandle: algebraic.Some(handle)}
	_, err = rig.svc.ListDir(ctx, transfer.ListDirRequest{CallBase: base, Path: mustRemotePath(t, "/data")})
	requireNoErr(t, err, "ListDir via SessionHandle")
	rdRes, err := rig.svc.ReadFile(ctx, transfer.ReadFileRequest{CallBase: base, Path: mustRemotePath(t, "/data/a.txt")})
	requireNoErr(t, err, "ReadFile via SessionHandle")
	if string(rdRes.Content) != "hello-session" {
		t.Fatalf("ReadFile 内容不符: %q", rdRes.Content)
	}
	vfs, err := rig.svc.StatVFS(ctx, transfer.StatVFSRequest{CallBase: base, Path: mustRemotePath(t, "/data")})
	requireNoErr(t, err, "StatVFS via SessionHandle")
	if !vfs.Equal(wantVFS) || vfs.AvailableBytes() != 500*4096 {
		t.Fatalf("StatVFS 结果不符: %+v", vfs)
	}
	if rig.dialer.openRFSCalls.Load() != 1 {
		t.Fatalf("多次常驻复用后 OpenRemoteFS 应仍为 1，实际=%d", rig.dialer.openRFSCalls.Load())
	}

	rig.rfs.SetStatVFSUnsupported(true)
	_, err = rig.svc.StatVFS(ctx, transfer.StatVFSRequest{CallBase: base, Path: mustRemotePath(t, "/data")})
	requireErrIs(t, err, ports.ErrUnsupported, "StatVFS 不支持应返回 ErrUnsupported")
	if rig.dialer.openRFSCalls.Load() != 1 {
		t.Fatalf("ErrUnsupported 不应重建子系统，openRFSCalls=%d", rig.dialer.openRFSCalls.Load())
	}

	otherPlan := mustTestPlan(t, "198.51.100.99")
	_, err = rig.svc.ListDir(ctx, transfer.ListDirRequest{
		CallBase: transfer.CallBase{Plan: otherPlan, NodeID: "node-other", SessionHandle: algebraic.Some(handle)},
		Path:     mustRemotePath(t, "/data"),
	})
	requireErrIs(t, err, transfer.ErrInvalidRequest, "跨 Plan SessionHandle 必须拒绝")

	rig.dialer.breakNextOp.Store(true)
	_, err = rig.svc.Stat(ctx, transfer.StatRequest{CallBase: base, Path: mustRemotePath(t, "/data/a.txt")})
	requireErrIs(t, err, ports.ErrClosed, "注入通道故障应返回 ErrClosed")
	st, err := rig.svc.Stat(ctx, transfer.StatRequest{CallBase: base, Path: mustRemotePath(t, "/data/a.txt")})
	requireNoErr(t, err, "通道重建后 Stat 应自动成功")
	if !st.IsRegular() || rig.dialer.openRFSCalls.Load() != 2 {
		t.Fatalf("重建后状态异常: regular=%v openRFSCalls=%d", st.IsRegular(), rig.dialer.openRFSCalls.Load())
	}

	requireNoErr(t, rig.svc.CloseSFTPSession(ctx, handle), "CloseSFTPSession")
	select {
	case <-lease.Disconnected():
	default:
		t.Fatal("CloseSFTPSession 后 lease.Disconnected() 应已同步关闭")
	}
	_, err = rig.svc.ListDir(ctx, transfer.ListDirRequest{CallBase: base, Path: mustRemotePath(t, "/data")})
	requireErrIs(t, err, pool.ErrHandleNotFound, "关闭后复用句柄应返回 ErrHandleNotFound")
}

func TestSFTPSession_DisconnectWakeupsKeepAliveAndGateHalt(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rigKA := newSessTestRig(t, gate.PolicyProfileDirectOperator, nil)
	defer rigKA.close()
	kaTick := make(chan struct{}, 8)
	rigKA.dialer.onKeepAlive = func(context.Context) error {
		kaTick <- struct{}{}
		return ports.ErrDialFailed
	}
	chKA, err := netaddr.ParseCanonicalHost("198.51.100.88")
	requireNoErr(t, err, "ParseCanonicalHost(session KA)")
	epKA, err := netaddr.NewEndpoint(chKA, 22)
	requireNoErr(t, err, "NewEndpoint(session KA)")
	uKA, err := option.ParseUsername("ops")
	requireNoErr(t, err, "ParseUsername(session KA)")
	authKA, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	requireNoErr(t, err, "NewAuthAgent(session KA)")
	effKA, err := option.ResolveEffectivePolicy(
		option.OriginManaged, epKA,
		option.UnsetOptionLayer().WithServerAliveInterval(algebraic.ZeroDuration()),
		option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer(),
	)
	requireNoErr(t, err, "ResolveEffectivePolicy(session KA)")
	hopKA, err := plan.NewHopSpecFromAuth(0, "node-transfer-1", uKA, authKA, effKA)
	requireNoErr(t, err, "NewHopSpecFromAuth(session KA)")
	planKA, err := plan.SealConnectionPlan(hopKA)
	requireNoErr(t, err, "SealConnectionPlan(session KA)")
	lKA, err := rigKA.svc.OpenSFTPSession(ctx, transfer.OpenSFTPSessionRequest{
		CallBase:          transfer.CallBase{Plan: planKA, NodeID: "node-transfer-1"},
		ExplicitCLI:       true,
		KeepAliveInterval: 50 * time.Millisecond,
		KeepAliveCountMax: 3,
	})
	requireNoErr(t, err, "OpenSFTPSession(KA)")
	for step := range 3 {
		rigKA.clk.waitArmed(t, 1+2*step)
		rigKA.clk.Advance(50 * time.Millisecond)
		<-kaTick
	}
	<-lKA.Disconnected()
	requireErrIs(t, lKA.DisconnectErr(), ports.ErrClosed, "KeepAlive 断连应记录 ErrClosed")
	requireErrIs(t, lKA.DisconnectErr(), ports.ErrDialFailed, "KeepAlive 断连应保留原始原因")
	requireNoErr(t, rigKA.svc.CloseSFTPSession(ctx, lKA.Handle()), "已断连会话 CloseSFTPSession 须幂等成功")

	rigDrop := newSessTestRig(t, gate.PolicyProfileDirectOperator, nil)
	defer rigDrop.close()
	lDrop, err := rigDrop.svc.OpenSFTPSession(ctx, transfer.OpenSFTPSessionRequest{
		CallBase:    transfer.CallBase{Plan: rigDrop.plan, NodeID: "node-transfer-1"},
		ExplicitCLI: true,
	})
	requireNoErr(t, err, "OpenSFTPSession(Drop)")
	rigDrop.dialer.currentConn().simulateDrop()
	<-lDrop.Disconnected()
	requireErrIs(t, lDrop.DisconnectErr(), ports.ErrClosed, "WaitDone 断开应记录 ErrClosed")
	requireNoErr(t, rigDrop.svc.CloseSFTPSession(ctx, lDrop.Handle()), "WaitDone 断连后 CloseSFTPSession 幂等")

	rigHalt := newSessTestRig(t, gate.PolicyProfileStrictAgent, nil)
	defer rigHalt.close()
	lHalt, err := rigHalt.svc.OpenSFTPSession(ctx, transfer.OpenSFTPSessionRequest{
		CallBase:    transfer.CallBase{Plan: rigHalt.plan, NodeID: "node-transfer-1"},
		ExplicitCLI: true,
	})
	requireNoErr(t, err, "OpenSFTPSession(Halt)")
	mustWriteRemote(t, rigHalt.rfs, "/tmp/h.txt", []byte("x"))
	rigHalt.auditSink.SetBoundaryHook(func(b sim.AuditBoundary, _ security.OperationID) {
		if b == sim.AuditBoundaryAfterAuthorized {
			rigHalt.auditClust.SetENOSPC(true)
		}
	})
	_, _ = rigHalt.svc.ReadFile(ctx, transfer.ReadFileRequest{
		CallBase: transfer.CallBase{Plan: rigHalt.plan, NodeID: "node-transfer-1", SessionHandle: algebraic.Some(lHalt.Handle())},
		Path:     mustRemotePath(t, "/tmp/h.txt"),
	})
	rigHalt.auditSink.SetBoundaryHook(nil)
	rigHalt.auditClust.SetENOSPC(false)
	<-lHalt.Disconnected()
	requireErrIs(t, lHalt.DisconnectErr(), pool.ErrGateHalted, "GateHalted 断连应记录 ErrGateHalted")
}

func TestSFTPSession_PrivilegedPersistentAndPrivilegeMismatchBlocked(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pass := []byte("root-secret-pass")
	rig := newSessTestRig(t, gate.PolicyProfileDirectOperator, pass)
	defer rig.close()
	mustWriteRemote(t, rig.rfs, "/root/secret.txt", []byte("top-secret"))

	sudoPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	requireNoErr(t, err, "NewPrivilegePolicy")
	priv := transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol)}

	lease, err := rig.svc.OpenSFTPSession(ctx, transfer.OpenSFTPSessionRequest{
		CallBase:    transfer.CallBase{Plan: rig.plan, NodeID: "node-transfer-1", Privilege: priv},
		ExplicitCLI: true,
	})
	requireNoErr(t, err, "OpenSFTPSession(sudo)")
	handle := lease.Handle()
	openedAfterHandshake := rig.privRFS.openCalls.Load()
	if rig.inter.promptCalls.Load() != 1 || openedAfterHandshake != 2 {
		t.Fatalf("OnDemand 提权握手期望 prompt=1 open=2（1 次免密试探 + 1 次带密握手），实际 prompt=%d open=%d", rig.inter.promptCalls.Load(), openedAfterHandshake)
	}

	privBase := transfer.CallBase{Plan: rig.plan, NodeID: "node-transfer-1", Privilege: priv, SessionHandle: algebraic.Some(handle)}
	runConcurrentReadChecks(t, ctx, rig.svc, privBase, mustRemotePath(t, "/root/secret.txt"), []byte("top-secret"), 4)
	if rig.inter.promptCalls.Load() != 1 || rig.privRFS.openCalls.Load() != openedAfterHandshake {
		t.Fatalf("复用期间不得重复弹窗或重开子系统: prompt=%d open=%d(want %d)", rig.inter.promptCalls.Load(), rig.privRFS.openCalls.Load(), openedAfterHandshake)
	}

	unprivBase := transfer.CallBase{Plan: rig.plan, NodeID: "node-transfer-1", SessionHandle: algebraic.Some(handle)}
	_, err = rig.svc.ReadFile(ctx, transfer.ReadFileRequest{CallBase: unprivBase, Path: mustRemotePath(t, "/root/secret.txt")})
	requireErrIs(t, err, transfer.ErrInvalidRequest, "未声明提权的请求不得复用已提权 SessionHandle")

	rig.dialer.breakNextOp.Store(true)
	_, err = rig.svc.Stat(ctx, transfer.StatRequest{CallBase: privBase, Path: mustRemotePath(t, "/root/secret.txt")})
	requireErrIs(t, err, ports.ErrClosed, "提权通道故障应返回 ErrClosed")
	_, err = rig.svc.Stat(ctx, transfer.StatRequest{CallBase: privBase, Path: mustRemotePath(t, "/root/secret.txt")})
	requireErrIs(t, err, ports.ErrInteractionUnavailable, "交互提权通道不可无授权弹窗重建")
	select {
	case <-lease.Disconnected():
	default:
		t.Fatal("不可静默重建的交互提权会话必须立即关闭 Disconnected() 通知上层")
	}
	requireErrIs(t, lease.DisconnectErr(), ports.ErrInteractionUnavailable, "DisconnectErr 应记录 ErrInteractionUnavailable")
	if rig.inter.promptCalls.Load() != 1 {
		t.Fatalf("后台重建严禁弹窗，promptCalls=%d", rig.inter.promptCalls.Load())
	}
	requireNoErr(t, rig.svc.CloseSFTPSession(ctx, handle), "CloseSFTPSession(sudo)")
}

func runConcurrentReadChecks(t *testing.T, ctx context.Context, svc *transfer.Service, base transfer.CallBase, p pathalg.RemotePath, want []byte, workers int) {
	t.Helper()
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for range workers {
			if gErr := n.Go(func(c context.Context) error {
				res, rErr := svc.ReadFile(c, transfer.ReadFileRequest{CallBase: base, Path: p})
				if rErr != nil {
					return rErr
				}
				if !bytes.Equal(res.Content, want) {
					return ports.ErrCorruptData
				}
				return nil
			}); gErr != nil {
				return gErr
			}
		}
		return nil
	})
	requireNoErr(t, err, "并发复用常驻提权会话")
}

func TestSFTPSession_RespectsHopServerAliveInterval(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newSessTestRig(t, gate.PolicyProfileDirectOperator, nil)
	defer rig.close()

	ch, err := netaddr.ParseCanonicalHost("198.51.100.71")
	requireNoErr(t, err, "ParseCanonicalHost")
	ep, err := netaddr.NewEndpoint(ch, 22)
	requireNoErr(t, err, "NewEndpoint")
	u, err := option.ParseUsername("ops")
	requireNoErr(t, err, "ParseUsername")
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	requireNoErr(t, err, "NewAuthAgent")
	cli := option.UnsetOptionLayer().WithServerAliveInterval(algebraic.FromStdDuration(80 * time.Millisecond)).WithServerAliveCountMax(2)
	eff, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, cli, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer())
	requireNoErr(t, err, "ResolveEffectivePolicy")
	hop, err := plan.NewHopSpecFromAuth(0, "node-hop-ka", u, auth, eff)
	requireNoErr(t, err, "NewHopSpecFromAuth")
	hopPlan, err := plan.SealConnectionPlan(hop)
	requireNoErr(t, err, "SealConnectionPlan")

	kaTick := make(chan struct{}, 8)
	rig.dialer.onKeepAlive = func(context.Context) error {
		kaTick <- struct{}{}
		return ports.ErrDialFailed
	}
	lHop, err := rig.svc.OpenSFTPSession(ctx, transfer.OpenSFTPSessionRequest{
		CallBase:    transfer.CallBase{Plan: hopPlan, NodeID: "node-hop-ka"},
		ExplicitCLI: true,
	})
	requireNoErr(t, err, "OpenSFTPSession(hop ServerAliveInterval)")
	for step := range 2 {
		rig.clk.waitArmed(t, 1+2*step)
		rig.clk.Advance(80 * time.Millisecond)
		<-kaTick
	}
	<-lHop.Disconnected()
	requireErrIs(t, lHop.DisconnectErr(), pool.ErrHopRetired, "跳板级 KeepAlive 退役应经 revokeCtx 唤醒断连")
	requireNoErr(t, rig.svc.CloseSFTPSession(ctx, lHop.Handle()), "CloseSFTPSession(hop KA)")
}
