package session_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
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
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

var (
	_ ports.PrivilegeEscalationPort = (*interactiveSpyEscalator)(nil)
	_ ports.PrivilegedStreamPort    = (*interactiveSpyEscalator)(nil)
	_ ports.PrivilegeEscalationPort = (*noStreamEscalator)(nil)
	_ ports.MuxSocketPort           = (*directTTYMuxSocket)(nil)
	_ ports.DialerPort              = (*spillTestDialer)(nil)
)

type noStreamEscalator struct {
	inner *sim.SimPrivilegeEscalator
}

func (n *noStreamEscalator) RunPrivileged(ctx context.Context, opener ports.SessionOpener, req ports.PrivilegeRequest, pass *secret.SecretBox, streams ports.ExecStreams) (execution.ExecutionOutcome, error) {
	return n.inner.RunPrivileged(ctx, opener, req, pass, streams)
}

type interactiveSpyEscalator struct {
	inner       *sim.SimPrivilegeEscalator
	mu          sync.Mutex
	streamCalls int
	lastReq     ports.PrivilegeStreamRequest
	lastPTY     algebraic.Option[ports.PTYRequest]
	resizes     []ports.TerminalSize
	outPayload  []byte
	blockOut    bool
}

func (e *interactiveSpyEscalator) RunPrivileged(ctx context.Context, opener ports.SessionOpener, req ports.PrivilegeRequest, pass *secret.SecretBox, streams ports.ExecStreams) (execution.ExecutionOutcome, error) {
	return e.inner.RunPrivileged(ctx, opener, req, pass, streams)
}

//xops:syncclosure
func (e *interactiveSpyEscalator) WithPrivilegedStream(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
	fn func(ctx context.Context, stream ports.PrivilegedStreamHandle) error,
) (execution.ExecutionOutcome, error) {
	e.mu.Lock()
	e.streamCalls++
	e.lastReq = req
	e.lastPTY = streams.PTY
	payload := bytes.Clone(e.outPayload)
	blockOut := e.blockOut
	e.mu.Unlock()
	sess, err := opener.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sess.Close() }()
	h := &mockPrivStreamHandle{
		owner:  e,
		inBuf:  &syncMemWriteCloser{},
		errR:   bytes.NewReader(nil),
		closed: make(chan struct{}),
	}
	if blockOut {
		h.outR = &prefixThenBlockReader{prefix: bytes.NewReader(payload), waitCh: h.closed}
	} else {
		h.outR = bytes.NewReader(payload)
	}
	defer h.closeAll()
	if err := fn(ctx, h); err != nil {
		return nil, err
	}
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

type prefixThenBlockReader struct {
	prefix *bytes.Reader
	waitCh <-chan struct{}
}

func (r *prefixThenBlockReader) Read(p []byte) (int, error) {
	if r.prefix.Len() > 0 {
		return r.prefix.Read(p)
	}
	<-r.waitCh
	return 0, io.EOF
}

type mockPrivStreamHandle struct {
	owner  *interactiveSpyEscalator
	inBuf  *syncMemWriteCloser
	outR   io.Reader
	errR   io.Reader
	closed chan struct{}
	once   sync.Once
}

func (h *mockPrivStreamHandle) closeAll() {
	h.once.Do(func() {
		close(h.closed)
		_ = h.inBuf.Close()
	})
}

func (h *mockPrivStreamHandle) Stdin() io.WriteCloser { return h.inBuf }
func (h *mockPrivStreamHandle) Stdout() io.Reader     { return h.outR }
func (h *mockPrivStreamHandle) Stderr() io.Reader     { return h.errR }
func (h *mockPrivStreamHandle) ResizePTY(_ context.Context, sz ports.TerminalSize) error {
	h.owner.mu.Lock()
	h.owner.resizes = append(h.owner.resizes, sz)
	h.owner.mu.Unlock()
	return nil
}
func (h *mockPrivStreamHandle) Signal(context.Context, string) error {
	h.closeAll()
	return nil
}
func (h *mockPrivStreamHandle) Wait(context.Context) (execution.ExecutionOutcome, error) {
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

type directTTYMuxSocket struct {
	directTTY  bool
	muxCalls   atomic.Int64
	muxClosed  atomic.Bool
	openCalled atomic.Int64
}

func (d *directTTYMuxSocket) Probe(context.Context, pathalg.LocalSourcePath) (ports.MuxControlResponse, error) {
	return ports.NewMuxControlResponse(true, 4242, "alive")
}
func (d *directTTYMuxSocket) Control(context.Context, ports.MuxControlRequest) (ports.MuxControlResponse, error) {
	var zero ports.MuxControlResponse
	return zero, ports.ErrUnsupported
}
func (d *directTTYMuxSocket) DialMux(_ context.Context, _ pathalg.LocalSourcePath, dig plan.HopDigest, ep netaddr.Endpoint) (ports.TransportConn, error) {
	d.muxCalls.Add(1)
	return &directTTYMuxConn{owner: d, dig: dig, ep: ep}, nil
}
func (d *directTTYMuxSocket) OpenProxy(context.Context, pathalg.LocalSourcePath) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (d *directTTYMuxSocket) Serve(context.Context, net.Listener, ports.TransportConn, ports.ForwarderPort) error {
	return ports.ErrUnsupported
}

//xops:syncclosure
//xops:borrowed
func (d *directTTYMuxSocket) WithListener(context.Context, pathalg.LocalSourcePath, func(ln net.Listener) error) error {
	return ports.ErrUnsupported
}

type directTTYMuxConn struct {
	owner *directTTYMuxSocket
	dig   plan.HopDigest
	ep    netaddr.Endpoint
}

func (c *directTTYMuxConn) HopDigest() plan.HopDigest           { return c.dig }
func (c *directTTYMuxConn) Endpoint() netaddr.Endpoint          { return c.ep }
func (c *directTTYMuxConn) IsAlive() bool                       { return !c.owner.muxClosed.Load() }
func (c *directTTYMuxConn) SendKeepalive(context.Context) error { return nil }
func (c *directTTYMuxConn) Close() error                        { c.owner.muxClosed.Store(true); return nil }
func (c *directTTYMuxConn) OpenRemoteFS(context.Context) (ports.RemoteFSPort, error) {
	return nil, ports.ErrUnsupported
}
func (c *directTTYMuxConn) DialTCP(context.Context, netaddr.HostPort) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *directTTYMuxConn) ListenTCP(context.Context, string) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *directTTYMuxConn) DialStreamLocal(context.Context, pathalg.RemotePath) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *directTTYMuxConn) ListenStreamLocal(context.Context, pathalg.RemotePath) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *directTTYMuxConn) OpenTUN(context.Context, ports.TUNSpec) (io.ReadWriteCloser, error) {
	return nil, ports.ErrUnsupported
}
func (c *directTTYMuxConn) OpenSession(context.Context) (ports.RemoteSession, error) {
	c.owner.openCalled.Add(1)
	return &directTTYMuxSession{direct: c.owner.directTTY}, nil
}

type directTTYMuxSession struct{ direct bool }

func (s *directTTYMuxSession) UsesDirectNativeTTY() bool                         { return s.direct }
func (*directTTYMuxSession) StdinPipe() (io.WriteCloser, error)                  { return nil, ports.ErrUnsupported }
func (*directTTYMuxSession) StdoutPipe() (io.Reader, error)                      { return nil, ports.ErrUnsupported }
func (*directTTYMuxSession) StderrPipe() (io.Reader, error)                      { return nil, ports.ErrUnsupported }
func (*directTTYMuxSession) ResizePTY(context.Context, ports.TerminalSize) error { return nil }
func (*directTTYMuxSession) Signal(context.Context, string) error                { return nil }
func (*directTTYMuxSession) Close() error                                        { return nil }
func (*directTTYMuxSession) Start(context.Context, execution.CommandPlan, ports.ExecStreams) error {
	return nil
}
func (*directTTYMuxSession) StartShell(context.Context, ports.ExecStreams) error { return nil }
func (*directTTYMuxSession) Wait(context.Context) (execution.ExecutionOutcome, error) {
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

type spillTestDialer struct {
	rfs      *sim.SimRemoteFS
	homeDir  pathalg.RemotePath
	stdout   []byte
	dialCnt  atomic.Int64
	rfsOpens atomic.Int64
}

func (d *spillTestDialer) DialHop(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
	d.dialCnt.Add(1)
	return &spillTestConn{owner: d, dig: dig, ep: hop.Endpoint()}, nil
}

type spillTestConn struct {
	owner *spillTestDialer
	dig   plan.HopDigest
	ep    netaddr.Endpoint
}

func (c *spillTestConn) HopDigest() plan.HopDigest           { return c.dig }
func (c *spillTestConn) Endpoint() netaddr.Endpoint          { return c.ep }
func (c *spillTestConn) IsAlive() bool                       { return true }
func (c *spillTestConn) SendKeepalive(context.Context) error { return nil }
func (c *spillTestConn) Close() error                        { return nil }
func (c *spillTestConn) DialTCP(context.Context, netaddr.HostPort) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *spillTestConn) ListenTCP(context.Context, string) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *spillTestConn) DialStreamLocal(context.Context, pathalg.RemotePath) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *spillTestConn) ListenStreamLocal(context.Context, pathalg.RemotePath) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *spillTestConn) OpenTUN(context.Context, ports.TUNSpec) (io.ReadWriteCloser, error) {
	return nil, ports.ErrUnsupported
}
func (c *spillTestConn) OpenSession(context.Context) (ports.RemoteSession, error) {
	return &spillTestSession{stdout: bytes.Clone(c.owner.stdout)}, nil
}
func (c *spillTestConn) OpenRemoteFS(context.Context) (ports.RemoteFSPort, error) {
	c.owner.rfsOpens.Add(1)
	return &homeOverrideRFS{inner: c.owner.rfs, home: c.owner.homeDir}, nil
}

type spillTestSession struct{ stdout []byte }

func (*spillTestSession) StdinPipe() (io.WriteCloser, error)                  { return nil, ports.ErrUnsupported }
func (*spillTestSession) StdoutPipe() (io.Reader, error)                      { return nil, ports.ErrUnsupported }
func (*spillTestSession) StderrPipe() (io.Reader, error)                      { return nil, ports.ErrUnsupported }
func (*spillTestSession) ResizePTY(context.Context, ports.TerminalSize) error { return nil }
func (*spillTestSession) Signal(context.Context, string) error                { return nil }
func (*spillTestSession) Close() error                                        { return nil }
func (s *spillTestSession) Start(_ context.Context, _ execution.CommandPlan, streams ports.ExecStreams) error {
	if streams.Stdout != nil && len(s.stdout) > 0 {
		_, err := streams.Stdout.Write(s.stdout)
		return err
	}
	return nil
}
func (*spillTestSession) StartShell(context.Context, ports.ExecStreams) error { return nil }
func (*spillTestSession) Wait(context.Context) (execution.ExecutionOutcome, error) {
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

type homeOverrideRFS struct {
	inner *sim.SimRemoteFS
	home  pathalg.RemotePath
}

func (r *homeOverrideRFS) RealPath(ctx context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
	if p.String() == "." {
		return r.home, nil
	}
	return r.inner.RealPath(ctx, p)
}
func (r *homeOverrideRFS) Stat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	return r.inner.Stat(ctx, p)
}
func (r *homeOverrideRFS) Lstat(ctx context.Context, p pathalg.RemotePath) (ports.RemoteFileStat, error) {
	return r.inner.Lstat(ctx, p)
}
func (r *homeOverrideRFS) ReadLink(ctx context.Context, p pathalg.RemotePath) (string, error) {
	return r.inner.ReadLink(ctx, p)
}
func (r *homeOverrideRFS) ReadDir(ctx context.Context, p pathalg.RemotePath) ([]ports.RemoteDirEntry, error) {
	return r.inner.ReadDir(ctx, p)
}

//xops:syncclosure
//xops:borrowed
func (r *homeOverrideRFS) WithReadFile(ctx context.Context, p pathalg.RemotePath, lim ports.ReadLimits, fn func(io.Reader, int64) error) error {
	return r.inner.WithReadFile(ctx, p, lim, func(rd io.Reader, sz int64) error { return fn(rd, sz) })
}
func (r *homeOverrideRFS) ReadChunk(ctx context.Context, p pathalg.RemotePath, off int64, dst io.Writer, n int64) (int64, error) {
	return r.inner.ReadChunk(ctx, p, off, dst, n)
}
func (r *homeOverrideRFS) WriteFileAtomic(ctx context.Context, p pathalg.RemotePath, spec ports.RemoteWriteSpec, src io.Reader) (ports.RemoteFileStat, error) {
	return r.inner.WriteFileAtomic(ctx, p, spec, src)
}
func (r *homeOverrideRFS) WriteChunk(ctx context.Context, p pathalg.RemotePath, off int64, src io.Reader, n int64) error {
	return r.inner.WriteChunk(ctx, p, off, src, n)
}
func (r *homeOverrideRFS) RenameAtomic(ctx context.Context, oldP, newP pathalg.RemotePath, spec ports.RemoteRenameSpec) error {
	return r.inner.RenameAtomic(ctx, oldP, newP, spec)
}
func (r *homeOverrideRFS) Chmod(ctx context.Context, p pathalg.RemotePath, perm fs.FileMode) error {
	return r.inner.Chmod(ctx, p, perm)
}
func (r *homeOverrideRFS) Chtimes(ctx context.Context, p pathalg.RemotePath, atime, mtime time.Time) error {
	return r.inner.Chtimes(ctx, p, atime, mtime)
}
func (r *homeOverrideRFS) MkdirAll(ctx context.Context, p pathalg.RemotePath, perm fs.FileMode) error {
	return r.inner.MkdirAll(ctx, p, perm)
}
func (r *homeOverrideRFS) Remove(ctx context.Context, p pathalg.RemotePath) error {
	return r.inner.Remove(ctx, p)
}
func (r *homeOverrideRFS) RemoveDir(ctx context.Context, p pathalg.RemotePath) error {
	return r.inner.RemoveDir(ctx, p)
}
func (r *homeOverrideRFS) Close() error { return nil }

type p2SessRigOpts struct {
	profile     gate.PolicyProfileKind
	thresh      security.RiskLevel
	blocked     []string
	protected   []string
	dialer      ports.DialerPort
	muxSocket   ports.MuxSocketPort
	escalator   ports.PrivilegeEscalationPort
	terminal    ports.TerminalPort
	process     ports.ProcessPort
	interaction ports.InteractionPort
}

type p2SessRig struct {
	svc  *ucsess.Service
	gate *gate.Gate
	pool *pool.Pool
	clk  *sim.SimClock
}

func newP2SessRig(t *testing.T, opts p2SessRigOpts) (*p2SessRig, func()) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(9201)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng)
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	bus, err := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 16})
	if err != nil {
		t.Fatalf("NewSystemBus: %v", err)
	}
	dialer := opts.dialer
	if dialer == nil {
		dialer = sim.NewSimDialer(clk, rng.Fork())
	}
	p, err := pool.NewPool(context.Background(), pool.PoolConfig{Dialer: dialer, Clock: clk, Entropy: rng.Fork(), Bus: bus})
	if err != nil {
		bus.Close()
		t.Fatalf("NewPool: %v", err)
	}
	thresh := opts.thresh
	if !thresh.IsValid() {
		thresh = security.RiskDangerous
	}
	var protRules []pathalg.ProtectedRule
	for _, pat := range opts.protected {
		r, rErr := pathalg.NewProtectedRule(pat, "system")
		if rErr != nil {
			_ = p.Close()
			bus.Close()
			t.Fatalf("NewProtectedRule(%q): %v", pat, rErr)
		}
		protRules = append(protRules, r)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: thresh,
		NoElicitFallback:  gate.NoElicitFallbackChallenge,
		BlockedPatterns:   opts.blocked,
		ProtectedRules:    protRules,
	})
	if err != nil {
		_ = p.Close()
		bus.Close()
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: opts.profile, Policy: pol, AuditSink: sink, Reconciler: cluster, Clock: clk, Entropy: rng.Fork(), SystemBus: bus,
		OnHalt: func(info gate.HaltInfo) { p.GateHalted(info.Cause()) },
	})
	if err != nil {
		_ = p.Close()
		bus.Close()
		t.Fatalf("NewGate: %v", err)
	}
	var zeroProbe ports.ShellProbeResult
	id, _ := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{LocalHost: "ws", LocalUser: "alice", LocalUID: "1001", HomeDir: "/home/alice"})
	svc, err := ucsess.NewService(ucsess.ServiceConfig{
		Gate: g, Pool: p, Clock: clk,
		Env:         sim.NewSimEnvPort(map[string]string{"TERM": "xterm-256color"}, id),
		Terminal:    opts.terminal,
		Escalator:   opts.escalator,
		MuxSocket:   opts.muxSocket,
		Process:     opts.process,
		Interaction: opts.interaction,
		Forwarder:   sim.NewSimForwarder(),
		TUNDevice:   sim.NewSimTUNDevicePort(),
		ShellProbe:  sim.NewSimShellProbe(zeroProbe),
	})
	if err != nil {
		_ = p.Close()
		bus.Close()
		t.Fatalf("NewService: %v", err)
	}
	return &p2SessRig{svc: svc, gate: g, pool: p, clk: clk}, func() { _ = p.Close(); bus.Close() }
}

func mustSudoPolicy(t *testing.T, nonInteractive bool) inventory.PrivilegePolicy {
	t.Helper()
	pol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method:         inventory.PrivilegePolicySudo,
		NonInteractive: nonInteractive,
	})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy: %v", err)
	}
	return pol
}

// TestSession_PrivilegedInteractive_RelayPreparedStreamAndEscape 验证提权交互终端：
// 1) RiskDangerous 抬升与两步审批；2) 预查询终端尺寸并在回调内即时 ResizePTY + 中继输出；
// 3) 识别 ~. 转义优雅断开返回退出码 255；4) 非 PrivilegedStreamPort 失败关闭。
func TestSession_PrivilegedInteractive_RelayPreparedStreamAndEscape(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	term := sim.NewSimTerminalPort(true, 100, 30)
	sz2, _ := ports.NewTerminalSize(120, 40)
	term.QueueResize(sz2)
	term.SetInput([]byte("whoami\r~."))
	term.SetBlockInputAfterData(false)

	spyEsc := &interactiveSpyEscalator{
		inner:      sim.NewSimPrivilegeEscalator(),
		outPayload: []byte("root# "),
		blockOut:   true,
	}
	rig, cleanup := newP2SessRig(t, p2SessRigOpts{
		profile:   gate.PolicyProfileStrictAgent,
		thresh:    security.RiskDangerous,
		escalator: spyEsc,
		terminal:  term,
	})
	defer cleanup()

	connPlan := mustTestPlan(t, "")
	privPol := mustSudoPolicy(t, true)

	_, err := rig.svc.Interactive(ctx, ucsess.InteractiveRequest{
		Plan:            connPlan,
		NodeID:          "node-priv-1",
		PrivilegePolicy: algebraic.Some(privPol),
	})
	sub := mustApproveChallenge(t, err)

	out, err := rig.svc.Interactive(ctx, ucsess.InteractiveRequest{
		Plan:            connPlan,
		NodeID:          "node-priv-1",
		PrivilegePolicy: algebraic.Some(privPol),
		Approval:        algebraic.Some(sub),
	})
	if err != nil {
		t.Fatalf("Interactive privileged failed: %v", err)
	}
	comp, ok := out.(*execution.OutcomeCompleted)
	if !ok {
		t.Fatalf("expected *OutcomeCompleted, got %T", out)
	}
	if ec, isCode := comp.Status().(*execution.ExitCode); !isCode {
		t.Fatalf("expected *ExitCode, got %T", comp.Status())
	} else if code, ok := ec.Code(); !ok || code != 255 {
		t.Fatalf("expected escape exit code 255, got (%d, %v)", code, ok)
	}
	if !strings.Contains(string(term.Output()), "Connection to node-priv-1 closed.") {
		t.Fatalf("expected escape close notice in terminal output, got %q", string(term.Output()))
	}
	// 非转义会话确定性验证输出回传至终端。
	termEcho := sim.NewSimTerminalPort(true, 100, 30)
	termEcho.SetInput([]byte("id\r"))
	spyEcho := &interactiveSpyEscalator{inner: sim.NewSimPrivilegeEscalator(), outPayload: []byte("root# "), blockOut: false}
	rigEcho, cleanupEcho := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileDirectOperator, escalator: spyEcho, terminal: termEcho,
	})
	defer cleanupEcho()
	if _, err := rigEcho.svc.Interactive(ctx, ucsess.InteractiveRequest{
		Plan: connPlan, NodeID: "node-priv-1", PrivilegePolicy: algebraic.Some(privPol),
	}); err != nil {
		t.Fatalf("Interactive echo failed: %v", err)
	}
	if !strings.Contains(string(termEcho.Output()), "root# ") {
		t.Fatalf("expected terminal output to contain 'root# ', got %q", string(termEcho.Output()))
	}
	spyEsc.mu.Lock()
	gotPTY, hasPTY := spyEsc.lastPTY.Get()
	gotResizes := len(spyEsc.resizes)
	gotCalls := spyEsc.streamCalls
	spyEsc.mu.Unlock()
	if gotCalls != 1 || !hasPTY || gotPTY.Size().Cols() != 100 || gotPTY.Size().Rows() != 30 {
		t.Fatalf("unexpected PTY capture: calls=%d hasPTY=%v pty=%+v", gotCalls, hasPTY, gotPTY)
	}
	if gotResizes < 1 {
		t.Fatalf("expected immediate ResizePTY inside RelayPreparedStream, got %d", gotResizes)
	}

	// 验证非 PrivilegedStreamPort 提权器失败关闭返回 ErrUnsupported。
	rigNoStream, cleanupNoStream := newP2SessRig(t, p2SessRigOpts{
		profile:   gate.PolicyProfileDirectOperator,
		escalator: &noStreamEscalator{inner: sim.NewSimPrivilegeEscalator()},
		terminal:  sim.NewSimTerminalPort(true, 80, 24),
	})
	defer cleanupNoStream()
	_, err = rigNoStream.svc.Interactive(ctx, ucsess.InteractiveRequest{
		Plan: connPlan, NodeID: "node-priv-1", PrivilegePolicy: algebraic.Some(privPol),
	})
	if !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("expected ports.ErrUnsupported for non-PrivilegedStreamPort, got %v", err)
	}
}

type directTTYPoolDialer struct{}

func (*directTTYPoolDialer) DialHop(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
	return &directTTYMuxConn{owner: &directTTYMuxSocket{directTTY: true}, dig: dig, ep: hop.Endpoint()}, nil
}

type directTTYTrapCase struct {
	name           string
	masterMode     option.ControlMasterMode
	useDirectPool  bool
	expectMuxClose bool
	wantErr        error
}

// TestSession_PrivilegedInteractive_DirectTTYTrap 验证 DirectTTYRemoteSession 兼容陷阱：
// ControlMaster=auto/autoask 关闭 muxConn 并经 WithoutLeafControlPolicy 回退池租约；
// 显式 -S（ControlMaster=no + ControlPath）或 ControlMaster=yes 失败关闭返回 ports.ErrUnsupported。
func TestSession_PrivilegedInteractive_DirectTTYTrap(t *testing.T) {
	defer goleak.VerifyNone(t)
	privPol := mustSudoPolicy(t, true)
	for _, tc := range []directTTYTrapCase{
		{name: "auto_fallback", masterMode: option.ControlMasterAuto, expectMuxClose: true, wantErr: nil},
		{name: "autoask_fallback", masterMode: option.ControlMasterAutoAsk, expectMuxClose: true, wantErr: nil},
		{name: "explicit_socket_reject", masterMode: option.ControlMasterNo, expectMuxClose: true, wantErr: ports.ErrUnsupported},
		{name: "explicit_yes_reject", masterMode: option.ControlMasterYes, useDirectPool: true, expectMuxClose: false, wantErr: ports.ErrUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) { runDirectTTYTrapCase(t, tc, privPol) })
	}
}

func runDirectTTYTrapCase(t *testing.T, tc directTTYTrapCase, privPol inventory.PrivilegePolicy) {
	t.Helper()
	muxSock := &directTTYMuxSocket{directTTY: true}
	spyEsc := &interactiveSpyEscalator{inner: sim.NewSimPrivilegeEscalator(), outPayload: []byte("ok")}
	term := sim.NewSimTerminalPort(true, 80, 24)
	term.SetInput([]byte("exit\r"))
	opts := p2SessRigOpts{
		profile: gate.PolicyProfileDirectOperator, muxSocket: muxSock, escalator: spyEsc,
		terminal: term, interaction: &autoApproveInteraction{},
	}
	if tc.useDirectPool {
		opts.dialer = &directTTYPoolDialer{}
	}
	rig, cleanup := newP2SessRig(t, opts)
	defer cleanup()

	cpPath, err := option.ParseControlPath("/tmp/xops-mux-test.sock")
	if err != nil {
		t.Fatalf("ParseControlPath: %v", err)
	}
	connPlan := mustPlanWithControl(t, option.UnsetControlPolicy().WithMaster(tc.masterMode).WithPath(cpPath), false)
	_, err = rig.svc.Interactive(context.Background(), ucsess.InteractiveRequest{
		Plan: connPlan, NodeID: "node-mux-1", PrivilegePolicy: algebraic.Some(privPol),
	})
	assertDirectTTYTrapResult(t, tc, muxSock, spyEsc, err)
}

func assertDirectTTYTrapResult(t *testing.T, tc directTTYTrapCase, muxSock *directTTYMuxSocket, spyEsc *interactiveSpyEscalator, err error) {
	t.Helper()
	spyEsc.mu.Lock()
	calls := spyEsc.streamCalls
	spyEsc.mu.Unlock()
	if tc.wantErr != nil {
		if !errors.Is(err, tc.wantErr) {
			t.Fatalf("expected error %v, got %v", tc.wantErr, err)
		}
		if tc.expectMuxClose && !muxSock.muxClosed.Load() {
			t.Fatalf("expected muxConn to be closed on direct TTY reject")
		}
		if calls != 0 {
			t.Fatalf("expected 0 privileged stream calls on reject, got %d", calls)
		}
		return
	}
	if err != nil {
		t.Fatalf("expected fallback success, got %v", err)
	}
	if muxSock.muxCalls.Load() != 1 || !muxSock.muxClosed.Load() || calls != 1 {
		t.Fatalf("unexpected fallback state: muxCalls=%d muxClosed=%v streamCalls=%d", muxSock.muxCalls.Load(), muxSock.muxClosed.Load(), calls)
	}
}

// TestSession_ExecLocalCommandInShell 验证交互式 SFTP Shell 本地 `!cmd` 受控执行：
// 1) ExplicitCLI=false 与 Process==nil（MCP 物理隔离）失败关闭；2) 未加引号元字符与 blocked_patterns 拒绝；
// 3) RiskDangerous 审批通过后经冻结可执行路径与绑定 WorkDir 调用 ProcessPort。
func TestSession_ExecLocalCommandInShell(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	proc := sim.NewSimProcessPort()
	var gotSpec ports.ProcessSpec
	proc.RegisterCommand("/bin/echo", func(_ context.Context, spec ports.ProcessSpec, _ []byte) (ports.ProcessResult, error) {
		gotSpec = spec
		return ports.NewProcessResult(ports.ProcessResultSpec{
			ExitStatus: execution.NewExitCode(0),
			Stdout:     []byte("hello local\n"),
		})
	})

	rig, cleanup := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileStrictAgent,
		thresh:  security.RiskDangerous,
		blocked: []string{"*rm -rf*"},
		process: proc,
	})
	defer cleanup()

	tmpDir, err := pathalg.ParseLocalDir("/tmp")
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	if _, err := rig.svc.ExecLocalCommandInShell(ctx, ucsess.LocalShellCommandRequest{
		Command: "/bin/echo hi", WorkDir: algebraic.Some(tmpDir), ExplicitCLI: false,
	}); !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest when ExplicitCLI=false, got %v", err)
	}
	if _, err := rig.svc.ExecLocalCommandInShell(ctx, ucsess.LocalShellCommandRequest{
		Command: "/bin/echo hi; id", WorkDir: algebraic.Some(tmpDir), ExplicitCLI: true,
	}); !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest on shell metacharacter, got %v", err)
	}
	if _, err := rig.svc.ExecLocalCommandInShell(ctx, ucsess.LocalShellCommandRequest{
		Command: "/bin/rm -rf /", WorkDir: algebraic.Some(tmpDir), ExplicitCLI: true,
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("expected gate.ErrAuthorizationDenied on blocked_patterns, got %v", err)
	}

	rigNoProc, cleanupNoProc := newP2SessRig(t, p2SessRigOpts{profile: gate.PolicyProfileDirectOperator})
	defer cleanupNoProc()
	if _, err := rigNoProc.svc.ExecLocalCommandInShell(ctx, ucsess.LocalShellCommandRequest{
		Command: "/bin/echo hi", WorkDir: algebraic.Some(tmpDir), ExplicitCLI: true,
	}); !errors.Is(err, ucsess.ErrPortUnavailable) {
		t.Fatalf("expected ucsess.ErrPortUnavailable when Process==nil, got %v", err)
	}

	req := ucsess.LocalShellCommandRequest{
		Command: `/bin/echo "hello world"`, WorkDir: algebraic.Some(tmpDir), ExplicitCLI: true, Timeout: algebraic.Some(algebraic.FromStdDuration(5 * time.Second)),
	}
	_, err = rig.svc.ExecLocalCommandInShell(ctx, req)
	sub := mustApproveChallenge(t, err)
	req.Approval = algebraic.Some(sub)
	res, err := rig.svc.ExecLocalCommandInShell(ctx, req)
	if err != nil {
		t.Fatalf("ExecLocalCommandInShell approved failed: %v", err)
	}
	if string(res.Stdout()) != "hello local\n" {
		t.Fatalf("unexpected stdout: %q", string(res.Stdout()))
	}
	gotWD, hasWD := gotSpec.WorkDir().Get()
	if gotSpec.Command() != "/bin/echo" || len(gotSpec.Args()) != 1 || gotSpec.Args()[0] != "hello world" || !hasWD || gotWD.String() != "/tmp" {
		t.Fatalf("unexpected ProcessSpec: cmd=%q args=%v wd=%v", gotSpec.Command(), gotSpec.Args(), gotSpec.WorkDir())
	}
}

func mustP2RemotePath(t *testing.T, raw string) pathalg.RemotePath {
	t.Helper()
	p, err := pathalg.ParseRemotePath(raw)
	if err != nil {
		t.Fatalf("ParseRemotePath(%q): %v", raw, err)
	}
	return p
}

// TestSession_RemoteSpill_TwoStepApprovalAndRootEscalation 验证 RemoteSpillSpec：
// 1) 未超阈值不落盘；2) 超阈值在 strict_agent 两步审批下 Digest 100% 匹配并同租约原子落盘；
// 3) $HOME=="/root" 自动触发受保护路径抬升至 RiskDangerous；4) ExecPrivilegedWithSpill 组合落盘。
func TestSession_RemoteSpill_TwoStepApprovalAndRootEscalation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rfs := sim.NewSimRemoteFS(clk)
	aliceHome := mustP2RemotePath(t, "/home/alice")
	if err := rfs.MkdirAll(ctx, aliceHome, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	bigPayload := bytes.Repeat([]byte("A"), 128)
	dialer := &spillTestDialer{rfs: rfs, homeDir: aliceHome, stdout: []byte("small")}
	spyEsc := &interactiveSpyEscalator{inner: sim.NewSimPrivilegeEscalator(), outPayload: bigPayload}
	rig, cleanup := newP2SessRig(t, p2SessRigOpts{
		profile:   gate.PolicyProfileStrictAgent,
		thresh:    security.RiskModerate,
		protected: []string{"/root/**"},
		dialer:    dialer,
		escalator: spyEsc,
	})
	defer cleanup()

	connPlan := mustTestPlan(t, "")
	cmd := mustArgvPlan(t, mustProfile(t, execution.DialectPOSIX, execution.InterpreterSH), "echo", "test")
	spillSpec := ucsess.RemoteSpillSpec{Enabled: true, MaxInlineBytes: 16}

	// Case 1: 小输出不落盘。
	_, err := rig.svc.ExecWithSpill(ctx, ucsess.ExecRequest{Plan: connPlan, NodeID: "node-spill-1", Command: cmd}, spillSpec)
	sub1 := mustApproveChallenge(t, err)
	res1, err := rig.svc.ExecWithSpill(ctx, ucsess.ExecRequest{
		Plan: connPlan, NodeID: "node-spill-1", Command: cmd, Approval: algebraic.Some(sub1),
	}, spillSpec)
	if err != nil {
		t.Fatalf("ExecWithSpill inline failed: %v", err)
	}
	if res1.Spill.Spilled || res1.Spill.SpillError != nil {
		t.Fatalf("expected no spill for small output, got %+v", res1.Spill)
	}

	// Case 2: 超阈值两步审批 + 原子落盘验证。
	dialer.stdout = bigPayload
	_, err = rig.svc.ExecWithSpill(ctx, ucsess.ExecRequest{Plan: connPlan, NodeID: "node-spill-1", Command: cmd}, spillSpec)
	sub2 := mustApproveChallenge(t, err)
	res2, err := rig.svc.ExecWithSpill(ctx, ucsess.ExecRequest{
		Plan: connPlan, NodeID: "node-spill-1", Command: cmd, Approval: algebraic.Some(sub2),
	}, spillSpec)
	if err != nil {
		t.Fatalf("ExecWithSpill big failed: %v", err)
	}
	if !res2.Spill.Spilled || res2.Spill.SpillError != nil || res2.Spill.SpillBytes != 128 {
		t.Fatalf("expected spilled 128 bytes, got %+v", res2.Spill)
	}
	spillPath, hasSpillPath := res2.Spill.SpillPath.Get()
	if !hasSpillPath {
		t.Fatalf("expected SpillPath Some, got None")
	}
	verifyRemoteSpillContent(t, rfs, spillPath, "/home/alice/.cache/xops-mcp/exec-", bigPayload)

	// Case 3: ExecPrivilegedWithSpill 组合两步审批与落盘。
	privPol := mustSudoPolicy(t, true)
	_, err = rig.svc.ExecPrivilegedWithSpill(ctx, ucsess.PrivilegeExecRequest{
		Plan: connPlan, NodeID: "node-spill-1", Policy: algebraic.Some(privPol), Command: algebraic.Some(cmd),
	}, spillSpec)
	subPriv := mustApproveChallenge(t, err)
	resPriv, err := rig.svc.ExecPrivilegedWithSpill(ctx, ucsess.PrivilegeExecRequest{
		Plan: connPlan, NodeID: "node-spill-1", Policy: algebraic.Some(privPol), Command: algebraic.Some(cmd), Approval: algebraic.Some(subPriv),
	}, spillSpec)
	if err != nil {
		t.Fatalf("ExecPrivilegedWithSpill failed: %v", err)
	}
	if !resPriv.Spill.Spilled || resPriv.Spill.SpillError != nil || resPriv.Spill.SpillBytes != 128 {
		t.Fatalf("expected privileged spill 128 bytes, got %+v", resPriv.Spill)
	}

	// Case 4: $HOME=="/root" 在 thresh=RiskDangerous 下由受保护路径自动抬升风险触发审批。
	rootHome := mustP2RemotePath(t, "/root")
	_ = rfs.MkdirAll(ctx, rootHome, 0o700)
	rigRoot, cleanupRoot := newP2SessRig(t, p2SessRigOpts{
		profile:   gate.PolicyProfileStrictAgent,
		thresh:    security.RiskDangerous,
		protected: []string{"/root/**"},
		dialer:    &spillTestDialer{rfs: rfs, homeDir: rootHome, stdout: bigPayload},
	})
	defer cleanupRoot()
	_, err = rigRoot.svc.ExecWithSpill(ctx, ucsess.ExecRequest{Plan: connPlan, NodeID: "node-spill-1", Command: cmd}, spillSpec)
	var reqErr *gate.ApprovalChallengeError
	if !errors.As(err, &reqErr) {
		t.Fatalf("expected RiskDangerous approval challenge for /root home, got %v", err)
	}
	if reqErr.Envelope().Risk() != security.RiskDangerous {
		t.Fatalf("expected Risk=RiskDangerous, got %s", reqErr.Envelope().Risk())
	}
}

// TestSession_RemoteSpill_SymlinkAndSizeCapNonFatal 验证落盘软链拒载与体积超限均非致命且保留 ExecutionOutcome。
func TestSession_RemoteSpill_SymlinkAndSizeCapNonFatal(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	bigPayload := bytes.Repeat([]byte("Z"), 128)
	connPlan := mustTestPlan(t, "")
	cmd := mustArgvPlan(t, mustProfile(t, execution.DialectPOSIX, execution.InterpreterSH), "echo", "test")

	rfs := sim.NewSimRemoteFS(clk)
	aliceHome := mustP2RemotePath(t, "/home/alice")
	_ = rfs.MkdirAll(ctx, aliceHome, 0o755)
	rigCap, cleanupCap := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileDirectOperator,
		dialer:  &spillTestDialer{rfs: rfs, homeDir: aliceHome, stdout: bigPayload},
	})
	defer cleanupCap()
	resCap, err := rigCap.svc.ExecWithSpill(ctx, ucsess.ExecRequest{Plan: connPlan, NodeID: "node-spill-1", Command: cmd}, ucsess.RemoteSpillSpec{
		Enabled: true, MaxInlineBytes: 16, MaxSpillBytes: 64,
	})
	if err != nil {
		t.Fatalf("size-cap spill should be non-fatal, got execErr=%v", err)
	}
	if _, ok := resCap.Outcome.(*execution.OutcomeCompleted); !ok {
		t.Fatalf("expected *OutcomeCompleted preserved, got %T", resCap.Outcome)
	}
	if !errors.Is(resCap.Spill.SpillError, ports.ErrLimitExceeded) {
		t.Fatalf("expected SpillError wrapping ErrLimitExceeded, got %v", resCap.Spill.SpillError)
	}

	rfsSym := sim.NewSimRemoteFS(clk)
	_ = rfsSym.MkdirAll(ctx, mustP2RemotePath(t, "/home/bob/.cache"), 0o755)
	_ = rfsSym.MkdirAll(ctx, mustP2RemotePath(t, "/tmp/evil"), 0o755)
	if err := rfsSym.PutSymlink(mustP2RemotePath(t, "/home/bob/.cache/xops-mcp"), "/tmp/evil"); err != nil {
		t.Fatalf("PutSymlink: %v", err)
	}
	rigSym, cleanupSym := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileDirectOperator,
		dialer:  &spillTestDialer{rfs: rfsSym, homeDir: mustP2RemotePath(t, "/home/bob"), stdout: bigPayload},
	})
	defer cleanupSym()
	resSym, err := rigSym.svc.ExecWithSpill(ctx, ucsess.ExecRequest{Plan: connPlan, NodeID: "node-spill-1", Command: cmd}, ucsess.RemoteSpillSpec{
		Enabled: true, MaxInlineBytes: 16,
	})
	if err != nil {
		t.Fatalf("symlink spill should be non-fatal, got execErr=%v", err)
	}
	if _, ok := resSym.Outcome.(*execution.OutcomeCompleted); !ok {
		t.Fatalf("expected *OutcomeCompleted preserved on symlink reject, got %T", resSym.Outcome)
	}
	if !errors.Is(resSym.Spill.SpillError, ports.ErrSymlinkRejected) {
		t.Fatalf("expected SpillError wrapping ErrSymlinkRejected, got %v", resSym.Spill.SpillError)
	}
}

func verifyRemoteSpillContent(t *testing.T, rfs *sim.SimRemoteFS, remotePath pathalg.RemotePath, prefix string, want []byte) {
	t.Helper()
	if !strings.HasPrefix(remotePath.String(), prefix) {
		t.Fatalf("unexpected spill remote path: %s", remotePath)
	}
	var got []byte
	lim, _ := ports.NewReadLimits(1024)
	if err := rfs.WithReadFile(context.Background(), remotePath, lim, func(r io.Reader, _ int64) error {
		var rErr error
		got, rErr = io.ReadAll(r)
		return rErr
	}); err != nil {
		t.Fatalf("read spilled artifact: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("spilled content mismatch: got %d bytes, want %d", len(got), len(want))
	}
}
