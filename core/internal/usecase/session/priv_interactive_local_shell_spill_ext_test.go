package session_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"slices"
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

func (n *noStreamEscalator) RunPrivileged(
	ctx context.Context,
	opener ports.SessionOpener,
	req ports.PrivilegeRequest,
	pass *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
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

func (e *interactiveSpyEscalator) RunPrivileged(
	ctx context.Context,
	opener ports.SessionOpener,
	req ports.PrivilegeRequest,
	pass *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	return e.inner.RunPrivileged(ctx, opener, req, pass, streams)
}

func (e *interactiveSpyEscalator) OpenPrivilegedStream(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
) (ports.OwnedPrivilegedStream, error) {
	return e.inner.OpenPrivilegedStream(ctx, opener, req, password, streams)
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
func (r *homeOverrideRFS) StatVFS(ctx context.Context, p pathalg.RemotePath) (ports.RemoteStatVFS, error) {
	return r.inner.StatVFS(ctx, p)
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
	requireSessApprovalUnavailable(t, "Interactive(privileged nil Approver)", err)

	appr := newSessApprover(ports.ApprovalDecisionApproved)
	out, err := rig.svc.Interactive(ctx, ucsess.InteractiveRequest{
		Plan:            connPlan,
		NodeID:          "node-priv-1",
		PrivilegePolicy: algebraic.Some(privPol),
		Approver:        appr,
	})
	if err != nil {
		t.Fatalf("Interactive privileged failed: %v", err)
	}
	if appr.PromptCount() != 1 || appr.LastRequest().Envelope().Risk() != security.RiskDangerous {
		t.Fatalf("Interactive privileged 期望 1 次 RiskDangerous 审批，实际 prompts=%d risk=%v", appr.PromptCount(), appr.LastRequest().Envelope().Risk())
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
		terminal: term, interaction: sim.NewSimInteractionPort(true),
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
	requireSessApprovalUnavailable(t, "ExecLocalCommandInShell(nil Approver)", err)
	appr := newSessApprover(ports.ApprovalDecisionApproved)
	req.Approver = appr
	res, err := rig.svc.ExecLocalCommandInShell(ctx, req)
	if err != nil {
		t.Fatalf("ExecLocalCommandInShell approved failed: %v", err)
	}
	if appr.PromptCount() != 1 || appr.LastRequest().Envelope().Risk() != security.RiskDangerous {
		t.Fatalf("ExecLocalCommandInShell 期望 1 次 RiskDangerous 审批，实际 prompts=%d risk=%v", appr.PromptCount(), appr.LastRequest().Envelope().Risk())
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

	_, err := rig.svc.ExecWithSpill(ctx, ucsess.ExecRequest{Plan: connPlan, NodeID: "node-spill-1", Command: cmd}, spillSpec)
	requireSessApprovalUnavailable(t, "ExecWithSpill(inline nil Approver)", err)
	res1, err := rig.svc.ExecWithSpill(ctx, ucsess.ExecRequest{
		Plan: connPlan, NodeID: "node-spill-1", Command: cmd, Approver: newSessApprover(ports.ApprovalDecisionApproved),
	}, spillSpec)
	if err != nil {
		t.Fatalf("ExecWithSpill inline failed: %v", err)
	}
	if res1.Spill.Spilled || res1.Spill.SpillError != nil {
		t.Fatalf("expected no spill for small output, got %+v", res1.Spill)
	}

	dialer.stdout = bigPayload
	res2, err := rig.svc.ExecWithSpill(ctx, ucsess.ExecRequest{
		Plan: connPlan, NodeID: "node-spill-1", Command: cmd, Approver: newSessApprover(ports.ApprovalDecisionApproved),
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

	privPol := mustSudoPolicy(t, true)
	resPriv, err := rig.svc.ExecPrivilegedWithSpill(ctx, ucsess.PrivilegeExecRequest{
		Plan: connPlan, NodeID: "node-spill-1", Policy: algebraic.Some(privPol), Command: algebraic.Some(cmd), Approver: newSessApprover(ports.ApprovalDecisionApproved),
	}, spillSpec)
	if err != nil {
		t.Fatalf("ExecPrivilegedWithSpill failed: %v", err)
	}
	if !resPriv.Spill.Spilled || resPriv.Spill.SpillError != nil || resPriv.Spill.SpillBytes != 128 {
		t.Fatalf("expected privileged spill 128 bytes, got %+v", resPriv.Spill)
	}

	rootHome := mustP2RemotePath(t, "/root")
	_ = rfs.MkdirAll(ctx, rootHome, 0o700)
	rigRoot, cleanupRoot := newP2SessRig(t, p2SessRigOpts{
		profile:   gate.PolicyProfileStrictAgent,
		thresh:    security.RiskDangerous,
		protected: []string{"/root/**"},
		dialer:    &spillTestDialer{rfs: rfs, homeDir: rootHome, stdout: bigPayload},
	})
	defer cleanupRoot()
	denyAppr := newSessApprover(ports.ApprovalDecisionDenied)
	_, err = rigRoot.svc.ExecWithSpill(ctx, ucsess.ExecRequest{
		Plan: connPlan, NodeID: "node-spill-1", Command: cmd, Approver: denyAppr,
	}, spillSpec)
	prRoot := assertSessPromptRequest(t, err, denyAppr, "ExecWithSpill(/root home)")
	if prRoot.Envelope().Risk() != security.RiskDangerous {
		t.Fatalf("expected Risk=RiskDangerous, got %s", prRoot.Envelope().Risk())
	}

	// File-level protected rule matching the deterministic spill log file must still force RiskDangerous approval.
	rigSpillFileProt, cleanupSpillFileProt := newP2SessRig(t, p2SessRigOpts{
		profile:   gate.PolicyProfileStrictAgent,
		thresh:    security.RiskDangerous,
		protected: []string{"/home/alice/.cache/xops-mcp/*.log"},
		dialer:    &spillTestDialer{rfs: rfs, homeDir: aliceHome, stdout: bigPayload},
	})
	defer cleanupSpillFileProt()
	denyFileAppr := newSessApprover(ports.ApprovalDecisionDenied)
	_, err = rigSpillFileProt.svc.ExecWithSpill(ctx, ucsess.ExecRequest{
		Plan: connPlan, NodeID: "node-spill-1", Command: cmd, Approver: denyFileAppr,
	}, spillSpec)
	prFile := assertSessPromptRequest(t, err, denyFileAppr, "ExecWithSpill(protected spill log file)")
	if prFile.Envelope().Risk() != security.RiskDangerous || !prFile.Escalated() {
		t.Fatalf("expected Escalated+RiskDangerous for protected spill log file, got risk=%s escalated=%v", prFile.Envelope().Risk(), prFile.Escalated())
	}
}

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

func TestSession_ExecPrivilegedWithSpill_InnerCanonicalizerRecursiveSwapAndLexicalScope(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rfs := sim.NewSimRemoteFS(clk)
	aliceHome := mustP2RemotePath(t, "/home/alice")
	if err := rfs.MkdirAll(ctx, aliceHome, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	bigPayload := bytes.Repeat([]byte("S"), 128)
	connPlan := mustTestPlan(t, "")
	targetHop, _ := connPlan.Target()
	cmd := mustArgvPlan(t, mustProfile(t, execution.DialectPOSIX, execution.InterpreterSH), "echo", "priv-spill")
	cmdDig, err := cmd.Digest()
	if err != nil {
		t.Fatalf("cmd.Digest: %v", err)
	}
	privPol := mustSudoPolicy(t, true)
	spillSpec := ucsess.RemoteSpillSpec{Enabled: true, MaxInlineBytes: 16, ArtifactID: "art99"}

	lexNeedApp, err := security.NewDecisionNeedApproval(security.RiskDangerous, "pre-approved lexical scope")
	if err != nil {
		t.Fatalf("NewDecisionNeedApproval: %v", err)
	}
	spRecA, _ := security.NewScopedPath("/tmp/a", true)
	spSpillPlaceholder, _ := security.NewScopedPath("~/.cache/xops-mcp", false)
	lexSnap, err := security.NewScopeSnapshot(security.ScopeSnapshotSpec{
		Capability: security.CapabilityExecute,
		TargetNode: "node-spill-1",
		Endpoint:   algebraic.Some(targetHop.Endpoint()),
		Verdict:    security.VerdictAllow,
		Risk:       security.RiskDangerous,
		Decision:   lexNeedApp,
		Paths:      []security.ScopedPath{spRecA, spSpillPlaceholder},
	})
	if err != nil {
		t.Fatalf("NewScopeSnapshot: %v", err)
	}

	mkInnerBinding := func(canPaths, recPaths []string) security.OperationBinding {
		boundSpec, bErr := plan.BindPlanTarget(connPlan, "node-spill-1", security.OperationBindingSpec{
			Capability:     security.CapabilityExecute,
			Tool:           "ssh",
			Action:         "exec_privileged",
			CanonicalPaths: canPaths,
			RecursivePaths: recPaths,
			CommandDigest:  algebraic.Some(cmdDig),
			Parameters: map[string]string{
				"user":                   targetHop.Username().String(),
				"privilege_method":       "sudo",
				"target_user":            "root",
				"non_interactive":        "true",
				"scope_escalated":        "false",
				"privilege_password_ref": "none",
				"privilege_prompt_mode":  "auto",
				"prompt_pattern":         "default",
				"privilege_timeout":      "default",
				"spill_mode":             "remote_cache",
			},
		})
		if bErr != nil {
			t.Fatalf("BindPlanTarget: %v", bErr)
		}
		b, bErr := security.NewOperationBinding(boundSpec)
		if bErr != nil {
			t.Fatalf("NewOperationBinding: %v", bErr)
		}
		return b
	}

	// (1) Inner canonicalizer 1-for-1 recursive swap (/tmp/a -> /var/b) must force escalation challenge even under DirectOperator.
	rigSwap, cleanupSwap := newP2SessRig(t, p2SessRigOpts{
		profile:   gate.PolicyProfileDirectOperator,
		dialer:    &spillTestDialer{rfs: rfs, homeDir: aliceHome, stdout: []byte("small")},
		escalator: &interactiveSpyEscalator{inner: sim.NewSimPrivilegeEscalator(), outPayload: bigPayload},
	})
	defer cleanupSwap()
	denySwap := newSessApprover(ports.ApprovalDecisionDenied)
	_, err = rigSwap.svc.ExecPrivilegedWithSpill(ctx, ucsess.PrivilegeExecRequest{
		Plan: connPlan, NodeID: "node-spill-1", Policy: algebraic.Some(privPol), Command: algebraic.Some(cmd),
		RecursivePaths: []string{"/tmp/a"}, LexicalScope: algebraic.Some(lexSnap),
		Canonicalize: func(context.Context) (gate.CanonicalizeResult, error) {
			b := mkInnerBinding([]string{"~/.cache/xops-mcp"}, []string{"/var/b"})
			return gate.CanonicalizeResult{Binding: b, Paths: []string{"~/.cache/xops-mcp"}, RecursivePaths: []string{"/var/b"}}, nil
		},
		Approver: denySwap,
	}, spillSpec)
	prSwap := assertSessPromptRequest(t, err, denySwap, "ExecPrivilegedWithSpill(1-to-1 recursive swap)")
	if !prSwap.Escalated() {
		t.Fatalf("expected Escalated=true on 1-to-1 recursive swap with spill")
	}
	if !slices.Equal(prSwap.Envelope().Binding().RecursivePaths(), []string{"/var/b"}) {
		t.Fatalf("expected RecursivePaths=[/var/b] without spill pollution, got=%v", prSwap.Envelope().Binding().RecursivePaths())
	}

	// (2) Benign inner canonicalizer preserving /tmp/a (rec) and emitting placeholder must succeed without spurious escalation,
	//     binding exact spillDir + exec-art99.log in CanonicalPaths and keeping RecursivePaths unpolluted.
	rigOK, cleanupOK := newP2SessRig(t, p2SessRigOpts{
		profile:   gate.PolicyProfileStrictAgent,
		thresh:    security.RiskDangerous,
		dialer:    &spillTestDialer{rfs: rfs, homeDir: aliceHome, stdout: bigPayload},
		escalator: &interactiveSpyEscalator{inner: sim.NewSimPrivilegeEscalator(), outPayload: bigPayload},
	})
	defer cleanupOK()
	apprOK := newSessApprover(ports.ApprovalDecisionApproved)
	resOK, err := rigOK.svc.ExecPrivilegedWithSpill(ctx, ucsess.PrivilegeExecRequest{
		Plan: connPlan, NodeID: "node-spill-1", Policy: algebraic.Some(privPol), Command: algebraic.Some(cmd),
		RecursivePaths: []string{"/tmp/a"}, LexicalScope: algebraic.Some(lexSnap),
		Canonicalize: func(context.Context) (gate.CanonicalizeResult, error) {
			b := mkInnerBinding([]string{"~/.cache/xops-mcp"}, []string{"/tmp/a"})
			return gate.CanonicalizeResult{Binding: b, Paths: []string{"~/.cache/xops-mcp"}, RecursivePaths: []string{"/tmp/a"}}, nil
		},
		Approver: apprOK,
	}, spillSpec)
	if err != nil {
		t.Fatalf("benign ExecPrivilegedWithSpill failed: %v", err)
	}
	if !resOK.Spill.Spilled || resOK.Spill.SpillError != nil {
		t.Fatalf("expected spill succeeded, got %+v", resOK.Spill)
	}
	lastBind := apprOK.LastRequest().Envelope().Binding()
	if apprOK.LastRequest().Escalated() {
		t.Fatalf("benign preserved recursive root + remote spill must not report Escalated=true")
	}
	if !slices.Equal(lastBind.RecursivePaths(), []string{"/tmp/a"}) {
		t.Fatalf("RecursivePaths polluted: got=%v", lastBind.RecursivePaths())
	}
	if !slices.Contains(lastBind.CanonicalPaths(), "/home/alice/.cache/xops-mcp") ||
		!slices.Contains(lastBind.CanonicalPaths(), "/home/alice/.cache/xops-mcp/exec-art99.log") ||
		slices.Contains(lastBind.CanonicalPaths(), "~/.cache/xops-mcp") {
		t.Fatalf("unexpected CanonicalPaths for remote spill: %v", lastBind.CanonicalPaths())
	}

	// (3) File-level protected rule matching exec-art99.log must escalate on ExecPrivilegedWithSpill too.
	rigFileProt, cleanupFileProt := newP2SessRig(t, p2SessRigOpts{
		profile:   gate.PolicyProfileStrictAgent,
		thresh:    security.RiskDangerous,
		protected: []string{"/home/alice/.cache/xops-mcp/*.log"},
		dialer:    &spillTestDialer{rfs: rfs, homeDir: aliceHome, stdout: []byte("small")},
		escalator: &interactiveSpyEscalator{inner: sim.NewSimPrivilegeEscalator(), outPayload: bigPayload},
	})
	defer cleanupFileProt()
	denyProt := newSessApprover(ports.ApprovalDecisionDenied)
	_, err = rigFileProt.svc.ExecPrivilegedWithSpill(ctx, ucsess.PrivilegeExecRequest{
		Plan: connPlan, NodeID: "node-spill-1", Policy: algebraic.Some(privPol), Command: algebraic.Some(cmd),
		Approver: denyProt,
	}, spillSpec)
	prProt := assertSessPromptRequest(t, err, denyProt, "ExecPrivilegedWithSpill(protected spill log file)")
	if !prProt.Escalated() || prProt.Envelope().Risk() != security.RiskDangerous {
		t.Fatalf("expected Escalated+RiskDangerous for protected spill log file in ExecPrivilegedWithSpill, got risk=%s escalated=%v", prProt.Envelope().Risk(), prProt.Escalated())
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
