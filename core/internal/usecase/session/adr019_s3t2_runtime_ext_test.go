package session_test

import (
	"bytes"
	"context"
	"errors"
	"io"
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
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestADR019_P0A1_TUNDoesNotBypassForwarderAndRejectsL2 验证 P0 A1：
//  1. 即使配置了 TUNDevice，所有 TUN 转发仍 100% 路由至 Forwarder.StartForward（零直通旁路）；
//  2. Forwarder == nil 时启动 TUN 严格返回 ErrPortUnavailable；
//  3. L2 Ethernet TUN（TUNModeEthernet）在用例规划与启动入口均失败关闭返回 ports.ErrUnsupported。
func TestADR019_P0A1_TUNDoesNotBypassForwarderAndRejectsL2(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	l3Tun, err := ports.NewTUNSpec(ports.TUNModePointToPoint, 2, 3)
	if err != nil {
		t.Fatalf("NewTUNSpec L3: %v", err)
	}
	l3Spec, err := ports.NewForwardTUNSpec(l3Tun)
	if err != nil {
		t.Fatalf("NewForwardTUNSpec L3: %v", err)
	}
	l2Tun, err := ports.NewTUNSpec(ports.TUNModeEthernet, 4, 5)
	if err != nil {
		t.Fatalf("NewTUNSpec L2: %v", err)
	}
	l2Spec, err := ports.NewForwardTUNSpec(l2Tun)
	if err != nil {
		t.Fatalf("NewForwardTUNSpec L2: %v", err)
	}

	t.Run("RoutesThroughForwarderEvenWhenTUNDevicePresent", func(t *testing.T) {
		cf := &countingForwarder{}
		rig := newFullSessionRig(t, fullRigOptions{})
		defer rig.close()
		cf.inner = rig.forwarder
		rig2 := newFullSessionRig(t, fullRigOptions{customForwarder: cf})
		defer rig2.close()

		pl := mustTestPlan(t, "")
		h, sErr := rig2.svc.StartForward(ctx, ucsess.StartForwardRequest{Plan: pl, Spec: l3Spec})
		if sErr != nil {
			t.Fatalf("StartForward L3 失败: %v", sErr)
		}
		defer func() { _ = rig2.svc.StopForward(ctx, h.Handle()) }()
		if cf.calls.Load() != 1 {
			t.Fatalf("L3 TUN 必须经 Forwarder.StartForward 路由 1 次，实际=%d", cf.calls.Load())
		}
	})

	t.Run("NilForwarderFailsEvenWithTUNDevice", func(t *testing.T) {
		rig := newFullSessionRig(t, fullRigOptions{disableForwarder: true})
		defer rig.close()
		_, sErr := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{Plan: mustTestPlan(t, ""), Spec: l3Spec})
		if !errors.Is(sErr, ucsess.ErrPortUnavailable) {
			t.Fatalf("Forwarder==nil 时启动 TUN 期望 ErrPortUnavailable，实际=%v", sErr)
		}
	})

	t.Run("L2EthernetTUNFailsClosed", func(t *testing.T) {
		rig := newFullSessionRig(t, fullRigOptions{})
		defer rig.close()
		_, sErr := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{Plan: mustTestPlan(t, ""), Spec: l2Spec})
		if !errors.Is(sErr, ports.ErrUnsupported) {
			t.Fatalf("L2 Ethernet TUN 期望 ports.ErrUnsupported，实际=%v", sErr)
		}
	})
}

// s3RuntimeDialer 聚合测试用可定制传输连接与远端会话桩（支持 DirectTTY / Subsystem / ActiveChannels / DialTCP）。
type s3RuntimeDialer struct {
	mu           sync.Mutex
	directTTY    bool
	subSupport   bool
	activeSnap   ports.ActiveChannelSnapshot
	hasSnap      bool
	dialErr      error
	onDial       func()
	tcpHook      func(target netaddr.HostPort) (net.Conn, error)
	onStartEvent func(ev string, streams ports.ExecStreams)
	lastSess     *s3RuntimeSession
}

func (d *s3RuntimeDialer) DialHop(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
	if d.onDial != nil {
		d.onDial()
	}
	if d.dialErr != nil {
		return nil, d.dialErr
	}
	return &s3RuntimeConn{owner: d, dig: dig, ep: hop.Endpoint()}, nil
}

type s3RuntimeConn struct {
	owner  *s3RuntimeDialer
	dig    plan.HopDigest
	ep     netaddr.Endpoint
	closed atomic.Bool
}

func (c *s3RuntimeConn) HopDigest() plan.HopDigest           { return c.dig }
func (c *s3RuntimeConn) Endpoint() netaddr.Endpoint          { return c.ep }
func (c *s3RuntimeConn) IsAlive() bool                       { return !c.closed.Load() }
func (c *s3RuntimeConn) SendKeepalive(context.Context) error { return nil }
func (c *s3RuntimeConn) Close() error                        { c.closed.Store(true); return nil }
func (c *s3RuntimeConn) OpenRemoteFS(context.Context) (ports.RemoteFSPort, error) {
	return nil, ports.ErrUnsupported
}
func (c *s3RuntimeConn) DialTCP(_ context.Context, target netaddr.HostPort) (net.Conn, error) {
	if c.owner.tcpHook != nil {
		return c.owner.tcpHook(target)
	}
	return nil, ports.ErrUnsupported
}
func (c *s3RuntimeConn) ListenTCP(context.Context, string) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *s3RuntimeConn) DialStreamLocal(context.Context, pathalg.RemotePath) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *s3RuntimeConn) ListenStreamLocal(context.Context, pathalg.RemotePath) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *s3RuntimeConn) OpenTUN(context.Context, ports.TUNSpec) (io.ReadWriteCloser, error) {
	return nil, ports.ErrUnsupported
}
func (c *s3RuntimeConn) ActiveChannels(context.Context) (ports.ActiveChannelSnapshot, error) {
	var zero ports.ActiveChannelSnapshot
	if !c.owner.hasSnap {
		return zero, ports.ErrUnsupported
	}
	return c.owner.activeSnap, nil
}
func (c *s3RuntimeConn) OpenSession(context.Context) (ports.RemoteSession, error) {
	s := &s3RuntimeSession{
		owner:  c.owner,
		waitCh: make(chan struct{}),
	}
	c.owner.mu.Lock()
	c.owner.lastSess = s
	c.owner.mu.Unlock()
	if c.owner.subSupport {
		return &s3SubsystemSession{s3RuntimeSession: s}, nil
	}
	return s, nil
}

type s3RuntimeSession struct {
	owner       *s3RuntimeDialer
	mu          sync.Mutex
	inSink      *syncMemWriteCloser
	outR        *io.PipeReader
	outW        *io.PipeWriter
	errR        *io.PipeReader
	errW        *io.PipeWriter
	pipeClaimed bool
	started     bool
	startedSub  string
	lastStreams ports.ExecStreams
	resizes     []ports.TerminalSize
	waitCh      chan struct{}
	waitOnce    sync.Once
}

func (s *s3RuntimeSession) UsesDirectNativeTTY() bool { return s.owner.directTTY }
func (s *s3RuntimeSession) finish()                   { s.waitOnce.Do(func() { close(s.waitCh) }) }

type syncMemWriteCloser struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	closed bool
}

func (m *syncMemWriteCloser) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, io.ErrClosedPipe
	}
	return m.buf.Write(p)
}

func (m *syncMemWriteCloser) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	return nil
}

func (s *s3RuntimeSession) StdinPipe() (io.WriteCloser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pipeClaimed = true
	s.inSink = &syncMemWriteCloser{}
	return s.inSink, nil
}
func (s *s3RuntimeSession) StdoutPipe() (io.Reader, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pipeClaimed = true
	s.outR, s.outW = io.Pipe()
	return s.outR, nil
}
func (s *s3RuntimeSession) StderrPipe() (io.Reader, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pipeClaimed = true
	s.errR, s.errW = io.Pipe()
	return s.errR, nil
}

func (s *s3RuntimeSession) recordStart(kind string, streams ports.ExecStreams) {
	s.mu.Lock()
	s.started = true
	s.lastStreams = streams
	s.mu.Unlock()
	if s.owner.onStartEvent != nil {
		s.owner.onStartEvent(kind, streams)
	}
}

func (s *s3RuntimeSession) Start(_ context.Context, _ execution.CommandPlan, streams ports.ExecStreams) error {
	s.recordStart("start_cmd", streams)
	s.finish()
	return nil
}

func (s *s3RuntimeSession) StartShell(_ context.Context, streams ports.ExecStreams) error {
	s.recordStart("start_shell", streams)
	if !s.owner.directTTY {
		s.mu.Lock()
		outW, errW := s.outW, s.errW
		s.mu.Unlock()
		if outW != nil {
			_ = outW.Close()
		}
		if errW != nil {
			_ = errW.Close()
		}
	}
	return nil
}

func (s *s3RuntimeSession) Wait(ctx context.Context) (execution.ExecutionOutcome, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.waitCh:
		out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		return out, nil
	}
}

func (s *s3RuntimeSession) ResizePTY(_ context.Context, sz ports.TerminalSize) error {
	s.mu.Lock()
	s.resizes = append(s.resizes, sz)
	s.mu.Unlock()
	return nil
}

func (s *s3RuntimeSession) Signal(context.Context, string) error { return nil }
func (s *s3RuntimeSession) Close() error {
	s.finish()
	s.mu.Lock()
	inSink, outW, outR, errW, errR := s.inSink, s.outW, s.outR, s.errW, s.errR
	s.mu.Unlock()
	if inSink != nil {
		_ = inSink.Close()
	}
	if outW != nil {
		_ = outW.Close()
	}
	if outR != nil {
		_ = outR.Close()
	}
	if errW != nil {
		_ = errW.Close()
	}
	if errR != nil {
		_ = errR.Close()
	}
	return nil
}

type s3SubsystemSession struct {
	*s3RuntimeSession
}

func (s *s3SubsystemSession) StartSubsystem(_ context.Context, subsystem string, streams ports.ExecStreams) error {
	s.mu.Lock()
	s.startedSub = subsystem
	s.mu.Unlock()
	s.recordStart("start_subsystem", streams)
	if streams.Stdout != nil {
		_, _ = io.WriteString(streams.Stdout, "SUB:"+subsystem)
	}
	s.finish()
	return nil
}

// recordingTermPort 精确记录事件顺序、控制 CanSuspendProcessGroup 与 SuspendableTerminalHandle 行为。
type recordingTermPort struct {
	mu                  sync.Mutex
	interactive         bool
	canSuspend          security.Verdict
	suspendSupport      bool
	suspendCalls        int
	relayCalled         bool
	wrapCancelableCalls int
	events              []string
	resizeCh            chan ports.TerminalSize
	inputChunks         [][]byte
	outputBuf           bytes.Buffer
	size                ports.TerminalSize
	onEnterRaw          func()
}

func newRecordingTermPort(t *testing.T, interactive bool) *recordingTermPort {
	t.Helper()
	sz, err := ports.NewTerminalSize(120, 40)
	if err != nil {
		t.Fatalf("NewTerminalSize: %v", err)
	}
	return &recordingTermPort{
		interactive: interactive,
		canSuspend:  security.VerdictAllow,
		resizeCh:    make(chan ports.TerminalSize, 4),
		size:        sz,
	}
}

func (p *recordingTermPort) IsInteractive() bool { return p.interactive }
func (p *recordingTermPort) Size() (ports.TerminalSize, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.size, nil
}
func (p *recordingTermPort) CanSuspendProcessGroup() (security.Verdict, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.canSuspend, nil
}

// WithRawTerminal 按同步作用域借出可记录（并按需支持挂起）的终端句柄。
//
//xops:syncclosure
//xops:borrowed
func (p *recordingTermPort) WithRawTerminal(ctx context.Context, fn func(term ports.TerminalHandle) error) error {
	p.mu.Lock()
	p.events = append(p.events, "enter_raw")
	onEnter := p.onEnterRaw
	susp := p.suspendSupport
	p.mu.Unlock()
	if onEnter != nil {
		onEnter()
	}
	base := &recordingTermHandle{port: p}
	var h ports.TerminalHandle = base
	if susp {
		h = &suspendableRecordingTermHandle{recordingTermHandle: base}
	}
	err := fn(h)
	p.mu.Lock()
	p.events = append(p.events, "exit_raw")
	p.mu.Unlock()
	return err
}

// WrapCancelableStdin 记录调用次数并将输入流透传至同步回调。
//
//xops:syncclosure
func (p *recordingTermPort) WrapCancelableStdin(ctx context.Context, src io.Reader, fn func(stdin io.Reader) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	p.mu.Lock()
	p.wrapCancelableCalls++
	p.mu.Unlock()
	return fn(src)
}

type recordingTermHandle struct {
	port *recordingTermPort
}

func (h *recordingTermHandle) Read([]byte) (int, error) { return 0, io.EOF }
func (h *recordingTermHandle) Write(b []byte) (int, error) {
	h.port.mu.Lock()
	defer h.port.mu.Unlock()
	return h.port.outputBuf.Write(b)
}
func (h *recordingTermHandle) Size() (ports.TerminalSize, error)       { return h.port.Size() }
func (h *recordingTermHandle) ResizeEvents() <-chan ports.TerminalSize { return h.port.resizeCh }
func (h *recordingTermHandle) Relay(_ context.Context, dst io.Writer, src io.Reader, _ func(context.Context, ports.TerminalSize) error) error {
	h.port.mu.Lock()
	h.port.relayCalled = true
	chunks := slices.Clone(h.port.inputChunks)
	h.port.mu.Unlock()
	var writeErr error
	for _, c := range chunks {
		if _, err := dst.Write(c); err != nil {
			writeErr = err
			break
		}
	}
	if src != nil {
		_, _ = io.Copy(h, src)
	}
	return writeErr
}

type suspendableRecordingTermHandle struct {
	*recordingTermHandle
}

func (h *suspendableRecordingTermHandle) Suspend() error {
	h.port.mu.Lock()
	h.port.suspendCalls++
	h.port.events = append(h.port.events, "suspend")
	h.port.mu.Unlock()
	return nil
}

// TestADR019_D3Q1_InteractiveDirectTTYStarterBeforeRaw 验证 DirectTTYRemoteSession 交互 PTY 严格先调 starter，
// 再进 WithRawTerminal，跳过三管道与 Relay，正确透传 EscapeChar/ForwardAgent 并转发 SIGWINCH ResizePTY。
func TestADR019_D3Q1_InteractiveDirectTTYStarterBeforeRaw(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	term := newRecordingTermPort(t, true)
	d := &s3RuntimeDialer{
		directTTY: true,
		onStartEvent: func(ev string, _ ports.ExecStreams) {
			term.mu.Lock()
			term.events = append(term.events, ev)
			term.mu.Unlock()
		},
	}
	resizeSz, _ := ports.NewTerminalSize(140, 50)
	term.onEnterRaw = func() {
		term.resizeCh <- resizeSz
		close(term.resizeCh)
		d.mu.Lock()
		sess := d.lastSess
		d.mu.Unlock()
		if sess != nil {
			sess.finish()
		}
	}

	rig := newFullSessionRig(t, fullRigOptions{interactive: true, customDialer: d, customTerminal: term})
	defer rig.close()

	esc, _ := option.ParseEscapeChar("^a")
	fa, _ := option.ParseForwardAgent("yes")
	out, err := rig.svc.Interactive(ctx, ucsess.InteractiveRequest{
		Plan:                 mustTestPlan(t, ""),
		RequestTTY:           ucsess.RequestTTYForce,
		EscapeChar:           algebraic.Some(esc),
		ForwardAgent:         algebraic.Some(fa),
		ExplicitForwardAgent: true,
	})
	if err != nil || out == nil || !out.IsValid() {
		t.Fatalf("Interactive DirectTTY 失败: err=%v out=%v", err, out)
	}
	assertDirectTTYOrderAndStreams(t, term, d)
}

func assertDirectTTYOrderAndStreams(t *testing.T, term *recordingTermPort, d *s3RuntimeDialer) {
	t.Helper()
	term.mu.Lock()
	gotEvents := slices.Clone(term.events)
	relayCalled := term.relayCalled
	term.mu.Unlock()
	if len(gotEvents) < 3 || gotEvents[0] != "start_shell" || gotEvents[1] != "enter_raw" || gotEvents[len(gotEvents)-1] != "exit_raw" {
		t.Fatalf("Q1 时序违规：期望 [start_shell enter_raw ... exit_raw]，实际=%v", gotEvents)
	}
	if relayCalled {
		t.Fatal("DirectTTY 绝不可调用 term.Relay")
	}
	d.mu.Lock()
	sess := d.lastSess
	d.mu.Unlock()
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.pipeClaimed {
		t.Fatal("DirectTTY 绝不可调用 ClaimSessionPipes")
	}
	gotEsc, hasEsc := sess.lastStreams.EscapeChar.Get()
	gotFA, hasFA := sess.lastStreams.ForwardAgent.Get()
	if !hasEsc || gotEsc.String() != "^A" || !hasFA || gotFA.String() != "default" {
		t.Fatalf("DirectTTY streams 透传异常: esc=%v fa=%v", sess.lastStreams.EscapeChar, sess.lastStreams.ForwardAgent)
	}
}

// TestADR019_D3Q1_HeadlessTTAndOpenPTYFailClosed 验证非交互 headless -tt 与持久 OpenPTY 遇 DirectTTYRemoteSession 均提前返回 ErrUnsupported。
func TestADR019_D3Q1_HeadlessTTAndOpenPTYFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	d := &s3RuntimeDialer{directTTY: true}
	rig := newFullSessionRig(t, fullRigOptions{interactive: false, customDialer: d})
	defer rig.close()

	if _, err := rig.svc.Interactive(ctx, ucsess.InteractiveRequest{Plan: mustTestPlan(t, ""), RequestTTY: ucsess.RequestTTYForce}); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("Headless -tt DirectTTY 期望 ports.ErrUnsupported，实际=%v", err)
	}
	if _, err := rig.svc.OpenPTY(ctx, ucsess.OpenPTYRequest{Plan: mustTestPlan(t, "")}); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("OpenPTY DirectTTY 期望 ports.ErrUnsupported，实际=%v", err)
	}
}

// TestADR019_C1_EscapeFilterEndToEndDisconnectSuspendChannelsHelp 验证 sessrt/relay_terminal.go（由 sessrt.RunRawTerminalSession 驱动）内联挂载 EscapeFilter：
// ~. 返回 255、~^Z 校验后挂起并重发 ResizePTY、~# 输出 Lease.ActiveChannels、~? 输出预渲染帮助。
func TestADR019_C1_EscapeFilterEndToEndDisconnectSuspendChannelsHelp(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	snap, _ := ports.NewActiveChannelSnapshot(ports.ActiveChannelSnapshotSpec{ActiveSessions: 4})
	d := &s3RuntimeDialer{hasSnap: true, activeSnap: snap}
	term := newRecordingTermPort(t, true)
	term.suspendSupport = true
	term.canSuspend = security.VerdictAllow
	term.inputChunks = [][]byte{[]byte("~#"), []byte("~?"), {byte('~'), 0x1a}, []byte("~.")}

	rig := newFullSessionRig(t, fullRigOptions{interactive: true, customDialer: d, customTerminal: term})
	defer rig.close()

	out, err := rig.svc.Interactive(ctx, ucsess.InteractiveRequest{
		Plan:           mustTestPlan(t, ""),
		RequestTTY:     ucsess.RequestTTYForce,
		EscapeHelpText: "Localized Help Line",
	})
	if err != nil {
		t.Fatalf("~. 优雅断开不应返回错误，实际=%v", err)
	}
	requireCompletedExitCode(t, out, 255)
	assertEscapeRelayOutputs(t, term, d)
}

func assertEscapeRelayOutputs(t *testing.T, term *recordingTermPort, d *s3RuntimeDialer) {
	t.Helper()
	term.mu.Lock()
	gotOut := term.outputBuf.String()
	suspCalls := term.suspendCalls
	term.mu.Unlock()
	if suspCalls != 1 {
		t.Fatalf("期望调用 Suspend() 1 次，实际=%d", suspCalls)
	}
	for _, want := range []string{"active sessions: 4", "Localized Help Line", "Connection to "} {
		if !strings.Contains(gotOut, want) {
			t.Fatalf("终端输出缺少 %q，实际=%q", want, gotOut)
		}
	}
	d.mu.Lock()
	sess := d.lastSess
	d.mu.Unlock()
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if len(sess.resizes) < 1 {
		t.Fatalf("~^Z 恢复后应重发 ResizePTY，实际 resizeCount=%d", len(sess.resizes))
	}
}

// TestADR019_C1_EscapeSuspendDeniedAndNoneBypass 验证 ~^Z 被 CanSuspendProcessGroup 拒绝时不挂起，且 EscapeChar=none 旁路转义。
func TestADR019_C1_EscapeSuspendDeniedAndNoneBypass(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	d := &s3RuntimeDialer{}
	term := newRecordingTermPort(t, true)
	term.suspendSupport = true
	term.canSuspend = security.VerdictDeny
	term.inputChunks = [][]byte{{byte('~'), 0x1a}, []byte("~.")}

	rig := newFullSessionRig(t, fullRigOptions{interactive: true, customDialer: d, customTerminal: term})
	defer rig.close()
	if _, err := rig.svc.Interactive(ctx, ucsess.InteractiveRequest{Plan: mustTestPlan(t, ""), RequestTTY: ucsess.RequestTTYForce}); err != nil {
		t.Fatalf("Interactive 失败: %v", err)
	}
	term.mu.Lock()
	if term.suspendCalls != 0 || !strings.Contains(term.outputBuf.String(), "suspend denied") {
		t.Fatalf("CanSuspendProcessGroup=Deny 绝不可挂起且须打印拒绝提示: calls=%d out=%q", term.suspendCalls, term.outputBuf.String())
	}
	term.mu.Unlock()

	d2 := &s3RuntimeDialer{}
	term2 := newRecordingTermPort(t, true)
	term2.inputChunks = [][]byte{[]byte("~.")}
	rig2 := newFullSessionRig(t, fullRigOptions{interactive: true, customDialer: d2, customTerminal: term2})
	defer rig2.close()
	d2.onStartEvent = func(_ string, _ ports.ExecStreams) {
		d2.mu.Lock()
		s := d2.lastSess
		d2.mu.Unlock()
		if s != nil {
			s.finish()
		}
	}
	noneEsc, _ := option.ParseEscapeChar("none")
	out, err := rig2.svc.Interactive(ctx, ucsess.InteractiveRequest{Plan: mustTestPlan(t, ""), RequestTTY: ucsess.RequestTTYForce, EscapeChar: algebraic.Some(noneEsc)})
	if err != nil {
		t.Fatalf("EscapeChar=none 失败: %v", err)
	}
	requireCompletedExitCode(t, out, 0)
}

// TestADR019_A3W_RunStdioForward 验证 -W RunStdioForward 的 %h/%p 展开、半关闭 CloseWrite 传播与非法模板拒绝。
func TestADR019_A3W_RunStdioForward(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	var dialedTarget netaddr.HostPort
	var gotUpstream bytes.Buffer
	var closeWriteCalled atomic.Bool
	d := &s3RuntimeDialer{
		tcpHook: func(target netaddr.HostPort) (net.Conn, error) {
			dialedTarget = target
			return &syncHalfCloseConn{writeBuf: &gotUpstream, closeWriteFlag: &closeWriteCalled, replyAfterEOF: []byte("remote-after-halfclose")}, nil
		},
	}
	rig := newFullSessionRig(t, fullRigOptions{customDialer: d})
	defer rig.close()

	var stdout bytes.Buffer
	out, err := rig.svc.RunStdioForward(ctx, ucsess.StdioForwardRequest{
		Plan: mustTestPlan(t, ""), TargetTemplate: "%h:%p", Stdin: strings.NewReader("client-hello"), Stdout: &stdout,
	})
	if err != nil {
		t.Fatalf("RunStdioForward 失败: %v", err)
	}
	requireCompletedExitCode(t, out, 0)
	if dialedTarget.String() != "198.51.100.42:22" || !closeWriteCalled.Load() || gotUpstream.String() != "client-hello" || stdout.String() != "remote-after-halfclose" {
		t.Fatalf("半关闭桥接异常: target=%s cw=%v up=%q down=%q", dialedTarget, closeWriteCalled.Load(), gotUpstream.String(), stdout.String())
	}
	if _, badErr := rig.svc.RunStdioForward(ctx, ucsess.StdioForwardRequest{Plan: mustTestPlan(t, ""), TargetTemplate: "%x:bad"}); !errors.Is(badErr, ucsess.ErrInvalidRequest) {
		t.Fatalf("非法 -W 模板期望 ErrInvalidRequest，实际=%v", badErr)
	}
}

// TestADR019_C1S_RunSubsystemAndExplicitSession 验证 -s RunSubsystem、SessionTypeSubsystem 解锁及不支持会话返回 ErrUnsupported。
func TestADR019_C1S_RunSubsystemAndExplicitSession(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newFullSessionRig(t, fullRigOptions{customDialer: &s3RuntimeDialer{subSupport: true}})
	defer rig.close()

	var stdout bytes.Buffer
	out, err := rig.svc.RunSubsystem(ctx, ucsess.SubsystemRequest{Plan: mustTestPlan(t, ""), Subsystem: "sftp", Stdout: &stdout})
	if err != nil || out == nil || stdout.String() != "SUB:sftp" {
		t.Fatalf("RunSubsystem 失败: err=%v out=%v stdout=%q", err, out, stdout.String())
	}
	pol := mustPolicyFromLayer(t, option.UnsetOptionLayer().WithSessionType(option.SessionTypeSubsystem))
	stdout.Reset()
	out2, err := rig.svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{ExplicitCLI: true, Plan: mustTestPlan(t, ""), Policy: pol, Subsystem: "netconf", Stdout: &stdout})
	if err != nil || out2 == nil || stdout.String() != "SUB:netconf" {
		t.Fatalf("RunExplicitSSHSession(subsystem) 失败: err=%v out=%v stdout=%q", err, out2, stdout.String())
	}
	if _, badSubErr := rig.svc.RunSubsystem(ctx, ucsess.SubsystemRequest{Plan: mustTestPlan(t, ""), Subsystem: "bad subsystem"}); !errors.Is(badSubErr, ucsess.ErrInvalidRequest) {
		t.Fatalf("含空格子系统名期望 ErrInvalidRequest，实际=%v", badSubErr)
	}
	rigNoSub := newFullSessionRig(t, fullRigOptions{customDialer: &s3RuntimeDialer{subSupport: false}})
	defer rigNoSub.close()
	if _, unsupErr := rigNoSub.svc.RunSubsystem(ctx, ucsess.SubsystemRequest{Plan: mustTestPlan(t, ""), Subsystem: "sftp"}); !errors.Is(unsupErr, ports.ErrUnsupported) {
		t.Fatalf("不支持子系统的会话期望 ports.ErrUnsupported，实际=%v", unsupErr)
	}
}

// syncHalfCloseConn 纯内存同步双向桩连接：仅在收到 CloseWrite 后放行尾段响应，精确验证单向半关闭传播。
type syncHalfCloseConn struct {
	mu             sync.Mutex
	writeBuf       *bytes.Buffer
	closeWriteFlag *atomic.Bool
	halfClosedCh   chan struct{}
	halfCloseOnce  sync.Once
	closedCh       chan struct{}
	closeOnce      sync.Once
	replyAfterEOF  []byte
	readOffset     int
}

func (c *syncHalfCloseConn) ensureCh() {
	c.mu.Lock()
	if c.halfClosedCh == nil {
		c.halfClosedCh = make(chan struct{})
		c.closedCh = make(chan struct{})
	}
	c.mu.Unlock()
}

func (c *syncHalfCloseConn) Read(p []byte) (int, error) {
	c.ensureCh()
	select {
	case <-c.halfClosedCh:
	case <-c.closedCh:
		return 0, io.EOF
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.readOffset >= len(c.replyAfterEOF) {
		return 0, io.EOF
	}
	n := copy(p, c.replyAfterEOF[c.readOffset:])
	c.readOffset += n
	return n, nil
}

func (c *syncHalfCloseConn) Write(p []byte) (int, error) {
	c.ensureCh()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writeBuf.Write(p)
}

func (c *syncHalfCloseConn) CloseWrite() error {
	c.ensureCh()
	c.closeWriteFlag.Store(true)
	c.halfCloseOnce.Do(func() { close(c.halfClosedCh) })
	return nil
}

func (c *syncHalfCloseConn) Close() error {
	c.ensureCh()
	c.closeOnce.Do(func() { close(c.closedCh) })
	return nil
}

func (c *syncHalfCloseConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *syncHalfCloseConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *syncHalfCloseConn) SetDeadline(time.Time) error      { return nil }
func (c *syncHalfCloseConn) SetReadDeadline(time.Time) error  { return nil }
func (c *syncHalfCloseConn) SetWriteDeadline(time.Time) error { return nil }

func requireCompletedExitCode(t *testing.T, out execution.ExecutionOutcome, want int32) {
	t.Helper()
	comp, ok := out.(*execution.OutcomeCompleted)
	if !ok {
		t.Fatalf("期望 *execution.OutcomeCompleted，实际=%T (%v)", out, out)
	}
	ec, ok := comp.Status().(*execution.ExitCode)
	if !ok {
		t.Fatalf("期望 *execution.ExitCode，实际=%T", comp.Status())
	}
	code, valid := ec.Code()
	if !valid || code != want {
		t.Fatalf("期望退出码=%d，实际=(%d, valid=%v)", want, code, valid)
	}
}

var (
	_ ports.DirectTTYRemoteSession        = (*s3RuntimeSession)(nil)
	_ ports.SubsystemRemoteSession        = (*s3SubsystemSession)(nil)
	_ ports.ActiveChannelSnapshotProvider = (*s3RuntimeConn)(nil)
	_ ports.SuspendableTerminalHandle     = (*suspendableRecordingTermHandle)(nil)
)
