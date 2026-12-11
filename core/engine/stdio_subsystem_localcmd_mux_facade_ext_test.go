package engine_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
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
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/engine/internal/assembly"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type failSecondForwardMux struct {
	ports.MuxSocketPort
	mu            sync.Mutex
	forwardCalls  int
	cancelCalls   int
	failOnForward int
}

func (m *failSecondForwardMux) QueryConnInfo(ctx context.Context, sockPath pathalg.LocalSourcePath) (ports.MuxConnInfo, error) {
	return ports.QueryMuxConnInfo(ctx, m.MuxSocketPort, sockPath)
}

func (m *failSecondForwardMux) QueryChannels(ctx context.Context, sockPath pathalg.LocalSourcePath) (ports.ActiveChannelSnapshot, error) {
	return ports.QueryMuxChannels(ctx, m.MuxSocketPort, sockPath)
}

func (m *failSecondForwardMux) Control(ctx context.Context, req ports.MuxControlRequest) (ports.MuxControlResponse, error) {
	m.mu.Lock()
	switch req.Action() {
	case ports.MuxActionForward:
		m.forwardCalls++
		if m.failOnForward > 0 && m.forwardCalls == m.failOnForward {
			m.mu.Unlock()
			var zeroResp ports.MuxControlResponse
			return zeroResp, ports.ErrDialFailed
		}
	case ports.MuxActionCancel:
		m.cancelCalls++
	}
	m.mu.Unlock()
	return m.MuxSocketPort.Control(ctx, req)
}

type facadeDialerStub struct {
	inner     *sim.SimDialer
	lastSess  *sim.SimRemoteSession
	lastTCPTo netaddr.HostPort
	mu        sync.Mutex
}

func (d *facadeDialerStub) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	c, err := d.inner.DialHop(ctx, hop, dig, parent)
	if err != nil {
		return nil, err
	}
	return &facadeConnStub{SimTransportConn: c.(*sim.SimTransportConn), parent: d}, nil
}

type facadeConnStub struct {
	*sim.SimTransportConn
	parent *facadeDialerStub
}

func (c *facadeConnStub) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	s, err := c.SimTransportConn.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	c.parent.mu.Lock()
	c.parent.lastSess = s.(*sim.SimRemoteSession)
	c.parent.mu.Unlock()
	return s, nil
}

func (c *facadeConnStub) DialTCP(_ context.Context, target netaddr.HostPort) (net.Conn, error) {
	c.parent.mu.Lock()
	c.parent.lastTCPTo = target
	c.parent.mu.Unlock()
	ec := &echoHalfCloseConn{notify: make(chan struct{}, 1)}
	return ec, nil
}

type echoHalfCloseConn struct {
	mu          sync.Mutex
	buf         bytes.Buffer
	writeClosed bool
	closed      bool
	notify      chan struct{}
}

func (e *echoHalfCloseConn) signal() {
	select {
	case e.notify <- struct{}{}:
	default:
	}
}

func (e *echoHalfCloseConn) Read(p []byte) (int, error) {
	for {
		e.mu.Lock()
		if e.buf.Len() > 0 {
			n, err := e.buf.Read(p)
			e.mu.Unlock()
			return n, err
		}
		if e.writeClosed || e.closed {
			e.mu.Unlock()
			return 0, io.EOF
		}
		e.mu.Unlock()
		<-e.notify
	}
}

func (e *echoHalfCloseConn) Write(p []byte) (int, error) {
	e.mu.Lock()
	if e.writeClosed || e.closed {
		e.mu.Unlock()
		return 0, net.ErrClosed
	}
	n, err := e.buf.Write(p)
	e.mu.Unlock()
	e.signal()
	return n, err
}

func (e *echoHalfCloseConn) CloseWrite() error {
	e.mu.Lock()
	e.writeClosed = true
	e.mu.Unlock()
	e.signal()
	return nil
}

func (e *echoHalfCloseConn) Close() error {
	e.mu.Lock()
	e.closed = true
	e.mu.Unlock()
	e.signal()
	return nil
}

func (e *echoHalfCloseConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (e *echoHalfCloseConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (e *echoHalfCloseConn) SetDeadline(time.Time) error      { return nil }
func (e *echoHalfCloseConn) SetReadDeadline(time.Time) error  { return nil }
func (e *echoHalfCloseConn) SetWriteDeadline(time.Time) error { return nil }

func TestEngine_FacadeStdioSubsystemLocalCmdMuxAndBindOptions(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261202)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	var emptyGraph inventory.Graph
	invStore, _ := sim.NewSimInventoryStore(emptyGraph)
	simDialer := sim.NewSimDialer(clk, rng.Fork())
	dialStub := &facadeDialerStub{inner: simDialer}
	simMux := sim.NewSimMuxSocket(simDialer)
	muxWrap := &failSecondForwardMux{MuxSocketPort: simMux, failOnForward: 2}
	procPort := sim.NewSimProcessPort()
	var ranArgs []string
	procPort.RegisterCommand("/usr/bin/echo", func(_ context.Context, spec ports.ProcessSpec, _ []byte) (ports.ProcessResult, error) {
		ranArgs = spec.Args()
		return ports.NewProcessResult(ports.ProcessResultSpec{
			ExitStatus: execution.NewExitCode(0), Stdout: []byte(strings.Join(spec.Args(), " ")),
		})
	})
	diagSink := sim.NewSimDiagnosticSink()
	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskDangerous
	gCfg.BlockedPatterns = []string{"*blocked-tun*"}
	var zeroLocalID ports.LocalIdentityInfo

	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  gCfg,
			AuditSink:  auditSink,
			Reconciler: auditClust,
		},
		Runtime: engine.RuntimeConfig{
			Clock:          clk,
			Entropy:        rng.Fork(),
			ScopedFS:       sim.NewSimScopedRootFS(clk),
			Env:            sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
			Process:        procPort,
			DiagnosticSink: diagSink,
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
		},
		Network: engine.NetworkConfig{
			HostTrust: sim.NewSimHostTrust(),
			Forwarder: sim.NewSimForwarder(),
			MuxSocket: muxWrap,
			Dialer:    dialStub,
			RemoteFS: func(_ context.Context, _ ports.TransportConn) (ports.RemoteFSPort, error) {
				return sim.NewSimRemoteFS(clk), nil
			},
		},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer closeEngineChecked(t, eng)

	assertFacadeStdioAndSubsystem(t, ctx, eng, dialStub)
	assertFacadeLocalCommand(t, ctx, eng, &ranArgs)
	assertFacadeMuxInspectAndBatchRollback(t, ctx, eng, simMux, muxWrap)
	assertFacadeForwardBindOptionsAddressFamily(t, ctx, eng)
	assertRemoteFSConnPreservesActiveChannels(t, ctx, clk, eng, simDialer)
}

func assertFacadeStdioAndSubsystem(t *testing.T, ctx context.Context, eng *engine.Engine, dialStub *facadeDialerStub) {
	t.Helper()
	var outBuf bytes.Buffer
	outStdio, err := eng.Session().RunStdioForward(ctx, engine.StdioForwardRequest{
		RemoteCall:     engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "ops@10.55.0.10:2222"}},
		TargetTemplate: "%h:%p",
		Stdin:          strings.NewReader("stdio-ping"),
		Stdout:         &outBuf,
	})
	if err != nil || outStdio.Kind() != execution.OutcomeKindCompleted || outBuf.String() != "stdio-ping" {
		t.Fatalf("RunStdioForward 失败: out=%v buf=%q err=%v", outStdio, outBuf.String(), err)
	}
	if dialStub.lastTCPTo.String() != "10.55.0.10:2222" {
		t.Fatalf("RunStdioForward %%h:%%p 展开失配: got=%s", dialStub.lastTCPTo.String())
	}

	esc, _ := option.ParseEscapeChar("^a")
	outSub, err := eng.Session().RunSubsystem(ctx, engine.SubsystemRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "ops@10.55.0.10:2222"}},
		Subsystem:  "netconf",
		EscapeChar: algebraic.Some(esc),
	})
	if err != nil || outSub.Kind() != execution.OutcomeKindCompleted {
		t.Fatalf("RunSubsystem(netconf) 失败: out=%v err=%v", outSub, err)
	}
	if dialStub.lastSess == nil || dialStub.lastSess.LastSubsystem() != "netconf" {
		t.Fatalf("RunSubsystem 未正确启动 netconf: sess=%v", dialStub.lastSess)
	}
}

func assertFacadeLocalCommand(t *testing.T, ctx context.Context, eng *engine.Engine, ranArgs *[]string) {
	t.Helper()
	lc, _ := option.NewLocalSanitizedCmd("/usr/bin/echo host=%h dev=%T")
	cliOpts := option.UnsetOptionLayer().WithPermitLocalCommand(true).WithLocalCommand(lc)
	resolved, err := eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target: "ops@10.55.0.10:2222", CLIOptions: cliOpts,
	})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	if _, err := eng.Session().ExecuteLocalCommand(ctx, engine.LocalCommandRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{Target: resolved}},
		ExplicitCLI: false,
	}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("ExecuteLocalCommand(ExplicitCLI=false) 期望 ErrInvalidRequest，实际=%v", err)
	}
	res, err := eng.Session().ExecuteLocalCommand(ctx, engine.LocalCommandRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{Target: resolved}},
		ExplicitCLI: true,
		OnAuthorized: func(context.Context) (string, error) {
			return "tun0", nil
		},
	})
	if err != nil || string(res.Stdout()) != "host=10.55.0.10 dev=tun0" || len(*ranArgs) != 2 {
		t.Fatalf("ExecuteLocalCommand 失败: stdout=%q args=%v err=%v", string(res.Stdout()), *ranArgs, err)
	}
	if _, err := eng.Session().ExecuteLocalCommand(ctx, engine.LocalCommandRequest{
		RemoteCall:   engine.RemoteCall{TargetInput: engine.TargetInput{Target: resolved}},
		ExplicitCLI:  true,
		TunnelDevice: "blocked-tun0",
	}); !errors.Is(err, engine.ErrAuthorizationDenied) {
		t.Fatalf("ExecuteLocalCommand 命中黑名单期望 ErrAuthorizationDenied，实际=%v", err)
	}
}

func assertFacadeMuxInspectAndBatchRollback(t *testing.T, ctx context.Context, eng *engine.Engine, simMux *sim.SimMuxSocket, muxWrap *failSecondForwardMux) {
	t.Helper()
	sockPath, _ := pathalg.ParseLocalSourcePath("/sim/mux/facade.sock")
	simMux.RegisterMaster(sockPath, 7777)
	resolved, err := eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "ops@10.55.0.10:2222"})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	dig0, _ := resolved.Plan().HopDigestAt(0)
	targetHop, _ := resolved.Plan().Target()
	wantInfo, _ := engine.NewMuxConnInfo(engine.MuxConnInfoSpec{
		MasterPID: 7777, Endpoint: targetHop.Endpoint(), HopCount: 1, HopDigest: dig0,
		Uptime: algebraic.FromStdDuration(2 * time.Minute), Idle: algebraic.FromStdDuration(3 * time.Second),
	})
	wantCh, _ := engine.NewActiveChannelSnapshot(engine.ActiveChannelSnapshotSpec{ActiveSessions: 2})
	simMux.SetMasterConnInfo(sockPath, wantInfo)
	simMux.SetMasterChannels(sockPath, wantCh)

	muxBase := engine.MuxControlRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{Target: resolved}},
		SocketPath: algebraic.Some(sockPath),
	}
	gotInfo, err := eng.Session().QueryMuxConnInfo(ctx, muxBase)
	if err != nil || !gotInfo.Equal(wantInfo) {
		t.Fatalf("QueryMuxConnInfo 失配: got=%+v err=%v", gotInfo, err)
	}
	gotCh, err := eng.Session().QueryMuxChannels(ctx, muxBase)
	if err != nil || !gotCh.Equal(wantCh) {
		t.Fatalf("QueryMuxChannels 失配: got=%+v err=%v", gotCh, err)
	}

	f1, _ := engine.NewForwardSpec(engine.ForwardLocal, "127.0.0.1:18080", "10.0.0.5:80")
	f2, _ := engine.NewForwardSpec(engine.ForwardLocal, "127.0.0.1:18081", "10.0.0.6:80")
	batchReq := muxBase
	batchReq.Action = engine.MuxActionForward
	batchReq.Forwards = []engine.ForwardSpec{f1, f2}
	batchReq.ExitOnForwardFailure = true
	if _, err := eng.Session().ControlMux(ctx, batchReq); !errors.Is(err, engine.ErrDialFailed) {
		t.Fatalf("批量 ControlMux 第 2 条失败期望 ErrDialFailed，实际=%v", err)
	}
	if muxWrap.forwardCalls != 2 || muxWrap.cancelCalls != 1 {
		t.Fatalf("批量 ControlMux LIFO 回滚计数失配: fwd=%d cancel=%d", muxWrap.forwardCalls, muxWrap.cancelCalls)
	}
}

func assertFacadeForwardBindOptionsAddressFamily(t *testing.T, ctx context.Context, eng *engine.Engine) {
	t.Helper()
	resV4, err := eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target:     "ops@10.55.0.10:2222",
		CLIOptions: option.UnsetOptionLayer().WithAddressFamily(option.AddressFamilyInet),
	})
	if err != nil {
		t.Fatalf("ResolveTarget Inet: %v", err)
	}
	opts, err := engine.ForwardBindOptionsFromPolicy(resV4.Policy())
	if err != nil || !opts.IsValid() || opts.AddressFamily() != option.AddressFamilyInet {
		t.Fatalf("ForwardBindOptionsFromPolicy 未透传 AddressFamilyInet: opts=%+v err=%v", opts, err)
	}
}

func assertRemoteFSConnPreservesActiveChannels(t *testing.T, ctx context.Context, clk ports.Clock, eng *engine.Engine, simDialer *sim.SimDialer) {
	t.Helper()
	dialer, _, err := assembly.BuildDialerPort(assembly.PortsWireInput{
		Network: assembly.NetworkConfig{
			Dialer: simDialer,
			RemoteFS: func(_ context.Context, _ ports.TransportConn) (ports.RemoteFSPort, error) {
				return sim.NewSimRemoteFS(clk), nil
			},
		},
	}, assembly.ResolvedPorts{})
	if err != nil {
		t.Fatalf("BuildDialerPort: %v", err)
	}
	resolved, err := eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "ops@10.55.0.20:22"})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	hop, _ := resolved.Plan().HopAt(0)
	dig0, _ := resolved.Plan().HopDigestAt(0)
	conn, err := dialer.DialHop(ctx, hop, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop via remoteFSDialer: %v", err)
	}
	defer func() { _ = conn.Close() }()
	sess, err := conn.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession via remoteFSConn: %v", err)
	}
	defer func() { _ = sess.Close() }()
	snap, err := ports.QueryConnActiveChannels(ctx, conn)
	if err != nil || snap.ActiveSessions() != 1 {
		t.Fatalf("remoteFSConn 必须保留 ActiveChannels 委托: snap=%+v err=%v", snap, err)
	}
}
