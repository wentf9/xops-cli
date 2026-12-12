package engine_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/ports"
)

type x11CaptureDialer struct {
	inner   *sim.SimDialer
	mu      sync.Mutex
	hops    []plan.HopSpec
	lastX11 algebraic.Option[ports.X11ForwardSpec]
}

func (d *x11CaptureDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	d.mu.Lock()
	d.hops = append(d.hops, hop)
	d.mu.Unlock()
	c, err := d.inner.DialHop(ctx, hop, dig, parent)
	if err != nil {
		return nil, err
	}
	return &x11CaptureConn{SimTransportConn: c.(*sim.SimTransportConn), parent: d}, nil
}

func (d *x11CaptureDialer) snapshot() ([]plan.HopSpec, algebraic.Option[ports.X11ForwardSpec]) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.hops), d.lastX11
}

func (d *x11CaptureDialer) reset() {
	d.mu.Lock()
	d.hops = nil
	d.lastX11 = algebraic.None[ports.X11ForwardSpec]()
	d.mu.Unlock()
}

type x11CaptureConn struct {
	*sim.SimTransportConn
	parent *x11CaptureDialer
}

func (c *x11CaptureConn) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	s, err := c.SimTransportConn.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	return &x11CaptureSess{RemoteSession: s, parent: c.parent}, nil
}

type x11CaptureSess struct {
	ports.RemoteSession
	parent *x11CaptureDialer
}

func (s *x11CaptureSess) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	s.parent.mu.Lock()
	s.parent.lastX11 = streams.ForwardX11
	s.parent.mu.Unlock()
	return s.RemoteSession.Start(ctx, cmd, streams)
}

func (s *x11CaptureSess) StartShell(ctx context.Context, streams ports.ExecStreams) error {
	s.parent.mu.Lock()
	s.parent.lastX11 = streams.ForwardX11
	s.parent.mu.Unlock()
	return s.RemoteSession.StartShell(ctx, streams)
}

func buildX11EngineGraphStore(t *testing.T) ports.InventoryStore {
	t.Helper()
	hID, _ := inventory.ParseHostID("h-x11")
	ep, _ := netaddr.ParseEndpoint("10.88.1.20:22")
	hostObj, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	idID, _ := inventory.ParseIdentityID("id-x11")
	uOps, _ := option.ParseUsername("ops")
	authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	identObj, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idID, User: uOps, Auth: authAg})
	profID, _ := inventory.ParseProfileID("prof-x11")
	profObj, _ := inventory.NewProfile(inventory.ProfileSpec{
		ID:      profID,
		Options: option.UnsetOptionLayer().WithForwardX11(true).WithForwardX11Trusted(true),
	})
	nID, _ := inventory.ParseNodeID("web-x11")
	nodeObj, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.Some(idID),
		Profiles: []inventory.ProfileID{profID}, Origin: inventory.NewOriginManaged(),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hostObj}, Identities: []inventory.Identity{identObj},
		Profiles: []inventory.Profile{profObj}, Nodes: []inventory.Node{nodeObj},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	st, err := sim.NewSimInventoryStore(g)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	return st
}

func TestEngine_ForwardX11_StrictAgentAndMCPIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261231)
	auditClust := sim.NewSimAuditCluster()
	auditSink, _ := auditClust.NewSinkFromEntropy(rng.Fork())
	diagSink := sim.NewSimDiagnosticSink()
	capDial := &x11CaptureDialer{inner: sim.NewSimDialer(clk, rng.Fork())}
	x11Port := sim.NewSimX11Forward(rng.Fork())

	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskDangerous
	var zeroID ports.LocalIdentityInfo
	engStrict, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileStrictAgent,
			Guardrail:  gCfg,
			AuditSink:  auditSink,
			Reconciler: auditClust,
		},
		Runtime: engine.RuntimeConfig{
			Clock:          clk,
			Entropy:        rng.Fork(),
			ScopedFS:       sim.NewSimScopedRootFS(clk),
			Env:            sim.NewSimEnvPort(map[string]string{"USER": "ops", "DISPLAY": ":0"}, zeroID),
			DiagnosticSink: diagSink,
		},
		Storage: engine.StorageConfig{InventoryStore: buildX11EngineGraphStore(t)},
		Network: engine.NetworkConfig{
			HostTrust:  sim.NewSimHostTrust(),
			Forwarder:  sim.NewSimForwarder(),
			X11Forward: x11Port,
			Dialer:     capDial,
		},
	})
	if err != nil {
		t.Fatalf("engine.New(strict_agent): %v", err)
	}
	defer closeEngineChecked(t, engStrict)

	// 1. strict_agent hard-rejects explicit ForwardX11 with 0 dials.
	if _, err := engStrict.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec:         "web-x11",
		Command:            "xclock",
		ForwardX11:         algebraic.Some(true),
		ExplicitForwardX11: true,
	}); !errors.Is(err, engine.ErrInvalidRequest) || !errors.Is(err, engine.ErrUnsupported) {
		t.Fatalf("strict_agent explicit ForwardX11 expected ErrInvalidRequest+ErrUnsupported, got %v", err)
	}
	if hops, _ := capDial.snapshot(); len(hops) != 0 {
		t.Fatalf("strict_agent explicit reject must do 0 dials, got %d", len(hops))
	}

	// 2. strict_agent clips inherited ForwardX11 with diagnostic.
	if _, err := engStrict.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "web-x11",
		Command:    "echo ok",
	}); err != nil {
		t.Fatalf("strict_agent inherited ForwardX11 clip expected success, got %v", err)
	}
	if _, lastX11 := capDial.snapshot(); lastX11.IsSome() || !hasDiagContaining(diagSink.Records(), "DisallowForwardX11") {
		t.Fatalf("strict_agent inherited clip mismatch: lastX11=%v diags=%+v", lastX11, diagSink.Records())
	}

	// 3. MCPServer clips inherited ForwardX11 on both exec and batch_exec and strips hop transport flags.
	assertMCPServerClipsInheritedForwardX11(t, ctx, engStrict, capDial, diagSink)
}

func assertMCPServerClipsInheritedForwardX11(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	capDial *x11CaptureDialer,
	diagSink *sim.SimDiagnosticSink,
) {
	t.Helper()
	srv, err := eng.NewMCPServer(engine.MCPConfig{ServerName: "xops-x11-mcp", ServerVersion: "2.0.0"})
	if err != nil {
		t.Fatalf("NewMCPServer: %v", err)
	}
	defer func() { _ = srv.Close(ctx) }()
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("MCP Prepare: %v", err)
	}

	diagSink.Reset()
	capDial.reset()
	resExec, bodyExec := callEngineMCPTool(t, srv, 1, protocol.ToolNameTerminalExec, map[string]any{
		"action": "exec", "target": "web-x11", "command": "echo mcp-ok",
	})
	if resExec.IsError {
		t.Fatalf("MCP exec(web-x11) failed: %+v", bodyExec)
	}
	hopsExec, lastX11Exec := capDial.snapshot()
	if len(hopsExec) == 0 || hopsExec[0].Transport().ForwardX11() || hopsExec[0].Transport().ForwardX11Trusted() || lastX11Exec.IsSome() {
		t.Fatalf("MCP exec must strip ForwardX11 from plan and streams: hops=%+v lastX11=%v", hopsExec, lastX11Exec)
	}
	if !hasDiagContaining(diagSink.Records(), "ForwardX11") {
		t.Fatalf("MCP exec expected ForwardX11 clipped diagnostic: %+v", diagSink.Records())
	}

	diagSink.Reset()
	capDial.reset()
	resBatch, bodyBatch := callEngineMCPTool(t, srv, 2, protocol.ToolNameTerminalExec, map[string]any{
		"action": "batch_exec", "targets": []string{"web-x11"}, "command": "echo mcp-batch",
	})
	if resBatch.IsError {
		t.Fatalf("MCP batch_exec(web-x11) failed: %+v", bodyBatch)
	}
	hopsBatch, _ := capDial.snapshot()
	if len(hopsBatch) != 0 {
		t.Fatalf("MCP batch_exec must reuse the ForwardX11-stripped pooled hop from MCP exec (same HopDigest), got new dials=%+v", hopsBatch)
	}
	if !hasDiagContaining(diagSink.Records(), "ForwardX11") {
		t.Fatalf("MCP batch_exec expected ForwardX11 clipped diagnostic: %+v", diagSink.Records())
	}
}

func TestEngine_ForwardX11_TrustedApprovalGateAndExplicitVsInherited(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261232)
	auditClust := sim.NewSimAuditCluster()
	auditSink, _ := auditClust.NewSinkFromEntropy(rng.Fork())
	diagSink := sim.NewSimDiagnosticSink()
	capDial := &x11CaptureDialer{inner: sim.NewSimDialer(clk, rng.Fork())}

	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskDangerous
	var zeroID ports.LocalIdentityInfo
	rawDisp := ":7.1"
	wantHash := sha256.Sum256([]byte(rawDisp))
	wantDispHash := "sha256:" + hex.EncodeToString(wantHash[:])

	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:   engine.PolicyProfileStrictOperator,
			Guardrail: gCfg,
			AuditSink: auditSink,
		},
		Runtime: engine.RuntimeConfig{
			Clock:          clk,
			Entropy:        rng.Fork(),
			ScopedFS:       sim.NewSimScopedRootFS(clk),
			Env:            sim.NewSimEnvPort(map[string]string{"USER": "ops", "DISPLAY": rawDisp}, zeroID),
			DiagnosticSink: diagSink,
		},
		Storage: engine.StorageConfig{InventoryStore: buildX11EngineGraphStore(t)},
		Network: engine.NetworkConfig{
			HostTrust: sim.NewSimHostTrust(),
			Forwarder: sim.NewSimForwarder(),
			Dialer:    capDial,
		},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer closeEngineChecked(t, eng)

	// 1. Untrusted explicit -X runs without dangerous approval prompt and mirrors ForwardX11 into hop transport.
	if _, err := eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec:         "ops@10.88.2.10:22",
		Command:            "xclock",
		ForwardX11:         algebraic.Some(true),
		ForwardX11Trusted:  algebraic.Some(false),
		ForwardX11Timeout:  algebraic.Some(algebraic.FromStdDuration(15 * time.Minute)),
		ExplicitForwardX11: true,
	}); err != nil {
		t.Fatalf("untrusted X11 Exec failed: %v", err)
	}
	hops, gotU := capDial.snapshot()
	uSpec, okU := gotU.Get()
	if len(hops) == 0 || !hops[0].Transport().ForwardX11() || hops[0].Transport().ForwardX11Trusted() || !okU || uSpec.Trusted() {
		t.Fatalf("untrusted X11 mirroring/propagation mismatch: hops=%+v spec=%+v", hops, gotU)
	}

	// 2. Trusted -Y triggers RiskDangerous approval gate (denied blocks with 0 dials, approved succeeds).
	capDial.reset()
	denyAppr := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	denyAppr.SetDecision(ports.ApprovalDecisionDenied)
	if _, err := eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec:         "ops@10.88.2.10:22",
		Command:            "xclock",
		ForwardX11:         algebraic.Some(true),
		ForwardX11Trusted:  algebraic.Some(true),
		ExplicitForwardX11: true,
		Approver:           denyAppr,
	}); !errors.Is(err, engine.ErrApprovalRejected) {
		t.Fatalf("trusted X11 denied expected ErrApprovalRejected, got %v", err)
	}
	if hopsDeny, _ := capDial.snapshot(); len(hopsDeny) != 0 {
		t.Fatalf("trusted X11 denial must perform 0 dials, got %d", len(hopsDeny))
	}
	if denyAppr.PromptCount() != 1 || denyAppr.LastRequest().Envelope().Risk() != security.RiskDangerous {
		t.Fatalf("trusted X11 approval risk mismatch: prompts=%d risk=%v", denyAppr.PromptCount(), denyAppr.LastRequest().Envelope().Risk())
	}
	if p := denyAppr.LastRequest().Envelope().Binding().Parameters(); p["forward_x11"] != "trusted" || p["forward_x11_display"] != wantDispHash {
		t.Fatalf("trusted X11 approval binding params mismatch: %+v", p)
	}

	okAppr := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	okAppr.SetDecision(ports.ApprovalDecisionApproved)
	if _, err := eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec:         "ops@10.88.2.10:22",
		Command:            "xclock",
		ForwardX11:         algebraic.Some(true),
		ForwardX11Trusted:  algebraic.Some(true),
		ExplicitForwardX11: true,
		Approver:           okAppr,
	}); err != nil {
		t.Fatalf("trusted X11 approved failed: %v", err)
	}
	hopsTr, gotTr := capDial.snapshot()
	trSpec, okTr := gotTr.Get()
	if len(hopsTr) == 0 || !hopsTr[0].Transport().ForwardX11() || !hopsTr[0].Transport().ForwardX11Trusted() || !okTr || !trSpec.Trusted() {
		t.Fatalf("trusted X11 mirroring/propagation mismatch: hops=%+v spec=%+v", hopsTr, gotTr)
	}

	// 3. Explicit vs inherited missing $DISPLAY behavior.
	assertEngineMissingDisplayExplicitVsInherited(t, ctx)
}

func assertEngineMissingDisplayExplicitVsInherited(t *testing.T, ctx context.Context) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261233)
	auditClust := sim.NewSimAuditCluster()
	auditSink, _ := auditClust.NewSinkFromEntropy(rng.Fork())
	diagSink := sim.NewSimDiagnosticSink()
	capDial := &x11CaptureDialer{inner: sim.NewSimDialer(clk, rng.Fork())}
	var zeroID ports.LocalIdentityInfo

	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:   engine.PolicyProfileDirectOperator,
			Guardrail: engine.DefaultGuardrailConfig(),
			AuditSink: auditSink,
		},
		Runtime: engine.RuntimeConfig{
			Clock:          clk,
			Entropy:        rng.Fork(),
			ScopedFS:       sim.NewSimScopedRootFS(clk),
			Env:            sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroID),
			DiagnosticSink: diagSink,
		},
		Storage: engine.StorageConfig{InventoryStore: buildX11EngineGraphStore(t)},
		Network: engine.NetworkConfig{
			HostTrust: sim.NewSimHostTrust(),
			Forwarder: sim.NewSimForwarder(),
			Dialer:    capDial,
		},
	})
	if err != nil {
		t.Fatalf("engine.New(no-display): %v", err)
	}
	defer closeEngineChecked(t, eng)

	if _, err := eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec:         "web-x11",
		Command:            "xclock",
		ForwardX11:         algebraic.Some(true),
		ExplicitForwardX11: true,
	}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("explicit missing DISPLAY expected ErrInvalidRequest, got %v", err)
	}
	if _, err := eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "web-x11",
		Command:    "echo ok",
	}); err != nil {
		t.Fatalf("inherited missing DISPLAY expected success, got %v", err)
	}
	if _, lastX11 := capDial.snapshot(); lastX11.IsSome() || !hasDiagContaining(diagSink.Records(), "DISPLAY") {
		t.Fatalf("inherited missing DISPLAY expected diag+disabled: lastX11=%v diags=%+v", lastX11, diagSink.Records())
	}
}

type x11LoopbackSSHStub struct {
	hostSigner    ssh.Signer
	authorizedPub ssh.PublicKey
	dialCount     atomic.Int32

	mu               sync.Mutex
	seenX11FakeHexes []string
}

func newX11LoopbackSSHStub(t *testing.T, authorizedPub ssh.PublicKey) *x11LoopbackSSHStub {
	t.Helper()
	hostSigner, _ := generateEd25519TestSigner(t)
	return &x11LoopbackSSHStub{hostSigner: hostSigner, authorizedPub: authorizedPub}
}

func (s *x11LoopbackSSHStub) dialFunc() engine.DialContextFunc {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		s.dialCount.Add(1)
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		srvN, err := conc.NewNursery(context.Background())
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		done := make(chan struct{})
		if gErr := srvN.Go(func(context.Context) error {
			defer close(done)
			defer func() { _ = ln.Close() }()
			raw, aErr := ln.Accept()
			_ = ln.Close()
			if aErr != nil {
				return nil
			}
			s.serveConn(raw)
			return nil
		}); gErr != nil {
			_ = ln.Close()
			_ = srvN.Close()
			return nil, gErr
		}
		var nd net.Dialer
		cli, dErr := nd.DialContext(ctx, "tcp", ln.Addr().String())
		if dErr != nil {
			_ = ln.Close()
			<-done
			_ = srvN.Close()
			return nil, dErr
		}
		return &syncCloseNetConn{Conn: cli, done: done, nursery: srvN}, nil
	}
}

func (s *x11LoopbackSSHStub) serveConn(raw net.Conn) {
	defer func() { _ = raw.Close() }()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), s.authorizedPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized")
		},
	}
	cfg.AddHostKey(s.hostSigner)
	sConn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer func() { _ = sConn.Close() }()

	_ = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(context.Context) error { ssh.DiscardRequests(reqs); return nil })
		for newCh := range chans {
			ch := newCh
			_ = n.Go(func(context.Context) error {
				if ch.ChannelType() != "session" {
					_ = ch.Reject(ssh.UnknownChannelType, "unsupported")
					return nil
				}
				sessCh, sessReqs, aErr := ch.Accept()
				if aErr != nil {
					return nil
				}
				s.handleX11Session(sConn, sessCh, sessReqs)
				return nil
			})
		}
		return nil
	})
}

func (s *x11LoopbackSSHStub) handleX11Session(sConn *ssh.ServerConn, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	var fakeCookie []byte
	var authProto string
	for req := range reqs {
		switch req.Type {
		case "x11-req":
			var p struct {
				SingleConnection bool
				AuthProtocol     string
				AuthCookie       string
				ScreenNumber     uint32
			}
			if ssh.Unmarshal(req.Payload, &p) != nil {
				replyReq(req, false)
				continue
			}
			raw, dErr := hex.DecodeString(p.AuthCookie)
			if dErr != nil {
				replyReq(req, false)
				continue
			}
			authProto = p.AuthProtocol
			fakeCookie = raw
			s.mu.Lock()
			s.seenX11FakeHexes = append(s.seenX11FakeHexes, p.AuthCookie)
			s.mu.Unlock()
			replyReq(req, true)
		case "env":
			replyReq(req, true)
		case "exec":
			replyReq(req, true)
			out := s.exerciseInboundX11Channel(sConn, authProto, fakeCookie)
			_, _ = io.WriteString(ch, out)
			sendChannelExitStatus(ch, 0)
			return
		default:
			replyReq(req, false)
		}
	}
}

func (s *x11LoopbackSSHStub) exerciseInboundX11Channel(sConn *ssh.ServerConn, proto string, fakeCookie []byte) string {
	if len(fakeCookie) == 0 {
		return "no-x11\n"
	}
	extra := ssh.Marshal(struct {
		OriginAddr string
		OriginPort uint32
	}{OriginAddr: "127.0.0.1", OriginPort: 50000})
	xch, xreqs, err := sConn.OpenChannel("x11", extra)
	if err != nil {
		return "x11-open-err:" + err.Error() + "\n"
	}
	var out string
	_ = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(context.Context) error { ssh.DiscardRequests(xreqs); return nil })
		defer func() { _ = xch.Close() }()
		setup := buildEngineX11Setup('l', 11, 0, proto, fakeCookie)
		if _, wErr := xch.Write(append(setup, []byte("ping-x11")...)); wErr != nil {
			out = "x11-write-err\n"
			return nil
		}
		reply := make([]byte, 8)
		if _, rErr := io.ReadFull(xch, reply); rErr != nil {
			out = "x11-read-err\n"
			return nil
		}
		out = "x11-ok:" + string(reply) + "\n"
		return nil
	})
	return out
}

func buildEngineX11Setup(byteOrder byte, major, minor uint16, authName string, authData []byte) []byte {
	var bo binary.ByteOrder = binary.BigEndian
	if byteOrder == 'l' {
		bo = binary.LittleEndian
	}
	namePad := (4 - (len(authName) % 4)) % 4
	dataPad := (4 - (len(authData) % 4)) % 4
	buf := make([]byte, 12+len(authName)+namePad+len(authData)+dataPad)
	buf[0] = byteOrder
	bo.PutUint16(buf[2:4], major)
	bo.PutUint16(buf[4:6], minor)
	bo.PutUint16(buf[6:8], uint16(len(authName)))
	bo.PutUint16(buf[8:10], uint16(len(authData)))
	copy(buf[12:], authName)
	copy(buf[12+len(authName)+namePad:], authData)
	return buf
}

func TestDST_Engine_ForwardX11_CookieSwapMuxCompatAndAutoFallback(t *testing.T) {
	defer goleak.VerifyNone(t)
	seeds := resolveEngineDSTSeeds(t, 202621000)
	// Keep seed fan-out bounded for loopback socket tests while honoring deterministic seed replay.
	if len(seeds) > 2 {
		seeds = seeds[:2]
	}
	for _, seed := range seeds {
		t.Run(fmt.Sprintf("seed_%d", seed), func(t *testing.T) {
			runSingleX11EngineDSTSeed(t, seed)
		})
	}
}

func runSingleX11EngineDSTSeed(t *testing.T, seed uint64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	rig := newLoopbackRigBase(t, false)
	rig.rng = sim.NewSeededRand(seed)
	cliPub, keyPath := writeTestKeyInRoot(t, rig.rootFS, rig.sshDir, fmt.Sprintf("id_x11_%d", seed))
	srv := newX11LoopbackSSHStub(t, cliPub)

	realCookie := []byte{0xde, 0xad, 0xbe, 0xef, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0}
	x11Port := sim.NewSimX11Forward(rig.rng.Fork())
	x11Port.SetRealCookie(realCookie)

	displayNursery, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = displayNursery.Close() }()

	var seenMu sync.Mutex
	var seenCookies [][]byte
	x11Port.SetDialHandler(func(context.Context, ports.X11ForwardSpec) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = displayNursery.Go(func(context.Context) error {
			defer func() { _ = c2.Close() }()
			pkt, rErr := chanconn.ReadX11ConnectionSetup(c2)
			if rErr != nil {
				return nil
			}
			seenMu.Lock()
			seenCookies = append(seenCookies, slices.Clone(pkt.AuthData))
			seenMu.Unlock()
			payload := make([]byte, 8)
			if _, pErr := io.ReadFull(c2, payload); pErr == nil {
				_, _ = c2.Write(payload)
			}
			return nil
		})
		return c1, nil
	})

	localID, _ := rig.env.LookupLocalIdentity()
	mkEngine := func(envVals map[string]string) *engine.Engine {
		var emptyGraph inventory.Graph
		invStore, _ := sim.NewSimInventoryStore(emptyGraph)
		e, nErr := engine.New(engine.Config{
			Security: engine.SecurityConfig{
				Profile:   engine.PolicyProfileDirectOperator,
				Guardrail: engine.DefaultGuardrailConfig(),
				AuditSink: rig.auditSink,
			},
			Runtime: engine.RuntimeConfig{
				Clock:          rig.clk,
				Entropy:        rig.rng.Fork(),
				ScopedFS:       rig.rootFS,
				OperatorReadFS: rig.readFS,
				Env:            sim.NewSimEnvPort(envVals, localID),
			},
			Storage: engine.StorageConfig{InventoryStore: invStore},
			Network: engine.NetworkConfig{
				KnownHostsDir: algebraic.Some(rig.sshDir),
				X11Forward:    x11Port,
				DialContext:   srv.dialFunc(),
			},
		})
		if nErr != nil {
			t.Fatalf("engine.New: %v", nErr)
		}
		return e
	}

	sockRaw := filepath.Join(shortEngineMuxDir(t), "x11.sock")
	cpSpec, err := option.ParseControlPath(sockRaw)
	if err != nil {
		t.Fatalf("ParseControlPath: %v", err)
	}
	baseCLI := option.UnsetOptionLayer().
		WithIdentityFiles(mustIdentityPathList(t, keyPath)).
		WithIdentitiesOnly(true).
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingAcceptNew)

	// 1. Start headless ControlMaster WITHOUT $DISPLAY, with untrusted X11 ceiling.
	masterEng := mkEngine(map[string]string{"USER": "deploy"})
	defer closeEngineChecked(t, masterEng)
	masterCLI := baseCLI.
		WithControlPolicy(option.UnsetControlPolicy().WithPath(cpSpec).WithMaster(option.ControlMasterYes)).
		WithForwardX11(true).WithForwardX11Trusted(false)
	cmInfo, err := masterEng.Session().StartControlMaster(ctx, engine.ControlMasterRequest{
		RemoteCall:         engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "deploy@127.0.0.1:22111", CLIOptions: masterCLI}},
		ExplicitForwardX11: true,
	})
	if err != nil {
		t.Fatalf("StartControlMaster(headless untrusted X11): %v", err)
	}
	cmHandle, _ := cmInfo.Handle().Get()
	defer func() { _ = masterEng.Session().StopControlMaster(context.Background(), cmHandle) }()

	clientEng := mkEngine(map[string]string{"USER": "deploy", "DISPLAY": ":0"})
	defer closeEngineChecked(t, clientEng)

	// 2. Compatible untrusted passenger (-X) reuses Master (0 extra SSH dials) and swaps fake -> real cookie.
	dialsBefore := srv.dialCount.Load()
	var untrustedOut bytes.Buffer
	autoCLI := baseCLI.WithControlPolicy(option.UnsetControlPolicy().WithPath(cpSpec).WithMaster(option.ControlMasterAuto))
	if _, err := clientEng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec:         "deploy@127.0.0.1:22111",
		CLIOptions:         autoCLI,
		Command:            "xclock",
		ForwardX11:         algebraic.Some(true),
		ForwardX11Trusted:  algebraic.Some(false),
		ExplicitForwardX11: true,
		Stdout:             &untrustedOut,
	}); err != nil {
		t.Fatalf("compatible untrusted X11 over mux failed: %v", err)
	}
	if srv.dialCount.Load() != dialsBefore || untrustedOut.String() != "x11-ok:ping-x11\n" {
		t.Fatalf("mux untrusted X11 mismatch: dials=%d->%d out=%q", dialsBefore, srv.dialCount.Load(), untrustedOut.String())
	}

	// 3. Incompatible trusted passenger (-Y) with ControlMaster=auto falls back to direct SSH dial!
	var trustedOut bytes.Buffer
	if _, err := clientEng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec:         "deploy@127.0.0.1:22111",
		CLIOptions:         autoCLI,
		Command:            "xclock",
		ForwardX11:         algebraic.Some(true),
		ForwardX11Trusted:  algebraic.Some(true),
		ExplicitForwardX11: true,
		Stdout:             &trustedOut,
	}); err != nil {
		t.Fatalf("incompatible trusted X11 ControlMaster=auto fallback failed: %v", err)
	}
	if srv.dialCount.Load() != dialsBefore+1 || trustedOut.String() != "x11-ok:ping-x11\n" {
		t.Fatalf("auto fallback expected +1 direct SSH dial and x11-ok, dials=%d->%d out=%q", dialsBefore, srv.dialCount.Load(), trustedOut.String())
	}

	// 4. Incompatible trusted passenger (-Y) with ControlMaster=no fails closed with 0 extra dials!
	dialsBeforeNo := srv.dialCount.Load()
	noCLI := baseCLI.WithControlPolicy(option.UnsetControlPolicy().WithPath(cpSpec).WithMaster(option.ControlMasterNo))
	if _, err := clientEng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec:         "deploy@127.0.0.1:22111",
		CLIOptions:         noCLI,
		Command:            "xclock",
		ForwardX11:         algebraic.Some(true),
		ForwardX11Trusted:  algebraic.Some(true),
		ExplicitForwardX11: true,
	}); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("incompatible trusted X11 ControlMaster=no expected ErrPermissionDenied, got %v", err)
	}
	if srv.dialCount.Load() != dialsBeforeNo {
		t.Fatalf("ControlMaster=no mismatch must do 0 direct dials: %d->%d", dialsBeforeNo, srv.dialCount.Load())
	}

	// 5. Verify cookie spoofing: remote SSH server NEVER saw realCookie, local X display ALWAYS saw realCookie!
	seenMu.Lock()
	gotCookies := slices.Clone(seenCookies)
	seenMu.Unlock()
	assertX11CookieSwapAndZeroLeaks(t, srv, x11Port, realCookie, gotCookies)
}

func assertX11CookieSwapAndZeroLeaks(
	t *testing.T,
	srv *x11LoopbackSSHStub,
	x11Port *sim.SimX11Forward,
	realCookie []byte,
	gotCookies [][]byte,
) {
	t.Helper()
	realHex := hex.EncodeToString(realCookie)
	srv.mu.Lock()
	fakes := slices.Clone(srv.seenX11FakeHexes)
	srv.mu.Unlock()
	if len(fakes) < 2 {
		t.Fatalf("expected >=2 x11-req calls, got %d", len(fakes))
	}
	for _, fh := range fakes {
		if fh == realHex {
			t.Fatalf("real X11 cookie leaked to remote SSH server: %s", fh)
		}
	}
	if len(gotCookies) < 2 {
		t.Fatalf("expected >=2 local X11 display connections, got %d", len(gotCookies))
	}
	for i, c := range gotCookies {
		if !bytes.Equal(c, realCookie) {
			t.Fatalf("local display conn[%d] cookie mismatch: got=%x want=%x", i, c, realCookie)
		}
	}
	if x11Port.ActiveBindings() != 0 {
		t.Fatalf("expected 0 leaked X11 bindings after sessions close, got %d", x11Port.ActiveBindings())
	}
}
