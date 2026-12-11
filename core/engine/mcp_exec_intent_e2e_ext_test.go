package engine_test

import (
	"context"
	"io"
	"strings"
	"sync"
	"testing"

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
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type recordingExecDialer struct {
	mu       sync.Mutex
	rendered map[string]string
	inner    *sim.SimDialer
	remoteFS *sim.SimRemoteFS
}

func (d *recordingExecDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	base, err := d.inner.DialHop(ctx, hop, dig, parent)
	if err != nil {
		return nil, err
	}
	return &recordingExecConn{TransportConn: base, d: d, nodeID: hop.NodeID()}, nil
}

type recordingExecConn struct {
	ports.TransportConn
	d      *recordingExecDialer
	nodeID string
}

type noCloseRemoteFS struct{ ports.RemoteFSPort }

func (noCloseRemoteFS) Close() error { return nil }

func (c *recordingExecConn) OpenRemoteFS(context.Context) (ports.RemoteFSPort, error) {
	return noCloseRemoteFS{RemoteFSPort: c.d.remoteFS}, nil
}
func (c *recordingExecConn) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	sess, err := c.TransportConn.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	return &recordingExecSession{RemoteSession: sess, d: c.d, nodeID: c.nodeID}, nil
}

type recordingExecSession struct {
	ports.RemoteSession
	d      *recordingExecDialer
	nodeID string
}

func (s *recordingExecSession) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	rendered, err := cmd.RenderCommand()
	if err != nil {
		return err
	}
	s.d.mu.Lock()
	s.d.rendered[s.nodeID] = rendered
	s.d.mu.Unlock()
	if streams.Stdout != nil {
		_, _ = io.WriteString(streams.Stdout, rendered)
	}
	return s.RemoteSession.Start(ctx, cmd, streams)
}

func TestMCP_ExecIntentHeterogeneousAndBatchPrivilegeIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(202612041)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	defer func() { _ = auditSink.Close() }()

	scopedFS := sim.NewSimScopedRootFS(clk)
	remoteFS := sim.NewSimRemoteFS(clk)
	tmpDir, _ := pathalg.ParseRemotePath("/tmp")
	_ = remoteFS.MkdirAll(ctx, tmpDir, 0o755)
	dialer := &recordingExecDialer{
		rendered: make(map[string]string),
		inner:    sim.NewSimDialer(clk, rng.Fork()),
		remoteFS: remoteFS,
	}

	graph := buildHeterogeneousMCPGraph(t)
	invStore, err := sim.NewSimInventoryStore(graph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskDangerous
	var zeroLocalID ports.LocalIdentityInfo
	posixProbeRes, _ := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectPOSIX, Interpreter: execution.InterpreterSH, OSFamily: "linux", ProbeStage: 1,
	})
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileStrictAgent,
			Guardrail:  gCfg,
			AuditSink:  auditSink,
			Reconciler: auditClust,
		},
		Runtime: engine.RuntimeConfig{
			Clock:    clk,
			Entropy:  rng.Fork(),
			ScopedFS: scopedFS,
			Env:      sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
		},
		Network: engine.NetworkConfig{
			HostTrust:           sim.NewSimHostTrust(),
			PrivilegeEscalation: sim.NewSimPrivilegeEscalator(),
			ShellProbe:          sim.NewSimShellProbe(posixProbeRes),
			Dialer:              dialer,
		},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer func() { _ = eng.Close(ctx) }()

	srv, err := eng.NewMCPServer(engine.MCPConfig{AllowOptionalReconciler: true})
	if err != nil {
		t.Fatalf("NewMCPServer: %v", err)
	}
	defer func() { _ = srv.Close(ctx) }()
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("srv.Prepare: %v", err)
	}

	resU, bodyU := callEngineMCPTool(t, srv, 801, protocol.ToolNameTerminalExec, map[string]any{
		"action": "exec", "target": "ubuntu", "command": "pwd", "work_dir": "/tmp", "env": map[string]string{"FOO": "bar"},
	})
	if resU.IsError {
		t.Fatalf("ubuntu exec(work_dir+env) 失败: res=%+v body=%+v", resU, bodyU)
	}
	resW, bodyW := callEngineMCPTool(t, srv, 802, protocol.ToolNameTerminalExec, map[string]any{
		"action": "exec", "target": "win", "command": "cd", "work_dir": "/tmp", "env": map[string]string{"FOO": "bar"},
	})
	if resW.IsError {
		t.Fatalf("win exec(work_dir+env) 失败: res=%+v body=%+v", resW, bodyW)
	}
	dialer.mu.Lock()
	gotU, gotW := dialer.rendered["ubuntu"], dialer.rendered["win"]
	dialer.mu.Unlock()
	if !strings.Contains(gotU, "cd -- '/tmp'") || !strings.Contains(gotU, "export FOO='bar'") {
		t.Fatalf("ubuntu 渲染失配: %q", gotU)
	}
	if !strings.Contains(gotW, "(cd /d /tmp || exit 1)") || !strings.Contains(gotW, `(set "FOO=bar" || exit 1)`) {
		t.Fatalf("win 渲染失配: %q", gotW)
	}

	resB, bodyB := callEngineMCPTool(t, srv, 803, protocol.ToolNameTerminalExec, map[string]any{
		"action": "batch_exec", "targets": []string{"ubuntu", "win"}, "command": "echo ok",
		"work_dir": "/tmp", "env": map[string]string{"BATCH": "yes"},
	})
	if resB.IsError {
		t.Fatalf("异构 batch_exec(无 privilege_method) 失败: res=%+v body=%+v", resB, bodyB)
	}
	if okCnt, _ := bodyB["succeeded_count"].(float64); int(okCnt) != 2 {
		t.Fatalf("异构 batch_exec 期望 succeeded_count=2，实际 body=%+v", bodyB)
	}
	dialer.mu.Lock()
	gotBU, gotBW := dialer.rendered["ubuntu"], dialer.rendered["win"]
	dialer.mu.Unlock()
	if !strings.Contains(gotBU, "export BATCH='yes'") || !strings.Contains(gotBW, `(set "BATCH=yes" || exit 1)`) {
		t.Fatalf("异构 batch_exec 方言渲染失配: ubuntu=%q win=%q", gotBU, gotBW)
	}

	assertMCPExecPrivServerAndStrictWorkDir(t, ctx, eng, srv)
}

func assertMCPExecPrivServerAndStrictWorkDir(t *testing.T, ctx context.Context, eng *engine.Engine, srv *engine.MCPServer) {
	t.Helper()
	approver := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	approver.SetDecision(ports.ApprovalDecisionApproved)
	workTmp, _ := pathalg.ParseRemotePath("/tmp")
	cmdIntent, err := execution.NewCommandIntent(execution.CommandIntentSpec{
		Kind: execution.PlanKindCommand, Command: "pwd",
		WorkDir: algebraic.Some(workTmp), Env: map[string]string{"PRIV_ENV": "ok"},
	})
	if err != nil {
		t.Fatalf("NewCommandIntent: %v", err)
	}
	out, err := eng.Session().ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{TargetSpec: "srv-node"},
			CallOptions: engine.CallOptions{Approver: approver},
		},
		CommandIntent: algebraic.Some(cmdIntent),
	})
	if err != nil || out.Kind() != execution.OutcomeKindCompleted {
		t.Fatalf("srv-node ExecPrivileged(server+work_dir+env) 期望执行成功，实际 out=%#v err=%v", out, err)
	}

	privRes, privBody := callEngineMCPTool(t, srv, 810, protocol.ToolNameTerminalExec, map[string]any{
		"action": "exec_privileged", "target": "srv-node", "command": "pwd",
		"work_dir": "/tmp", "env": map[string]string{"PRIV_ENV": "ok"},
	})
	if !privRes.IsError || privBody["code"] != "elicitation_unsupported" || privBody["approval_challenge"] != nil {
		t.Fatalf("StrictAgent 下 MCP exec_privileged 期望 elicitation_unsupported，实际 res=%+v body=%+v", privRes, privBody)
	}

	etcRes, etcBody := callEngineMCPTool(t, srv, 820, protocol.ToolNameTerminalExec, map[string]any{
		"action": "exec", "target": "ubuntu", "command": "ls", "work_dir": "/etc",
	})
	if !etcRes.IsError || etcBody["code"] != "elicitation_unsupported" || etcBody["approval_challenge"] != nil {
		t.Fatalf("StrictAgent 下 MCP exec work_dir=/etc 期望 elicitation_unsupported，实际 res=%+v body=%+v", etcRes, etcBody)
	}
}

func buildHeterogeneousMCPGraph(t *testing.T) inventory.Graph {
	t.Helper()
	hU, _ := inventory.ParseHostID("h-ubuntu")
	epU, _ := netaddr.ParseEndpoint("10.51.0.1:22")
	hostU, _ := inventory.NewHost(inventory.HostSpec{ID: hU, Endpoint: epU})

	hW, _ := inventory.ParseHostID("h-win")
	epW, _ := netaddr.ParseEndpoint("10.51.0.2:22")
	hostW, _ := inventory.NewHost(inventory.HostSpec{ID: hW, Endpoint: epW})

	iID, _ := inventory.ParseIdentityID("id-ops")
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iID, User: user, Auth: auth})

	posixProf, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectPOSIX), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit,
	})
	cmdProf, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectCmd), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit,
	})
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	autoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto})

	nUID, _ := inventory.ParseNodeID("ubuntu")
	nUbuntu, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nUID, HostRef: hU, IdentityRef: algebraic.Some(iID), Execution: algebraic.Some(posixProf),
		Privilege: algebraic.Some(sudoPol), Origin: inventory.NewOriginManaged(),
	})
	nWID, _ := inventory.ParseNodeID("win")
	nWin, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nWID, HostRef: hW, IdentityRef: algebraic.Some(iID), Execution: algebraic.Some(cmdProf),
		Privilege: algebraic.Some(autoPol), Origin: inventory.NewOriginManaged(),
	})
	nSrvID, _ := inventory.ParseNodeID("srv-node")
	nSrv, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nSrvID, HostRef: hU, IdentityRef: algebraic.Some(iID),
		Execution: algebraic.Some(execution.DefaultServerLaunchProfile()),
		Privilege: algebraic.Some(sudoPol), Origin: inventory.NewOriginManaged(),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hostU, hostW}, Identities: []inventory.Identity{ident},
		Nodes: []inventory.Node{nUbuntu, nWin, nSrv},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}
