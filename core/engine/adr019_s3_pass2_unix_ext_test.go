//go:build unix

package engine_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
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
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/engine/internal/assembly"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/nativemux"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestEngine_S3Q1_ConcurrentPerMasterServeOptionsAndMCPIsolation 端到端验证 ADR-019 v2.2 S3-Q1：
//  1. 单个 Engine（故意设置 GlobalOptions ForwardAgent=yes + ForwardAllowGatewayPorts=true + ForwardReplaceStaleUnix=true）
//     同时运行两个真实 sshnet/mux ControlMaster：
//     - Master A（-a / ForwardAgent=no，单跳 user=alice，ControlPersist=30s，GatewayPorts=no）：HELLO 通告 disabled，拒绝原生 -A；
//     - Master B（ForwardAgent=/run/master-b.sock，双跳 ProxyJump user=bob，ControlPersist=yes，GatewayPorts=yes）：HELLO 通告绑定 /run/master-b.sock；
//     二者 -O conninfo 各自精确汇报独立 User / HopCount / Persist，互不污染；
//  2. 同一 Engine 派生的 MCPServer 经 start_mux 启动 Master C：即使 Engine 全局开启 ForwardAgent=yes 与 ReplaceStaleUnix=true，
//     Master C 强制 DisallowForwardAgent（HELLO disabled）、DisallowNativeMux（入站原生会话返 MUX_S_PERMISSION_DENIED）
//     且强制 StreamLocalBindUnlink=false（ForwardBindOptions 隔离）。
func TestEngine_S3Q1_ConcurrentPerMasterServeOptionsAndMCPIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	dir, err := os.MkdirTemp("", "xsq1-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261220)
	auditClust := sim.NewSimAuditCluster()
	auditSink, _ := auditClust.NewSinkFromEntropy(rng.Fork())
	var emptyGraph inventory.Graph
	invStore, _ := sim.NewSimInventoryStore(emptyGraph)
	fwd := sim.NewSimForwarder()
	simDialer := sim.NewSimDialer(clk, rng.Fork())
	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskDangerous
	gCfg.NoElicitFallback = engine.NoElicitFallbackChallenge
	var zeroID ports.LocalIdentityInfo

	eng, err := engine.New(engine.Config{
		Profile:                  engine.PolicyProfileDirectOperator,
		Guardrail:                gCfg,
		Clock:                    clk,
		Entropy:                  rng.Fork(),
		AuditSink:                auditSink,
		Reconciler:               auditClust,
		ScopedFS:                 sim.NewSimScopedRootFS(clk),
		HostTrust:                sim.NewSimHostTrust(),
		Env:                      sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroID),
		InventoryStore:           invStore,
		Forwarder:                fwd,
		Dialer:                   simDialer,
		GlobalOptions:            option.UnsetOptionLayer().WithForwardAgent(true), // 故意开启全局 ForwardAgent，验证不再静态烘焙
		ForwardAllowGatewayPorts: true,
		ForwardReplaceStaleUnix:  true,
		// MuxSocket 故意留空，装配真实 sshnet/mux.NewMuxSocket 检验 ServeWithOptions。
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer closeEngineChecked(t, eng)

	// 启动 Master A（ForwardAgent=no，单跳 user=alice，Persist=30s，bindOpts=GatewayPortsNo+Unlink=false）。
	sockA := filepath.Join(dir, "master-a.sock")
	cpA, _ := option.ParseControlPath(sockA)
	persA, _ := option.ParseControlPersist("30s")
	bindA, _ := engine.NewForwardBindOptions(engine.ForwardBindOptionsSpec{
		GatewayPorts: option.GatewayPortsNo, StreamLocalBindUnlink: algebraic.Some(false),
	})
	infoA, err := eng.StartControlMaster(ctx, engine.ControlMasterRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{
				TargetSpec: "alice@10.80.0.1:22",
				CLIOptions: option.UnsetOptionLayer().
					WithForwardAgentSpec(option.DisabledForwardAgent()).
					WithControlPolicy(option.UnsetControlPolicy().WithMaster(option.ControlMasterYes).WithPath(cpA).WithPersist(persA)),
			},
		},
		ForwardBindOptions: algebraic.Some(bindA),
	})
	if err != nil {
		t.Fatalf("StartControlMaster(A): %v", err)
	}
	defer stopMasterClean(ctx, eng, infoA)

	// 启动 Master B（ForwardAgent=/run/master-b.sock，双跳 ProxyJump user=bob，Persist=yes，bindOpts=GatewayPortsYes+Unlink=true）。
	sockB := filepath.Join(dir, "master-b.sock")
	cpB, _ := option.ParseControlPath(sockB)
	persB, _ := option.ParseControlPersist("yes")
	faB, _ := option.ParseForwardAgent("/run/master-b.sock")
	jumpB, _ := option.ParseProxyJump("jump@10.80.0.254:22")
	bindB, _ := engine.NewForwardBindOptions(engine.ForwardBindOptionsSpec{
		GatewayPorts: option.GatewayPortsYes, StreamLocalBindUnlink: algebraic.Some(true),
	})
	infoB, err := eng.StartControlMaster(ctx, engine.ControlMasterRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{
				TargetSpec: "bob@10.80.0.2:22",
				CLIOptions: option.UnsetOptionLayer().
					WithProxyRoute(jumpB).
					WithForwardAgentSpec(faB).
					WithControlPolicy(option.UnsetControlPolicy().WithMaster(option.ControlMasterYes).WithPath(cpB).WithPersist(persB)),
			},
		},
		ForwardBindOptions: algebraic.Some(bindB),
	})
	if err != nil {
		t.Fatalf("StartControlMaster(B): %v", err)
	}
	defer stopMasterClean(ctx, eng, infoB)

	// 1. 验证 HELLO 通告各自独立的 ForwardAgent 策略（A=disabled，B=bound:/run/master-b.sock）。
	assertMasterHelloForwardAgent(t, ctx, infoA.SocketPath(), "disabled")
	assertMasterHelloForwardAgent(t, ctx, infoB.SocketPath(), "bound:/run/master-b.sock")

	// 2-3. 验证 -O conninfo 与单实例 ForwardBindOptions 独立生效。
	assertConcurrentMasterConnInfoAndBindOpts(t, ctx, eng, fwd, infoA, bindA, infoB, bindB)

	// 4. 验证同一 Engine 上 MCPServer 启动的 Master C 强制 DisallowForwardAgent + DisallowNativeMux + StreamLocalBindUnlink=false！
	assertMCPMasterForcedIsolation(t, ctx, eng, fwd, dir)
}

func assertConcurrentMasterConnInfoAndBindOpts(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	fwd *sim.SimForwarder,
	infoA engine.ControlMasterInfo, bindA engine.ForwardBindOptions,
	infoB engine.ControlMasterInfo, bindB engine.ForwardBindOptions,
) {
	t.Helper()
	ciA, err := eng.QueryMuxConnInfo(ctx, engine.MuxControlRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "alice@10.80.0.1:22"}},
		SocketPath: algebraic.Some(infoA.SocketPath()),
	})
	uA, okUA := ciA.User().Get()
	if err != nil || ciA.HopCount() != 1 || !okUA || uA.String() != "alice" || ciA.Persist().String() != "30s" {
		t.Fatalf("Master A conninfo 失配: info=%+v err=%v", ciA, err)
	}
	ciB, err := eng.QueryMuxConnInfo(ctx, engine.MuxControlRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "bob@10.80.0.2:22"}},
		SocketPath: algebraic.Some(infoB.SocketPath()),
	})
	uB, okUB := ciB.User().Get()
	if err != nil || ciB.HopCount() != 2 || !okUB || uB.String() != "bob" || ciB.Persist().String() != "yes" {
		t.Fatalf("Master B conninfo 失配: info=%+v err=%v", ciB, err)
	}
	fA, _ := engine.NewForwardSpec(engine.ForwardLocal, "127.0.0.1:18101", "10.0.0.5:80")
	if _, err := eng.ControlMux(ctx, engine.MuxControlRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "alice@10.80.0.1:22"}},
		SocketPath: algebraic.Some(infoA.SocketPath()), Action: engine.MuxActionForward, Forward: algebraic.Some(fA),
	}); err != nil {
		t.Fatalf("ControlMux(A forward): %v", err)
	}
	if !fwd.LastBindOptions().Equal(bindA) {
		t.Fatalf("Master A ForwardBindOptions 失配: got=%+v want=%+v", fwd.LastBindOptions(), bindA)
	}
	fB, _ := engine.NewForwardSpec(engine.ForwardLocal, "127.0.0.1:18102", "10.0.0.6:80")
	if _, err := eng.ControlMux(ctx, engine.MuxControlRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "bob@10.80.0.2:22"}},
		SocketPath: algebraic.Some(infoB.SocketPath()), Action: engine.MuxActionForward, Forward: algebraic.Some(fB),
	}); err != nil {
		t.Fatalf("ControlMux(B forward): %v", err)
	}
	if !fwd.LastBindOptions().Equal(bindB) {
		t.Fatalf("Master B ForwardBindOptions 失配: got=%+v want=%+v", fwd.LastBindOptions(), bindB)
	}
}

func assertMCPMasterForcedIsolation(t *testing.T, ctx context.Context, eng *engine.Engine, fwd *sim.SimForwarder, dir string) {
	t.Helper()
	srv, err := eng.NewMCPServer(engine.MCPConfig{})
	if err != nil {
		t.Fatalf("NewMCPServer: %v", err)
	}
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	sockC := filepath.Join(dir, "master-mcp.sock")
	resC, bodyC := callEngineMCPTool(t, srv, 1, protocol.ToolNameTunnel, map[string]any{
		"action": "start_mux", "target": "ops@10.80.0.3:22",
		"socket_path": sockC, "control_master": "yes", "control_persist": "yes",
	})
	if resC.IsError {
		t.Fatalf("MCP start_mux 失败: %+v", bodyC)
	}
	mcpSockPath, _ := pathalg.ParseLocalSourcePath(sockC)
	assertMasterHelloForwardAgent(t, ctx, mcpSockPath, "disabled")
	if err := expectEngineNativeDenied(ctx, mcpSockPath, nativemux.CNewSession, nativemux.EncodeNewSession(nativemux.NewSessionWire{ReqID: 1, Cmd: "echo hi"})); err != nil {
		t.Fatalf("MCP Master 必须拒绝入站原生会话: %v", err)
	}
	fC, _ := engine.NewForwardSpec(engine.ForwardLocal, "127.0.0.1:18103", "10.0.0.7:80")
	if _, err := eng.ControlMux(ctx, engine.MuxControlRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "ops@10.80.0.3:22"}},
		SocketPath: algebraic.Some(mcpSockPath), Action: engine.MuxActionForward, Forward: algebraic.Some(fC),
	}); err != nil {
		t.Fatalf("ControlMux(MCP Master forward): %v", err)
	}
	gotMCPBind := fwd.LastBindOptions()
	if unlink, ok := gotMCPBind.StreamLocalBindUnlink().Get(); !ok || unlink || gotMCPBind.GatewayPorts() != option.GatewayPortsNo {
		t.Fatalf("MCP Master 必须强制 GatewayPortsNo + StreamLocalBindUnlink=Some(false)，实际=%+v", gotMCPBind)
	}
	_, _ = callEngineMCPTool(t, srv, 2, protocol.ToolNameTunnel, map[string]any{
		"action": "stop_mux", "handle_token": fmt.Sprint(bodyC["handle_token"]),
	})
}

func assertMasterHelloForwardAgent(t *testing.T, ctx context.Context, sockPath pathalg.LocalSourcePath, want string) {
	t.Helper()
	cp, err := osfs.ControlSocketPathFromSource(sockPath)
	if err != nil {
		t.Fatalf("ControlSocketPathFromSource: %v", err)
	}
	conn, _, err := osfs.DialUnixVerified(ctx, cp)
	if err != nil {
		t.Fatalf("DialUnixVerified(%s): %v", sockPath, err)
	}
	defer func() { _ = conn.Close() }()
	exts, err := muxstream.ExchangeClientHello(conn)
	if err != nil {
		t.Fatalf("ExchangeClientHello(%s): %v", sockPath, err)
	}
	if got := exts[muxstream.ExtXOpsForwardAgent]; got != want {
		t.Fatalf("ControlMaster %s HELLO ForwardAgent 扩展失配: got=%q want=%q (exts=%v)", sockPath, got, want, exts)
	}
}

func stopMasterClean(ctx context.Context, eng *engine.Engine, info engine.ControlMasterInfo) {
	if h, ok := info.Handle().Get(); ok && h.IsValid() {
		_ = eng.StopControlMaster(ctx, h)
	}
	if done := info.Done(); done != nil {
		<-done
	}
}

// TestEngine_S3Q3_NativeMuxNodeOverrideDenyAndStdioFinalizedTiming 端到端验证 S3-Q3 两项细粒度红线：
//  1. DirectOperator 下 NodeOverrides("prod-*", RiskSafe, DecisionKindDeny) 经真实 NativeMuxAuthHub +
//     ServeWithOptions(NodeID="prod-db") 拦截入站原生 NEW_SESSION 与 NEW_STDIO_FWD，回复 MUX_S_PERMISSION_DENIED
//     并落盘携带 NodeID="prod-db" 与 Endpoint 的 AuditPhaseDenied；
//  2. 入站原生 NEW_STDIO_FWD 的 AuditPhaseFinalized 严格在 stdio 转发退出后落盘，绝不提前于在途转发。
func TestEngine_S3Q3_NativeMuxNodeOverrideDenyAndStdioFinalizedTiming(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	t.Run("NodeOverrideDenyBlocksSessionAndStdio", func(t *testing.T) {
		assertNativeMuxNodeOverrideDenyRealMaster(t, ctx)
	})
	t.Run("StdioAuditFinalizedStrictlyAfterExit", func(t *testing.T) {
		assertNativeStdioAuditFinalizedAfterExit(t, ctx)
	})
}

func assertNativeMuxNodeOverrideDenyRealMaster(t *testing.T, ctx context.Context) {
	t.Helper()
	sockPath, auditClust, m, up, serveOpts, cleanup := newProdDenyNativeMuxFixture(t, ctx)
	defer cleanup()

	srvCtx, stopSrv := context.WithCancel(ctx)
	defer stopSrv()
	ready := make(chan struct{})
	if err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(_ context.Context) error {
			return m.WithListener(srvCtx, sockPath, func(ln net.Listener) error {
				close(ready)
				_ = m.ServeWithOptions(srvCtx, ln, up, nil, serveOpts)
				return nil
			})
		})
		return n.Go(func(c context.Context) error {
			defer stopSrv()
			return probeProdDenyMasterClients(c, sockPath, ready)
		})
	}); err != nil {
		t.Fatalf("NodeOverrides Deny 验证失败: %v", err)
	}
	assertProdDenyAuditEntries(t, auditClust.Entries())
}

func newProdDenyNativeMuxFixture(
	t *testing.T,
	ctx context.Context,
) (pathalg.LocalSourcePath, *sim.SimAuditCluster, *mux.MuxSocket, ports.TransportConn, ports.MuxServeOptions, func()) {
	t.Helper()
	dir, err := os.MkdirTemp("", "xno-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath, _ := pathalg.ParseLocalSourcePath(filepath.Join(dir, "prod.sock"))

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261222)
	auditClust := sim.NewSimAuditCluster()
	auditSink, _ := auditClust.NewSinkFromEntropy(rng.Fork())
	denyRule, _ := security.NewNodeOverrideRuleWithFloor("prod-*", security.RiskSafe, security.DecisionKindDeny)
	overrides, _ := security.NewNodeOverrides(denyRule)
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackDeny,
		NodeOverrides:     algebraic.Some(overrides),
	})
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileDirectOperator, Policy: pol, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	hub := assembly.NewNativeMuxAuthHub(true)
	hub.BindGate(g)

	epProd, _ := netaddr.ParseEndpoint("10.77.0.10:22")
	uOps, _ := option.ParseUsername("ops")
	authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	effProd, _ := option.ResolveEffectivePolicy(option.OriginManaged, epProd, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer())
	hop0, _ := plan.NewHopSpecFromAuth(0, "prod-db", uOps, authAg, effProd)
	singlePlan, _ := plan.SealConnectionPlan(hop0)
	dig0, _ := singlePlan.HopDigestAt(0)
	up, err := sim.NewSimDialer(clk, rng.Fork()).DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		hub.Clear()
		t.Fatalf("DialHop: %v", err)
	}
	m := mux.NewMuxSocket(mux.Config{
		Clock:                        clk,
		WithAuthorizedNativeSession:  hub.WithAuthorizedSession,
		WithAuthorizedNativeStdioFwd: hub.WithAuthorizedStdioFwd,
	})
	serveOpts, err := ports.NewMuxServeOptions(ports.MuxServeOptionsSpec{
		NodeID:     "prod-db",
		Endpoint:   hop0.Endpoint(),
		PlanDigest: algebraic.Some(singlePlan.PlanDigest()),
	})
	if err != nil {
		_ = up.Close()
		hub.Clear()
		t.Fatalf("NewMuxServeOptions: %v", err)
	}
	return sockPath, auditClust, m, up, serveOpts, func() {
		_ = up.Close()
		hub.Clear()
	}
}

func probeProdDenyMasterClients(ctx context.Context, sockPath pathalg.LocalSourcePath, ready <-chan struct{}) error {
	select {
	case <-ready:
	case <-ctx.Done():
		return ctx.Err()
	}
	sessWire := nativemux.NewSessionWire{ReqID: 1, Cmd: "echo prod-blocked"}
	if err := expectEngineNativeDenied(ctx, sockPath, nativemux.CNewSession, nativemux.EncodeNewSession(sessWire)); err != nil {
		return fmt.Errorf("prod-db NEW_SESSION 期望被 NodeOverrides 拒绝: %w", err)
	}
	hp, _ := netaddr.ParseHostPort("10.0.0.5:8080")
	if err := expectEngineNativeDenied(ctx, sockPath, nativemux.CNewStdioFwd, nativemux.EncodeStdioFwd(2, hp)); err != nil {
		return fmt.Errorf("prod-db NEW_STDIO_FWD 期望被 NodeOverrides 拒绝: %w", err)
	}
	return nil
}

func assertProdDenyAuditEntries(t *testing.T, entries []ports.AuditEntry) {
	t.Helper()
	var deniedSess, deniedStdio bool
	for _, e := range entries {
		if e.Phase() != ports.AuditPhaseDenied || e.Binding().Tool() != "mux_native" {
			continue
		}
		if e.Binding().NodeID() != "prod-db" || !e.Binding().Endpoint().IsSome() {
			continue
		}
		if e.Binding().Action() == "native_exec" {
			deniedSess = true
		} else if e.Binding().Action() == "native_stdio_forward" {
			deniedStdio = true
		}
	}
	if !deniedSess || !deniedStdio {
		t.Fatalf("期望审计记录同时含 prod-db 的 native_exec 与 native_stdio_forward 拒绝记录: sess=%v stdio=%v", deniedSess, deniedStdio)
	}
}

func assertNativeStdioAuditFinalizedAfterExit(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := startNativeMuxEngineRigOpts(t, ctx, nativeMuxRigOpts{profile: engine.PolicyProfileDirectOperator})
	defer rig.close(t, ctx)

	startedCh, release := rig.blocker.armStdioBlock()
	defer release()
	authBefore := countNativeAudit(rig.auditClust.Entries(), "native_stdio_forward", ports.AuditPhaseAuthorized)
	finBefore := countNativeAudit(rig.auditClust.Entries(), "native_stdio_forward", ports.AuditPhaseFinalized)

	var runErr error
	if err := conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(c context.Context) error {
			runErr = runEngineNativeStdioOK(c, rig.sockPath, "10.0.0.5:8080")
			return nil
		}); err != nil {
			return err
		}
		select {
		case <-startedCh:
		case <-wCtx.Done():
			return wCtx.Err()
		}
		entries := rig.auditClust.Entries()
		if gotAuth := countNativeAudit(entries, "native_stdio_forward", ports.AuditPhaseAuthorized); gotAuth != authBefore+1 {
			release()
			t.Errorf("stdio 在途期望 Authorized=%d，实际=%d", authBefore+1, gotAuth)
		}
		if gotFin := countNativeAudit(entries, "native_stdio_forward", ports.AuditPhaseFinalized); gotFin != finBefore {
			release()
			t.Errorf("stdio 尚未退出严禁提前落盘 Finalized: want=%d got=%d", finBefore, gotFin)
		}
		release()
		return nil
	}); err != nil {
		t.Fatalf("RunWait: %v", err)
	}
	if runErr != nil {
		t.Fatalf("阻塞态原生 stdio 转发失败: %v", runErr)
	}
	if gotFin := countNativeAudit(rig.auditClust.Entries(), "native_stdio_forward", ports.AuditPhaseFinalized); gotFin != finBefore+1 {
		t.Fatalf("stdio 退出后期望 Finalized=%d，实际=%d", finBefore+1, gotFin)
	}
}
