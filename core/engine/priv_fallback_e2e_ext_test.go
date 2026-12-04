package engine_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestEngineAndMCP_SudoDoasLoginPasswordFallbackAndINVE2 验证端到端 Engine 与 MCP 边界：
//  1. 托管节点仅配置登录密码（AuthPassword，无 PrivilegePasswordRef）时，MCP terminal_exec(exec_privileged)
//     在两步审批后对 sudo 与 doas 自动复用登录密码执行成功，对 su 严格不复用且 0 交互返回 auth_failed；
//  2. CLI Engine.ExecPrivileged 在叠加 -o HostName=evil 触发 INV-E2 偏离后，登录密码同步被剥离，绝不泄漏给偏离主机。
func TestEngineAndMCP_SudoDoasLoginPasswordFallbackAndINVE2(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261215)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	scopedFS := sim.NewSimScopedRootFS(clk)
	transferRoot, _ := pathalg.ParseLocalDir("/mcp-priv-fb/transfers")
	artifactRoot, _ := pathalg.ParseLocalDir("/mcp-priv-fb/artifacts")
	_ = scopedFS.EnsureRoot(transferRoot, 0o700)
	_ = scopedFS.EnsureRoot(artifactRoot, 0o700)

	vault := sim.NewSimVault(rng.Fork())
	loginRef, _ := secret.ParseRef("vault/node-login-pw")
	if err := secret.WithBytes([]byte("node-login-s3cr3t"), func(box *secret.SecretBox) error {
		return vault.PutAndVerify(ctx, loginRef, box)
	}); err != nil {
		t.Fatalf("PutAndVerify: %v", err)
	}
	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword([]byte("node-login-s3cr3t"))
	innerDialer := sim.NewSimDialer(clk, rng.Fork())
	innerDialer.SetDefaultProfile(sim.HopFaultProfile{SessionOutput: "uid=0(root)\n"})
	dialer := &fullFacadeDialer{inner: innerDialer, remoteFS: sim.NewSimRemoteFS(clk)}

	var emptyGraph inventory.Graph
	invStore, _ := sim.NewSimInventoryStore(emptyGraph)
	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskDangerous
	gCfg.NoElicitFallback = engine.NoElicitFallbackChallenge
	var zeroLocalID ports.LocalIdentityInfo
	var zeroProbe ports.ShellProbeResult

	eng, err := engine.New(engine.Config{
		Profile:             engine.PolicyProfileStrictAgent,
		Guardrail:           gCfg,
		Clock:               clk,
		Entropy:             rng.Fork(),
		AuditSink:           auditSink,
		Reconciler:          auditClust,
		ScopedFS:            scopedFS,
		HostTrust:           sim.NewSimHostTrust(),
		Env:                 sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		Vault:               vault,
		VaultControl:        vault,
		InventoryStore:      invStore,
		KnownStores:         []string{"vault"},
		PrivilegeEscalation: simEsc,
		ShellProbe:          sim.NewSimShellProbe(zeroProbe),
		Dialer:              dialer,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer func() { _ = eng.Close(ctx); _ = auditSink.Close() }()

	// 注册仅携带登录密码（无 PrivilegePasswordRef）的托管节点。
	seedLoginOnlyPrivNode(t, ctx, eng, loginRef)

	srv, err := eng.NewMCPServer(engine.MCPConfig{
		TransferRoot: algebraic.Some(transferRoot), ArtifactRoot: algebraic.Some(artifactRoot), AllowOptionalReconciler: true,
	})
	if err != nil {
		t.Fatalf("NewMCPServer: %v", err)
	}
	defer func() { _ = srv.Close(ctx) }()
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	assertMCPSudoDoasFallbackAndSuDeny(t, srv)
	assertINVE2StripsLoginFallbackForSudo(t, ctx, eng)
}

func seedLoginOnlyPrivNode(t *testing.T, ctx context.Context, eng *engine.Engine, loginRef secret.Ref) {
	t.Helper()
	hid, _ := inventory.ParseHostID("h-login-priv")
	ep, _ := netaddr.ParseEndpoint("10.30.0.10:22")
	hObj, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	if _, err := eng.CreateHost(ctx, engine.HostMutationRequest{Host: hObj}); err != nil {
		t.Fatalf("CreateHost: %v", err)
	}
	iid, _ := inventory.ParseIdentityID("id-login-priv")
	u, _ := option.ParseUsername("ops")
	pwAuth, _ := inventory.NewAuthPassword(loginRef)
	iObj, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: u, Auth: pwAuth})
	if _, err := eng.CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: iObj}); err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	nid, _ := inventory.ParseNodeID("node-login-priv")
	nObj, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Origin: inventory.NewOriginManaged(),
	})
	if _, err := eng.CreateNode(ctx, engine.NodeMutationRequest{Node: nObj}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
}

func assertMCPSudoDoasFallbackAndSuDeny(t *testing.T, srv *engine.MCPServer) {
	t.Helper()
	for i, method := range []string{"sudo", "doas"} {
		body := callEngineMCPToolApprove(t, srv, int64(500+i*10), protocol.ToolNameTerminalExec, map[string]any{
			"action": "exec_privileged", "target": "node-login-priv",
			"privilege_method": method, "command": "id",
		})
		outcomeMap, _ := body["outcome"].(map[string]any)
		exitMap, _ := outcomeMap["exit_status"].(map[string]any)
		if outcomeMap["kind"] != "completed" || exitMap["code"] != float64(0) || body["stdout"] != "ok:id\n" {
			t.Fatalf("MCP %s 自动复用登录密码失败: %+v", method, body)
		}
	}
	suChallengeRes, suChallengeBody := callEngineMCPTool(t, srv, 530, protocol.ToolNameTerminalExec, map[string]any{
		"action": "exec_privileged", "target": "node-login-priv",
		"privilege_method": "su", "command": "id",
	})
	if !suChallengeRes.IsError || suChallengeBody["code"] != "approval_required" {
		t.Fatalf("MCP su Round-1 期望 approval_required，实际=%+v", suChallengeBody)
	}
	chalMap, _ := suChallengeBody["approval_challenge"].(map[string]any)
	suRes, suBody := callEngineMCPTool(t, srv, 531, protocol.ToolNameTerminalExec, map[string]any{
		"action": "exec_privileged", "target": "node-login-priv",
		"privilege_method": "su", "command": "id",
		"approval": map[string]any{
			"verdict":         "allow",
			"envelope_digest": chalMap["envelope_digest"],
			"envelope":        chalMap["envelope"],
		},
	})
	suMsg, _ := suBody["message"].(string)
	if !suRes.IsError || suBody["code"] != "execution_error" || !strings.Contains(suMsg, "requires a password") {
		t.Fatalf("MCP su 严禁复用登录密码且应返回缺密错误，实际 res=%+v body=%+v", suRes, suBody)
	}
}

func assertINVE2StripsLoginFallbackForSudo(t *testing.T, ctx context.Context, eng *engine.Engine) {
	t.Helper()
	evilHost, _ := option.ParseHostNameSpec("10.30.0.99")
	cmdPlan, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id",
	})
	sudoReq, _ := engine.NewPrivilegeRequest(engine.PrivilegeRequestSpec{Method: engine.PrivilegeMethodSudo, Command: cmdPlan})
	evilRC := engine.RemoteCall{
		TargetInput: engine.TargetInput{
			TargetSpec: "node-login-priv",
			CLIOptions: option.UnsetOptionLayer().WithHostName(evilHost),
		},
	}
	_, evilChalErr := eng.ExecPrivileged(ctx, engine.PrivilegeExecRequest{RemoteCall: evilRC, Privilege: sudoReq})
	evilSub := mustApproveEngineChallenge(t, evilChalErr)
	evilRC.Approval = algebraic.Some(evilSub)
	var outBuf bytes.Buffer
	_, evilErr := eng.ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall: evilRC, Privilege: sudoReq, Stdout: &outBuf,
	})
	if !errors.Is(evilErr, engine.ErrAuthFailed) {
		t.Fatalf("INV-E2 主机偏离后必须剥离登录密码并拒绝 sudo 提权，实际 err=%v out=%q", evilErr, outBuf.String())
	}
}

type engineEscapeStreamHandle struct {
	mu      sync.Mutex
	inBuf   bytes.Buffer
	stopTok string
	done    chan struct{}
	once    sync.Once
	hupSent *atomic.Bool
}

func (h *engineEscapeStreamHandle) finish() { h.once.Do(func() { close(h.done) }) }
func (h *engineEscapeStreamHandle) Stdin() io.WriteCloser {
	return &engineEscapeStreamWriter{h: h}
}
func (h *engineEscapeStreamHandle) Stdout() io.Reader { return bytes.NewReader(nil) }
func (h *engineEscapeStreamHandle) Stderr() io.Reader { return bytes.NewReader(nil) }
func (h *engineEscapeStreamHandle) ResizePTY(context.Context, ports.TerminalSize) error {
	return nil
}
func (h *engineEscapeStreamHandle) Signal(_ context.Context, sig string) error {
	if sig == "HUP" {
		h.hupSent.Store(true)
		h.finish()
	}
	return nil
}
func (h *engineEscapeStreamHandle) Wait(ctx context.Context) (execution.ExecutionOutcome, error) {
	select {
	case <-h.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

type engineEscapeStreamWriter struct{ h *engineEscapeStreamHandle }

func (w *engineEscapeStreamWriter) Write(p []byte) (int, error) {
	w.h.mu.Lock()
	_, _ = w.h.inBuf.Write(p)
	matched := w.h.stopTok != "" && strings.Contains(w.h.inBuf.String(), w.h.stopTok)
	w.h.mu.Unlock()
	if matched {
		w.h.finish()
	}
	return len(p), nil
}
func (w *engineEscapeStreamWriter) Close() error { w.h.finish(); return nil }

type enginePrivEscapeEscalator struct {
	*sim.SimPrivilegeEscalator
	stopTok string
	hupSent atomic.Bool
	gotIn   strings.Builder
}

//xops:syncclosure
func (e *enginePrivEscapeEscalator) WithPrivilegedStream(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	_ *secret.SecretBox,
	streams ports.ExecStreams,
	fn func(ctx context.Context, stream ports.PrivilegedStreamHandle) error,
) (execution.ExecutionOutcome, error) {
	if opener == nil || !req.IsValid() || streams.PTY.IsNone() || fn == nil {
		return nil, ports.ErrInvalidArgument
	}
	h := &engineEscapeStreamHandle{stopTok: e.stopTok, done: make(chan struct{}), hupSent: &e.hupSent}
	if err := fn(ctx, h); err != nil {
		return nil, err
	}
	h.mu.Lock()
	e.gotIn.WriteString(h.inBuf.String())
	h.mu.Unlock()
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

// TestEngine_ExecPrivileged_ForwardsEscapeCharAndHelpText 验证 Engine.ExecPrivileged 与 ExecPrivilegedWithSpill
// 完整透传显式 EscapeChar、策略级 CLIOptions EscapeChar 与自定义 EscapeHelpText。
func TestEngine_ExecPrivileged_ForwardsEscapeCharAndHelpText(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	noneEsc, err := option.ParseEscapeChar("none")
	if err != nil {
		t.Fatalf("ParseEscapeChar(none): %v", err)
	}
	cmdPlan, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "vim",
	})
	sudoReq, _ := engine.NewPrivilegeRequest(engine.PrivilegeRequestSpec{Method: engine.PrivilegeMethodSudo, Command: cmdPlan})

	// 1. ExecPrivileged 显式 EscapeChar=none 禁用 ~. 断连并原样透传远端。
	runCase := func(name, input, stopTok string, fn func(*engine.Engine) (execution.ExecutionOutcome, error)) (execution.ExecutionOutcome, *sim.SimTerminalPort, *enginePrivEscapeEscalator) {
		t.Helper()
		term := sim.NewSimTerminalPort(true, 100, 30)
		term.SetInput([]byte(input))
		term.SetBlockInputAfterData(false)
		esc := &enginePrivEscapeEscalator{SimPrivilegeEscalator: sim.NewSimPrivilegeEscalator(), stopTok: stopTok}
		eng, cleanup := mustBuildEngineForEscapeTest(t, ctx, term, esc)
		defer cleanup()
		out, callErr := fn(eng)
		if callErr != nil {
			t.Fatalf("%s 失败: %v", name, callErr)
		}
		return out, term, esc
	}

	out1, _, esc1 := runCase("explicit_escape_none", "a\r~.", "~.", func(eng *engine.Engine) (execution.ExecutionOutcome, error) {
		return eng.ExecPrivileged(ctx, engine.PrivilegeExecRequest{
			RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "node-esc"}},
			Privilege:  sudoReq, RequestTTY: engine.RequestTTYYes, Stdin: bytes.NewReader(nil),
			EscapeChar: algebraic.Some(noneEsc),
		})
	})
	assertEngineOutcomeCode(t, "explicit_escape_none", out1, 0)
	if esc1.hupSent.Load() || !strings.Contains(esc1.gotIn.String(), "~.") {
		t.Fatalf("ExecPrivileged(EscapeChar=none) 应禁用 ~. 断连: hup=%v stdin=%q", esc1.hupSent.Load(), esc1.gotIn.String())
	}

	// 2. ExecPrivilegedWithSpill 透传自定义 EscapeHelpText（~? 渲染本地化帮助，~. 退出 255）。
	out2, term2, _ := runCase("spill_escape_help", "\r~?\r~.", "", func(eng *engine.Engine) (execution.ExecutionOutcome, error) {
		res, sErr := eng.ExecPrivilegedWithSpill(ctx, engine.PrivilegeExecRequest{
			RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "node-esc"}},
			Privilege:  sudoReq, RequestTTY: engine.RequestTTYYes, Stdin: bytes.NewReader(nil),
			EscapeHelpText: "ENGINE_PRIV_ESCAPE_HELP\r\n",
		}, engine.RemoteSpillSpec{})
		return res.Outcome, sErr
	})
	assertEngineOutcomeCode(t, "spill_escape_help", out2, 255)
	if !strings.Contains(string(term2.Output()), "ENGINE_PRIV_ESCAPE_HELP") {
		t.Fatalf("ExecPrivilegedWithSpill 未渲染自定义 EscapeHelpText: out=%q", string(term2.Output()))
	}

	// 3. req.EscapeChar=None 时继承 CLIOptions/策略中的 EscapeChar=none。
	out3, _, esc3 := runCase("policy_escape_none", "b\r~.", "~.", func(eng *engine.Engine) (execution.ExecutionOutcome, error) {
		return eng.ExecPrivileged(ctx, engine.PrivilegeExecRequest{
			RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{
				TargetSpec: "node-esc", CLIOptions: option.UnsetOptionLayer().WithEscapeChar(noneEsc),
			}},
			Privilege: sudoReq, RequestTTY: engine.RequestTTYYes, Stdin: bytes.NewReader(nil),
		})
	})
	assertEngineOutcomeCode(t, "policy_escape_none", out3, 0)
	if esc3.hupSent.Load() || !strings.Contains(esc3.gotIn.String(), "~.") {
		t.Fatalf("策略级 EscapeChar=none 未下传至 ExecPrivileged: hup=%v stdin=%q", esc3.hupSent.Load(), esc3.gotIn.String())
	}
}

func mustBuildEngineForEscapeTest(
	t *testing.T,
	ctx context.Context,
	term *sim.SimTerminalPort,
	esc *enginePrivEscapeEscalator,
) (*engine.Engine, func()) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261229)
	auditClust := sim.NewSimAuditCluster()
	auditSink, _ := auditClust.NewSinkFromEntropy(rng.Fork())
	scopedFS := sim.NewSimScopedRootFS(clk)
	vault := sim.NewSimVault(rng.Fork())
	hid, _ := inventory.ParseHostID("h-esc")
	ep, _ := netaddr.ParseEndpoint("10.32.0.10:22")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	iid, _ := inventory.ParseIdentityID("id-esc")
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: u, Auth: auth})
	nid, _ := inventory.ParseNodeID("node-esc")
	node, _ := inventory.NewNode(inventory.NodeSpec{ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Origin: inventory.NewOriginManaged()})
	g, _ := inventory.NewGraph(inventory.GraphSpec{Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident}, Nodes: []inventory.Node{node}})
	invStore, _ := sim.NewSimInventoryStore(g)
	var zeroLocalID ports.LocalIdentityInfo
	var zeroProbe ports.ShellProbeResult
	eng, err := engine.New(engine.Config{
		Profile: engine.PolicyProfileDirectOperator, Guardrail: engine.DefaultGuardrailConfig(),
		Clock: clk, Entropy: rng.Fork(), AuditSink: auditSink, Reconciler: auditClust,
		ScopedFS: scopedFS, HostTrust: sim.NewSimHostTrust(),
		Env: sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID), Terminal: term,
		Vault: vault, VaultControl: vault, InventoryStore: invStore,
		PrivilegeEscalation: esc, ShellProbe: sim.NewSimShellProbe(zeroProbe),
		Dialer: &fullFacadeDialer{inner: sim.NewSimDialer(clk, rng.Fork()), remoteFS: sim.NewSimRemoteFS(clk)},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	return eng, func() { _ = eng.Close(ctx); _ = auditSink.Close() }
}

func assertEngineOutcomeCode(t *testing.T, label string, out execution.ExecutionOutcome, want int32) {
	t.Helper()
	comp, ok := out.(*execution.OutcomeCompleted)
	if !ok {
		t.Fatalf("%s 期望 OutcomeCompleted，实际=%T (%#v)", label, out, out)
	}
	ec, ok := comp.Status().(*execution.ExitCode)
	if !ok {
		t.Fatalf("%s 期望 ExitCode，实际=%#v", label, comp.Status())
	}
	if code, hasCode := ec.Code(); !hasCode || code != want {
		t.Fatalf("%s 期望退出码 %d，实际 has=%v code=%d", label, want, hasCode, code)
	}
}
