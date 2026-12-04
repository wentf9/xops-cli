package engine_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type countingInteractionPort struct {
	inner       *sim.SimInteractionPort
	secretCalls atomic.Int32
}

func (p *countingInteractionPort) CanInteract() bool { return p.inner.CanInteract() }
func (p *countingInteractionPort) Confirm(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	return p.inner.Confirm(ctx, req)
}
func (p *countingInteractionPort) PromptApproval(ctx context.Context, env security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	return p.inner.PromptApproval(ctx, env)
}
func (p *countingInteractionPort) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	return p.inner.PromptText(ctx, req)
}

//xops:syncclosure
//xops:borrowed
func (p *countingInteractionPort) PromptSecret(ctx context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	p.secretCalls.Add(1)
	return p.inner.PromptSecret(ctx, req, func(box *secret.SecretBox) error { return fn(box) })
}

type privPromptModeE2ERig struct {
	eng      *engine.Engine
	srv      *engine.MCPServer
	esc      *sim.SimPrivilegeEscalator
	inter    *countingInteractionPort
	remoteFS *sim.SimRemoteFS
	sudoPol  inventory.PrivilegePolicy
	nonePol  inventory.PrivilegePolicy
	closeFn  func()
}

func mustBuildPrivPromptModeE2ERig(t *testing.T, profile engine.PolicyProfile) privPromptModeE2ERig {
	t.Helper()
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261221)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	scopedFS := sim.NewSimScopedRootFS(clk)
	transferRoot, _ := pathalg.ParseLocalDir("/priv-mode-e2e/transfers")
	_ = scopedFS.EnsureRoot(transferRoot, 0o700)
	vault, nodeRef := mustSeedStaleNodeVault(t, ctx, rng)
	esc := sim.NewSimPrivilegeEscalator()
	esc.SetRequiredPassword([]byte("prompted-fresh-secret"))
	remoteFS := mustSeedSecretRemoteFS(t, ctx, clk)
	privRFS := sim.NewSimPrivilegedRemoteFS(esc, remoteFS)
	dialer := &fullFacadeDialer{inner: sim.NewSimDialer(clk, rng.Fork()), remoteFS: remoteFS}
	simInter := sim.NewSimInteractionPort(true)
	simInter.SetReplies("", []byte("prompted-fresh-secret"))
	inter := &countingInteractionPort{inner: simInter}
	var cfgInter ports.InteractionPort = inter
	if profile == engine.PolicyProfileStrictAgent {
		cfgInter = nil
	}
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	nonePol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})
	invStore, _ := sim.NewSimInventoryStore(buildPrivModeNodeGraph(t, sudoPol, nodeRef))
	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskDangerous
	gCfg.NoElicitFallback = engine.NoElicitFallbackChallenge
	var zeroLocalID ports.LocalIdentityInfo
	var zeroProbe ports.ShellProbeResult
	eng, err := engine.New(engine.Config{
		Profile: profile, Guardrail: gCfg, Clock: clk, Entropy: rng.Fork(),
		AuditSink: auditSink, Reconciler: auditClust, ScopedFS: scopedFS, HostTrust: sim.NewSimHostTrust(),
		Env:      sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		Terminal: sim.NewSimTerminalPort(true, 100, 32), Interaction: cfgInter,
		Vault: vault, VaultControl: vault, InventoryStore: invStore, KnownStores: []string{"vault"},
		PrivilegeEscalation: esc, PrivilegedRemoteFS: privRFS,
		ShellProbe: sim.NewSimShellProbe(zeroProbe), Dialer: dialer,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	srv := maybeStartPrivModeMCPServer(t, ctx, eng, profile, transferRoot)
	return privPromptModeE2ERig{
		eng: eng, srv: srv, esc: esc, inter: inter, remoteFS: remoteFS, sudoPol: sudoPol, nonePol: nonePol,
		closeFn: func() {
			if srv != nil {
				_ = srv.Close(ctx)
			}
			_ = eng.Close(ctx)
			_ = auditSink.Close()
		},
	}
}

func mustSeedStaleNodeVault(t *testing.T, ctx context.Context, rng *sim.SeededRand) (*sim.SimVault, secret.Ref) {
	t.Helper()
	vault := sim.NewSimVault(rng.Fork())
	nodeRef, _ := secret.ParseRef("vault/stale-node-pw")
	if err := secret.WithBytes([]byte("stale-node-secret"), func(box *secret.SecretBox) error {
		return vault.PutAndVerify(ctx, nodeRef, box)
	}); err != nil {
		t.Fatalf("PutAndVerify: %v", err)
	}
	return vault, nodeRef
}

func mustSeedSecretRemoteFS(t *testing.T, ctx context.Context, clk *sim.SimClock) *sim.SimRemoteFS {
	t.Helper()
	remoteFS := sim.NewSimRemoteFS(clk)
	etcDir, _ := pathalg.ParseRemotePath("/etc")
	if err := remoteFS.MkdirAll(ctx, etcDir, 0o755); err != nil {
		t.Fatalf("MkdirAll(/etc): %v", err)
	}
	pPath, _ := pathalg.ParseRemotePath("/etc/secret.txt")
	wSpec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o600, AtomicRename: true})
	if _, err := remoteFS.WriteFileAtomic(ctx, pPath, wSpec, strings.NewReader("classified")); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}
	return remoteFS
}

func maybeStartPrivModeMCPServer(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	profile engine.PolicyProfile,
	transferRoot pathalg.LocalDir,
) *engine.MCPServer {
	t.Helper()
	if profile != engine.PolicyProfileStrictAgent {
		return nil
	}
	srv, err := eng.NewMCPServer(engine.MCPConfig{TransferRoot: algebraic.Some(transferRoot), AllowOptionalReconciler: true})
	if err != nil {
		t.Fatalf("NewMCPServer: %v", err)
	}
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	return srv
}

func buildPrivModeNodeGraph(t *testing.T, sudoPol inventory.PrivilegePolicy, nodeRef secret.Ref) inventory.Graph {
	t.Helper()
	hid, _ := inventory.ParseHostID("h-pmode")
	ep, _ := netaddr.ParseEndpoint("10.31.0.10:22")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	iid, _ := inventory.ParseIdentityID("id-pmode")
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: u, Auth: auth})
	nid, _ := inventory.ParseNodeID("node-pmode")
	node, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Origin: inventory.NewOriginManaged(),
		Privilege: algebraic.Some(sudoPol), PrivilegePasswordRef: algebraic.Some(nodeRef),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident}, Nodes: []inventory.Node{node},
		KnownStores: []string{"vault"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}

// TestEngine_PrivilegePromptMode_ForceOverridesNodeRefAndDenyBlocksPrompt 验证 Engine 门面全链路：
//  1. ExecPrivileged / ReadRemoteFile / InteractiveSSH / RunExplicitSSHSession / BatchExec / RunPlaybook
//     在节点已配旧 PrivilegePasswordRef 时，PrivilegePromptForce 压制节点引用并触发显式交互提示；
//  2. PrivilegePromptDeny 即便存在可交互 InteractionPort，口令被拒后恒 0 弹窗返回 ErrAuthFailed；
//  3. 非提权 InteractiveSSH/RunExplicitSSHSession 与显式 PrivilegePolicyNone 的 ReadRemoteFile 绝不误继承节点 PrivilegePasswordRef。
func TestEngine_PrivilegePromptMode_ForceOverridesNodeRefAndDenyBlocksPrompt(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := mustBuildPrivPromptModeE2ERig(t, engine.PolicyProfileDirectOperator)
	defer rig.closeFn()

	resolved, err := rig.eng.ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "node-pmode"})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	cmdPlan, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id",
	})
	assertEngineForceAndDenyExecAndTransfer(t, ctx, rig, resolved, cmdPlan)
	assertEngineForceAndDenyInteractiveSSH(t, ctx, rig, resolved)
	assertEngineForceAndDenyAutomation(t, ctx, rig, resolved, cmdPlan)
}

func assertEngineForceAndDenyExecAndTransfer(
	t *testing.T,
	ctx context.Context,
	rig privPromptModeE2ERig,
	resolved engine.ResolvedTarget,
	cmdPlan execution.CommandPlan,
) {
	t.Helper()
	rc := engine.RemoteCall{TargetInput: engine.TargetInput{Target: resolved}}
	before := rig.inter.secretCalls.Load()
	out, err := rig.eng.ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall: rc, Command: algebraic.Some(cmdPlan), PromptMode: engine.PrivilegePromptForce,
	})
	if err != nil || out.Kind() != execution.OutcomeKindCompleted || rig.inter.secretCalls.Load()-before != 1 {
		t.Fatalf("ExecPrivileged(Force) 应压制节点 ref 并弹窗 1 次成功: out=%#v err=%v calls=%d", out, err, rig.inter.secretCalls.Load()-before)
	}
	before = rig.inter.secretCalls.Load()
	if _, err := rig.eng.ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall: rc, Command: algebraic.Some(cmdPlan), PromptMode: engine.PrivilegePromptDeny,
	}); !errors.Is(err, engine.ErrAuthFailed) || rig.inter.secretCalls.Load() != before {
		t.Fatalf("ExecPrivileged(Deny) 期望 ErrAuthFailed 且 0 弹窗，实际 err=%v calls=%d", err, rig.inter.secretCalls.Load()-before)
	}
	pPath, _ := pathalg.ParseRemotePath("/etc/secret.txt")
	before = rig.inter.secretCalls.Load()
	readRes, err := rig.eng.ReadRemoteFile(ctx, engine.RemoteFileReadRequest{
		RemoteCall: rc, Path: pPath,
		Privilege: engine.TransferPrivilegeOptions{Policy: algebraic.Some(rig.sudoPol), PromptMode: engine.PrivilegePromptForce},
	})
	if err != nil || string(readRes.Content) != "classified" || rig.inter.secretCalls.Load()-before != 1 {
		t.Fatalf("ReadRemoteFile(Force) 失败: content=%q err=%v calls=%d", string(readRes.Content), err, rig.inter.secretCalls.Load()-before)
	}
	before = rig.inter.secretCalls.Load()
	if _, err := rig.eng.ReadRemoteFile(ctx, engine.RemoteFileReadRequest{
		RemoteCall: rc, Path: pPath,
		Privilege: engine.TransferPrivilegeOptions{Policy: algebraic.Some(rig.sudoPol), PromptMode: engine.PrivilegePromptDeny},
	}); !errors.Is(err, engine.ErrAuthFailed) || rig.inter.secretCalls.Load() != before {
		t.Fatalf("ReadRemoteFile(Deny) 期望 ErrAuthFailed 且 0 弹窗，实际 err=%v calls=%d", err, rig.inter.secretCalls.Load()-before)
	}
	if _, err := rig.eng.ReadRemoteFile(ctx, engine.RemoteFileReadRequest{
		RemoteCall: rc, Path: pPath,
		Privilege: engine.TransferPrivilegeOptions{Policy: algebraic.Some(rig.nonePol)},
	}); err != nil {
		t.Fatalf("ReadRemoteFile(PrivilegePolicyNone) 不应继承节点 PasswordRef，实际 err=%v", err)
	}
}

func assertEngineForceAndDenyInteractiveSSH(
	t *testing.T,
	ctx context.Context,
	rig privPromptModeE2ERig,
	resolved engine.ResolvedTarget,
) {
	t.Helper()
	if _, err := rig.eng.InteractiveSSH(ctx, engine.InteractiveSSHRequest{
		Target: resolved, RequestTTY: engine.RequestTTYNo, Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("非提权 InteractiveSSH 不应继承节点 PasswordRef: %v", err)
	}
	before := rig.inter.secretCalls.Load()
	if _, err := rig.eng.InteractiveSSH(ctx, engine.InteractiveSSHRequest{
		Target: resolved, PrivilegePolicy: algebraic.Some(rig.sudoPol), PromptMode: engine.PrivilegePromptForce,
		Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	}); err != nil || rig.inter.secretCalls.Load()-before != 1 {
		t.Fatalf("InteractiveSSH(Force) 应压制节点 ref 并弹窗 1 次: err=%v calls=%d", err, rig.inter.secretCalls.Load()-before)
	}
	before = rig.inter.secretCalls.Load()
	if _, err := rig.eng.InteractiveSSH(ctx, engine.InteractiveSSHRequest{
		Target: resolved, PrivilegePolicy: algebraic.Some(rig.sudoPol), PromptMode: engine.PrivilegePromptDeny,
		Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	}); !errors.Is(err, engine.ErrAuthFailed) || rig.inter.secretCalls.Load() != before {
		t.Fatalf("InteractiveSSH(Deny) 期望 ErrAuthFailed 且 0 弹窗，实际 err=%v calls=%d", err, rig.inter.secretCalls.Load()-before)
	}
	before = rig.inter.secretCalls.Load()
	if _, err := rig.eng.RunExplicitSSHSession(ctx, engine.ExplicitSSHSessionRequest{
		ExplicitCLI: true, Target: resolved, PrivilegePolicy: algebraic.Some(rig.sudoPol), PromptMode: engine.PrivilegePromptForce,
		Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	}); err != nil || rig.inter.secretCalls.Load()-before != 1 {
		t.Fatalf("RunExplicitSSHSession(Force) 应压制节点 ref 并弹窗 1 次: err=%v calls=%d", err, rig.inter.secretCalls.Load()-before)
	}
}

func assertEngineForceAndDenyAutomation(
	t *testing.T,
	ctx context.Context,
	rig privPromptModeE2ERig,
	resolved engine.ResolvedTarget,
	cmdPlan execution.CommandPlan,
) {
	t.Helper()
	before := rig.inter.secretCalls.Load()
	bRep, err := rig.eng.BatchExec(ctx, engine.BatchExecRequest{
		Targets: []engine.ResolvedTarget{resolved}, Command: cmdPlan, PrivilegePromptMode: engine.PrivilegePromptForce,
	})
	if err != nil || bRep.SucceededCount() != 1 || rig.inter.secretCalls.Load()-before != 1 {
		t.Fatalf("BatchExec(Force) 失败: rep=%+v err=%v calls=%d", bRep, err, rig.inter.secretCalls.Load()-before)
	}
	before = rig.inter.secretCalls.Load()
	if _, err := rig.eng.BatchExec(ctx, engine.BatchExecRequest{
		Targets: []engine.ResolvedTarget{resolved}, Command: cmdPlan, PrivilegePromptMode: engine.PrivilegePromptDeny,
	}); err == nil || rig.inter.secretCalls.Load() != before {
		t.Fatalf("BatchExec(Deny) 期望失败且 0 弹窗，实际 err=%v calls=%d", err, rig.inter.secretCalls.Load()-before)
	}
	pb := mustBuildSingleShellPlaybook(t)
	before = rig.inter.secretCalls.Load()
	pbRes, err := rig.eng.RunPlaybook(ctx, engine.PlaybookRequest{
		Playbook: pb, Targets: []engine.ResolvedTarget{resolved}, PrivilegePromptMode: engine.PrivilegePromptForce,
	})
	if err != nil || !pbRes.IsValid() || rig.inter.secretCalls.Load()-before != 1 {
		t.Fatalf("RunPlaybook(Force) 失败: res=%+v err=%v calls=%d", pbRes, err, rig.inter.secretCalls.Load()-before)
	}
	before = rig.inter.secretCalls.Load()
	if _, err := rig.eng.RunPlaybook(ctx, engine.PlaybookRequest{
		Playbook: pb, Targets: []engine.ResolvedTarget{resolved}, PrivilegePromptMode: engine.PrivilegePromptDeny,
	}); err == nil || rig.inter.secretCalls.Load() != before {
		t.Fatalf("RunPlaybook(Deny) 期望失败且 0 弹窗，实际 err=%v calls=%d", err, rig.inter.secretCalls.Load()-before)
	}
}

func mustBuildSingleShellPlaybook(t *testing.T) playbook.Playbook {
	t.Helper()
	sID, _ := playbook.ParseStepID("s1")
	act, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id"})
	step, _ := playbook.NewStep(playbook.StepSpec{ID: sID, Name: "s1", Action: act})
	pID, _ := playbook.ParsePlaybookID("pb-pmode")
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pID, Name: "pb-pmode", OnError: playbook.OnErrorFailFast,
		Target: sel, Steps: algebraic.NewNonEmpty(step),
	})
	if err != nil {
		t.Fatalf("NewPlaybook: %v", err)
	}
	return pb
}

// TestMCP_PrivilegedToolsBindPromptModeDeny 验证 MCP exec_privileged / batch_exec / run_playbook
// 在 Round-1 审批挑战信封中全部显式绑定 privilege_prompt_mode="deny"（纵深防御）。
func TestMCP_PrivilegedToolsBindPromptModeDeny(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := mustBuildPrivPromptModeE2ERig(t, engine.PolicyProfileStrictAgent)
	defer rig.closeFn()
	pb := mustBuildSingleShellPlaybook(t)
	cases := []struct {
		id   int64
		name string
		args map[string]any
	}{
		{701, "exec_privileged", map[string]any{"action": "exec_privileged", "target": "node-pmode", "command": "id"}},
		{702, "batch_exec", map[string]any{"action": "batch_exec", "targets": []string{"node-pmode"}, "command": "id"}},
		{703, "run_playbook", map[string]any{"action": "run_playbook", "targets": []string{"node-pmode"}, "playbook": pb}},
	}
	for _, tc := range cases {
		res, body := callEngineMCPTool(t, rig.srv, tc.id, protocol.ToolNameTerminalExec, tc.args)
		if !res.IsError || body["code"] != "approval_required" {
			t.Fatalf("MCP %s Round-1 期望 approval_required，实际 res=%+v body=%+v", tc.name, res, body)
		}
		chal, _ := body["approval_challenge"].(map[string]any)
		env, _ := chal["envelope"].(map[string]any)
		binding, _ := env["binding"].(map[string]any)
		params, _ := binding["parameters"].(map[string]any)
		if params["privilege_prompt_mode"] != "deny" {
			t.Fatalf("MCP %s 审批绑定必须显式携带 privilege_prompt_mode=deny，实际 params=%+v", tc.name, params)
		}
	}
}
