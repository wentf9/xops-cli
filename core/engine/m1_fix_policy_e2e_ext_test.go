package engine_test

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestEngine_M1Fix_PlaybookTwoStepApprovalAntiTamperE2E 验证经 Engine.RunPlaybook 的两步审批防篡改：
// Round-1 批准 PrivilegeTargetUser="app" + PrivilegePasswordRef=refA 后，Round-2 篡改为 None（默认 root）
// 或更换 PrivilegePasswordRef=refB 均确定性拒绝且 0 提权执行，原参数匹配提交正常放行。
func TestEngine_M1Fix_PlaybookTwoStepApprovalAntiTamperE2E(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk, rng, auditClust, auditSink, scopedFS, invStore, dialer := mustM1T4SimBase(t, 20261211)
	vault := sim.NewSimVault(rng.Fork())
	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword([]byte("priv-pass-42"))
	esc := &spyEscalator{inner: simEsc}

	refA, _ := secret.NewRef("vault", "priv-a")
	refB, _ := secret.NewRef("vault", "priv-b")
	for _, ref := range []secret.Ref{refA, refB} {
		if err := secret.WithBytes([]byte("priv-pass-42"), func(box *secret.SecretBox) error {
			return vault.PutAndVerify(ctx, ref, box)
		}); err != nil {
			t.Fatalf("PutAndVerify(%s): %v", ref, err)
		}
	}

	posixProbe, err := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectPOSIX, Interpreter: execution.InterpreterBash, OSFamily: "linux", ProbeStage: 2,
	})
	if err != nil {
		t.Fatalf("NewShellProbeResult: %v", err)
	}
	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskDangerous
	gCfg.NoElicitFallback = engine.NoElicitFallbackChallenge
	var zeroLocalID ports.LocalIdentityInfo
	eng, err := engine.New(engine.Config{
		Profile: engine.PolicyProfileStrictAgent, Guardrail: gCfg,
		Clock: clk, Entropy: rng.Fork(), AuditSink: auditSink, Reconciler: auditClust,
		ScopedFS: scopedFS, HostTrust: sim.NewSimHostTrust(),
		Env:   sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		Vault: vault, VaultControl: vault, InventoryStore: invStore, KnownStores: []string{"vault"},
		PrivilegeEscalation: esc, ShellProbe: sim.NewSimShellProbe(posixProbe), Dialer: dialer,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer closeEngineChecked(t, eng)

	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	_, nID := seedM1T4ManagedNode(t, ctx, eng, vault, algebraic.None[execution.LaunchProfile](), algebraic.Some(sudoPol), algebraic.None[secret.Ref]())
	resolved, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{Target: nID.String()})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}

	pb := mustM1T4SimplePlaybook(t, "id")
	userApp, _ := option.ParseUsername("app")
	issueR1 := func() engine.ApprovalSubmission {
		return mustIssuePlaybookApproval(t, ctx, eng, pb, resolved, userApp, refA)
	}

	// 篡改 1：PrivilegeTargetUser "app" -> None（默认 root）。
	if _, err := eng.RunPlaybook(ctx, engine.PlaybookRequest{
		Playbook: pb, Targets: []engine.ResolvedTarget{resolved},
		PrivilegePasswordRef: algebraic.Some(refA),
		CallOptions:          engine.CallOptions{Approval: algebraic.Some(issueR1())},
	}); !errors.Is(err, gate.ErrApprovalMismatch) {
		t.Fatalf("Round-2 篡改 PrivilegeTargetUser->None 期望 gate.ErrApprovalMismatch，实际=%v", err)
	}
	// 篡改 2：PrivilegePasswordRef refA -> refB。
	if _, err := eng.RunPlaybook(ctx, engine.PlaybookRequest{
		Playbook: pb, Targets: []engine.ResolvedTarget{resolved},
		PrivilegeTargetUser: algebraic.Some(userApp), PrivilegePasswordRef: algebraic.Some(refB),
		CallOptions: engine.CallOptions{Approval: algebraic.Some(issueR1())},
	}); !errors.Is(err, gate.ErrApprovalMismatch) {
		t.Fatalf("Round-2 篡改 PrivilegePasswordRef->refB 期望 gate.ErrApprovalMismatch，实际=%v", err)
	}
	if len(esc.snapshot()) != 0 {
		t.Fatalf("篡改请求严禁执行提权，实际 calls=%d", len(esc.snapshot()))
	}

	// 参数严格匹配的 Round-2 放行。
	res, err := eng.RunPlaybook(ctx, engine.PlaybookRequest{
		Playbook: pb, Targets: []engine.ResolvedTarget{resolved},
		PrivilegeTargetUser: algebraic.Some(userApp), PrivilegePasswordRef: algebraic.Some(refA),
		CallOptions: engine.CallOptions{Approval: algebraic.Some(issueR1())},
	})
	if err != nil || res.Report().Status() != playbook.NodeStatusChanged || len(esc.snapshot()) != 1 {
		t.Fatalf("匹配审批后 RunPlaybook 期望成功 1 次提权: status=%v calls=%d err=%v", res.Report().Status(), len(esc.snapshot()), err)
	}
}

func mustIssuePlaybookApproval(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	pb playbook.Playbook,
	resolved engine.ResolvedTarget,
	userApp option.Username,
	refA secret.Ref,
) engine.ApprovalSubmission {
	t.Helper()
	_, cErr := eng.RunPlaybook(ctx, engine.PlaybookRequest{
		Playbook: pb, Targets: []engine.ResolvedTarget{resolved},
		PrivilegeTargetUser: algebraic.Some(userApp), PrivilegePasswordRef: algebraic.Some(refA),
	})
	ch, ok := engine.ExtractApprovalChallenge(cErr)
	if !errors.Is(cErr, engine.ErrApprovalRequired) || !ok || !ch.IsValid() {
		t.Fatalf("Round-1 期望 ErrApprovalRequired + 挑战信封，实际=%v", cErr)
	}
	sub, sErr := engine.NewApprovalSubmission(security.VerdictAllow, ch.EnvelopeDigest(), algebraic.Some(ch.Envelope()), "ok")
	if sErr != nil {
		t.Fatalf("NewApprovalSubmission: %v", sErr)
	}
	return sub
}

type countingShellProbe struct {
	inner ports.ShellProbePort
	calls atomic.Int32
}

func (p *countingShellProbe) ProbeShell(ctx context.Context, opener ports.SessionOpener) (ports.ShellProbeResult, error) {
	p.calls.Add(1)
	return p.inner.ProbeShell(ctx, opener)
}

// TestEngine_M1Fix_SixLevelInheritanceAndPlaybookShellProbeE2E 验证：
//  1. 全局 DefaultExecution=fish、节点 Execution=None、Playbook Settings.Execution=bash 时，
//     Playbook 步骤生效 bash（证明 Global 绝不经 TargetNode.DefaultProfile 反向遮蔽 PlaybookSettings），
//     而无覆写 Exec 仍正确回退至 Global=fish；
//  2. assembly 注入至 Automation 的 ShellProbe 在未知外层方言提权路径按节点探测缓存 1 次并重投影外层方言。
func TestEngine_M1Fix_SixLevelInheritanceAndPlaybookShellProbeE2E(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	assertGlobalDoesNotShadowPlaybookSettings(t, ctx)
	assertEnginePlaybookShellProbeWired(t, ctx)
}

func assertGlobalDoesNotShadowPlaybookSettings(t *testing.T, ctx context.Context) {
	t.Helper()
	clk, rng, auditClust, auditSink, scopedFS, invStore, dialer := mustM1T4SimBase(t, 20261212)
	profFish := mustLaunchProfile(t, execution.DialectFish, execution.InterpreterFish)
	profBash := mustLaunchProfile(t, execution.DialectPOSIX, execution.InterpreterBash)

	var mu sync.Mutex
	var seen []execution.LaunchProfile
	dialer.onCmd = func(_ context.Context, cmd execution.CommandPlan, _ io.Writer, _ io.Writer) (execution.ExecutionOutcome, error) {
		mu.Lock()
		seen = append(seen, cmd.Profile())
		mu.Unlock()
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	var zeroLocalID ports.LocalIdentityInfo
	eng, err := engine.New(engine.Config{
		Profile: engine.PolicyProfileDirectOperator, Guardrail: engine.DefaultGuardrailConfig(),
		Clock: clk, Entropy: rng.Fork(), AuditSink: auditSink, Reconciler: auditClust,
		ScopedFS: scopedFS, HostTrust: sim.NewSimHostTrust(),
		Env:              sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		InventoryStore:   invStore,
		DefaultExecution: algebraic.Some(profFish), Dialer: dialer,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer closeEngineChecked(t, eng)

	_, nID := seedM1T4ManagedNode(t, ctx, eng, sim.NewSimVault(rng.Fork()), algebraic.None[execution.LaunchProfile](), algebraic.None[inventory.PrivilegePolicy](), algebraic.None[secret.Ref]())
	resolved, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{Target: nID.String()})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	if resolved.NodeExecution().IsSome() || !resolved.EffectiveDefaultProfile().Equal(profFish) {
		t.Fatalf("节点未设 Execution 时 NodeExecution 须为 None 且 EffectiveDefaultProfile 为 fish: nodeExec=%+v eff=%+v", resolved.NodeExecution(), resolved.EffectiveDefaultProfile())
	}

	pbID, _ := playbook.ParsePlaybookID("pb-inherit")
	stepID, _ := playbook.ParseStepID("step-1")
	act, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo hi"})
	st, _ := playbook.NewStep(playbook.StepSpec{ID: stepID, Name: "echo", Action: act})
	settings, _ := playbook.NewPlaybookSettings(playbook.PlaybookSettingsSpec{Execution: algebraic.Some(profBash)})
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Nodes: []inventory.NodeID{nID}})
	pb, _ := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "inherit", OnError: playbook.OnErrorFailFast,
		Target: sel, Settings: algebraic.Some(settings), Steps: algebraic.NewNonEmpty(st),
	})
	if _, err := eng.RunPlaybook(ctx, engine.PlaybookRequest{Playbook: pb, Targets: []engine.ResolvedTarget{resolved}}); err != nil {
		t.Fatalf("RunPlaybook: %v", err)
	}
	if _, err := eng.Exec(ctx, engine.ExecRequest{Target: resolved, Command: "echo fallback"}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || !seen[0].Equal(profBash) || !seen[1].Equal(profFish) {
		t.Fatalf("6 级继承链异常：期望 [PlaybookSettings=bash, ExecFallback=fish]，实际=%+v", seen)
	}
}

func assertEnginePlaybookShellProbeWired(t *testing.T, ctx context.Context) {
	t.Helper()
	clk, rng, auditClust, auditSink, scopedFS, invStore, dialer := mustM1T4SimBase(t, 20261213)
	esc := &spyEscalator{inner: sim.NewSimPrivilegeEscalator()}
	probeOut, err := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectFish, Interpreter: execution.InterpreterFish, OSFamily: "linux", ProbeStage: 2,
	})
	if err != nil {
		t.Fatalf("NewShellProbeResult: %v", err)
	}
	probeSpy := &countingShellProbe{inner: sim.NewSimShellProbe(probeOut)}
	dialer.onCmd = func(_ context.Context, cmd execution.CommandPlan, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		if strings.Contains(cmd.Command(), "XOPS_PRIV=") {
			_, _ = io.WriteString(stdout, "XOPS_PRIV=sudo\n")
		}
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	var zeroLocalID ports.LocalIdentityInfo
	eng, err := engine.New(engine.Config{
		Profile: engine.PolicyProfileDirectOperator, Guardrail: engine.DefaultGuardrailConfig(),
		Clock: clk, Entropy: rng.Fork(), AuditSink: auditSink, Reconciler: auditClust,
		ScopedFS: scopedFS, HostTrust: sim.NewSimHostTrust(),
		Env:                 sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		InventoryStore:      invStore,
		PrivilegeEscalation: esc, ShellProbe: probeSpy, Dialer: dialer,
	})
	if err != nil {
		t.Fatalf("engine.New(probe): %v", err)
	}
	defer closeEngineChecked(t, eng)

	autoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto, NonInteractive: true})
	_, nID := seedM1T4ManagedNode(t, ctx, eng, sim.NewSimVault(rng.Fork()), algebraic.None[execution.LaunchProfile](), algebraic.Some(autoPol), algebraic.None[secret.Ref]())
	resolved, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{Target: nID.String()})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	pbID, _ := playbook.ParsePlaybookID("pb-probe")
	s1ID, _ := playbook.ParseStepID("s1")
	s2ID, _ := playbook.ParseStepID("s2")
	a1, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id"})
	a2, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "whoami"})
	st1, _ := playbook.NewStep(playbook.StepSpec{ID: s1ID, Name: "id", Action: a1})
	st2, _ := playbook.NewStep(playbook.StepSpec{ID: s2ID, Name: "who", Action: a2})
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Nodes: []inventory.NodeID{nID}})
	pb, _ := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "probe", OnError: playbook.OnErrorFailFast,
		Target: sel, Steps: algebraic.NewNonEmpty(st1, st2),
	})
	if _, err := eng.RunPlaybook(ctx, engine.PlaybookRequest{Playbook: pb, Targets: []engine.ResolvedTarget{resolved}}); err != nil {
		t.Fatalf("RunPlaybook(ShellProbe): %v", err)
	}
	calls := esc.snapshot()
	if probeSpy.calls.Load() != 1 || len(calls) != 2 || calls[0].Command().Profile().Dialect() != execution.DialectFish || calls[1].Command().Profile().Dialect() != execution.DialectFish {
		t.Fatalf("Playbook ShellProbe 未注入或未重投影缓存: probeCalls=%d escCalls=%+v", probeSpy.calls.Load(), calls)
	}
}

type failingVaultControl struct {
	status ports.VaultStatus
	err    error
}

func (c *failingVaultControl) Init(context.Context, *secret.SecretBox) error {
	return ports.ErrUnsupported
}
func (c *failingVaultControl) Unlock(context.Context, *secret.SecretBox) error {
	return ports.ErrUnsupported
}
func (c *failingVaultControl) Lock(context.Context) error { return nil }
func (c *failingVaultControl) Status(context.Context) (ports.VaultStatus, error) {
	return c.status, c.err
}

type dynamicVaultRouter struct {
	stores []string
	ctrls  map[string]ports.VaultControlPort
}

func (r *dynamicVaultRouter) ControlledStores() []string { return slices.Clone(r.stores) }
func (r *dynamicVaultRouter) ControlFor(store string) (ports.VaultControlPort, error) {
	ctrl, ok := r.ctrls[store]
	if !ok {
		return nil, ports.ErrNotFound
	}
	return ctrl, nil
}

// TestEngine_M1Fix_VaultControlRouterInventoryAndEscapeCharE2E 验证：
//  1. 仅注入 Config.VaultControlRouter（KnownStores==nil、VaultControl==nil）时，Inventory 写路径通过
//     assembly 接线完成多仓权威聚合，且任一仓 Status 失败时写路径 fail-closed 拒绝；
//  2. InventoryDoctor 正确返回 rep.StoreStatuses 及带双轨 Localized 的 legacy_config_detected；
//  3. SSHPolicyPlan.EscapeChar() 零值安全并精确透传 ^a 与 none。
func TestEngine_M1Fix_VaultControlRouterInventoryAndEscapeCharE2E(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk, rng, auditClust, auditSink, scopedFS, invStore, dialer := mustM1T4SimBase(t, 20261214)
	vault := sim.NewSimVault(rng.Fork())

	stA, _ := ports.NewVaultStatus(ports.VaultStatusSpec{State: ports.VaultStateUnlocked, KnownStores: []string{"store-a", "store-a-extra"}})
	stB, _ := ports.NewVaultStatus(ports.VaultStatusSpec{State: ports.VaultStateLocked, KnownStores: []string{"store-b"}})
	ctrlA := &failingVaultControl{status: stA}
	ctrlB := &failingVaultControl{status: stB}
	router := &dynamicVaultRouter{
		stores: []string{"store-b", "store-a"},
		ctrls:  map[string]ports.VaultControlPort{"store-a": ctrlA, "store-b": ctrlB},
	}

	eng, err := engine.New(engine.Config{
		Profile: engine.PolicyProfileDirectOperator, Guardrail: engine.DefaultGuardrailConfig(),
		Clock: clk, Entropy: rng.Fork(), AuditSink: auditSink, Reconciler: auditClust,
		ScopedFS: scopedFS, HostTrust: sim.NewSimHostTrust(),
		Vault: vault, VaultControlRouter: router, InventoryStore: invStore,
		LegacyConfigDetectedPath: "/home/ops/.xops/xops_config.yaml", Dialer: dialer,
	})
	if err != nil {
		t.Fatalf("engine.New(router): %v", err)
	}
	defer closeEngineChecked(t, eng)

	assertRouterInventoryWriteAndDoctor(t, ctx, eng, vault, ctrlB)
	assertSSHPolicyPlanEscapeChar(t, ctx, eng)
}

func assertRouterInventoryWriteAndDoctor(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	vault *sim.SimVault,
	ctrlB *failingVaultControl,
) {
	t.Helper()
	mustSeedStoreIdentity(t, ctx, eng, vault, "id-a", "store-a")
	mustSeedStoreIdentity(t, ctx, eng, vault, "id-extra", "store-a-extra")

	unkIdent := mustBuildPasswordIdentity(t, "id-unk", "unregistered", "k1")
	if _, err := eng.CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: unkIdent}); !errors.Is(err, inventory.ErrUnknownSecretStore) {
		t.Fatalf("未注册存储期望 ErrUnknownSecretStore，实际=%v", err)
	}

	rep, err := eng.InventoryDoctor(ctx, engine.InventoryDoctorRequest{CheckVaultSecrets: true})
	if err != nil {
		t.Fatalf("InventoryDoctor: %v", err)
	}
	if len(rep.StoreStatuses) != 2 || rep.StoreStatuses["store-a"].State() != engine.VaultStateUnlocked || rep.StoreStatuses["store-b"].State() != engine.VaultStateLocked {
		t.Fatalf("InventoryDoctor.StoreStatuses 失配: %+v", rep.StoreStatuses)
	}
	assertLegacyLocalizedFinding(t, rep.Findings)

	// 任一路由仓 Status 报错时写路径 fail-closed。
	ctrlB.err = ports.ErrVaultLocked
	if _, err := eng.CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: unkIdent}); !errors.Is(err, engine.ErrVaultLocked) {
		t.Fatalf("路由仓 Status 失败期望 fail-closed ErrVaultLocked，实际=%v", err)
	}
	ctrlB.err = nil
}

func mustSeedStoreIdentity(t *testing.T, ctx context.Context, eng *engine.Engine, vault *sim.SimVault, idName, storeName string) {
	t.Helper()
	ref, _ := secret.NewRef(storeName, "login")
	if err := secret.WithBytes([]byte("pw"), func(box *secret.SecretBox) error {
		return vault.PutAndVerify(ctx, ref, box)
	}); err != nil {
		t.Fatalf("PutAndVerify(%s): %v", ref, err)
	}
	ident := mustBuildPasswordIdentity(t, idName, storeName, "login")
	if _, err := eng.CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: ident}); err != nil {
		t.Fatalf("CreateIdentity(%s) 期望多仓聚合放行，实际=%v", storeName, err)
	}
}

func mustBuildPasswordIdentity(t *testing.T, idName, storeName, item string) inventory.Identity {
	t.Helper()
	ref, _ := secret.NewRef(storeName, item)
	iID, _ := inventory.ParseIdentityID(idName)
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthPassword(ref)
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iID, User: user, Auth: auth})
	if err != nil {
		t.Fatalf("NewIdentity(%s): %v", idName, err)
	}
	return ident
}

func assertLegacyLocalizedFinding(t *testing.T, findings []engine.DoctorFinding) {
	t.Helper()
	for _, f := range findings {
		if f.Code != "legacy_config_detected" {
			continue
		}
		msg, ok := f.Localized.Get()
		if !ok || msg.ID() != domi18n.KeyUCDoctorLegacyConfigDetected {
			t.Fatalf("legacy_config_detected 未携带双轨 KeyUCDoctorLegacyConfigDetected: %+v", f)
		}
		return
	}
	t.Fatalf("未返回 legacy_config_detected 诊断项: %+v", findings)
}

func assertSSHPolicyPlanEscapeChar(t *testing.T, ctx context.Context, eng *engine.Engine) {
	t.Helper()
	var zeroPlan engine.SSHPolicyPlan
	if zeroPlan.EscapeChar().IsValid() {
		t.Fatalf("零值 SSHPolicyPlan.EscapeChar() 必须返回无效零值")
	}
	for _, raw := range []string{"^a", "none"} {
		want, err := option.ParseEscapeChar(raw)
		if err != nil {
			t.Fatalf("ParseEscapeChar(%q): %v", raw, err)
		}
		resolved, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{
			Target:     "ops@10.62.0.20:22",
			CLIOptions: option.UnsetOptionLayer().WithEscapeChar(want),
		})
		if err != nil {
			t.Fatalf("ResolveTarget(escape=%q): %v", raw, err)
		}
		sshPlan, err := eng.PlanSSHPolicyActivation(resolved.Policy(), false)
		if err != nil || !sshPlan.EscapeChar().Equal(want) {
			t.Fatalf("SSHPolicyPlan.EscapeChar(%q) 失配: got=%v err=%v", raw, sshPlan.EscapeChar(), err)
		}
	}
}
