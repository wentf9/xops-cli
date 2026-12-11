package engine_test

import (
	"context"
	"errors"
	"io"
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
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type autoAdvanceClock struct {
	*sim.SimClock
	mu     sync.Mutex
	sleeps []time.Duration
}

func (c *autoAdvanceClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.sleeps = append(c.sleeps, d)
	c.mu.Unlock()
	if d > 0 {
		c.Advance(d)
	}
	return nil
}

func (c *autoAdvanceClock) recordedSleeps() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.sleeps...)
}

type spyEscalator struct {
	inner *sim.SimPrivilegeEscalator
	mu    sync.Mutex
	reqs  []ports.PrivilegeRequest
}

func (s *spyEscalator) RunPrivileged(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	s.mu.Lock()
	s.reqs = append(s.reqs, req)
	s.mu.Unlock()
	return s.inner.RunPrivileged(ctx, opener, req, password, streams)
}

func (s *spyEscalator) snapshot() []ports.PrivilegeRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]ports.PrivilegeRequest(nil), s.reqs...)
}

func mustLaunchProfile(t *testing.T, d execution.LaunchDialect, interp execution.Interpreter) execution.LaunchProfile {
	t.Helper()
	p, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(d), Interpreter: interp, Login: execution.LoginModeInherit,
	})
	if err != nil {
		t.Fatalf("NewLaunchProfile(%v, %v): %v", d, interp, err)
	}
	return p
}

func seedM1T4ManagedNode(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	vault *sim.SimVault,
	nodeExec algebraic.Option[execution.LaunchProfile],
	priv algebraic.Option[inventory.PrivilegePolicy],
	privPassRef algebraic.Option[secret.Ref],
) (inventory.HostID, inventory.NodeID) {
	t.Helper()
	if ref, ok := privPassRef.Get(); ok {
		if err := secret.WithBytes([]byte("priv-pass-42"), func(box *secret.SecretBox) error {
			return vault.PutAndVerify(ctx, ref, box)
		}); err != nil {
			t.Fatalf("PutAndVerify(priv): %v", err)
		}
	}
	hID, _ := inventory.ParseHostID("host-db")
	ep, _ := netaddr.ParseEndpoint("10.61.0.10:22")
	a1, _ := inventory.ParseAlias("db-primary")
	a2, _ := inventory.ParseAlias("pg-main")
	hostObj, err := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep, Aliases: []inventory.Alias{a1, a2}})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	if _, err := eng.Inventory().CreateHost(ctx, engine.HostMutationRequest{Host: hostObj}); err != nil {
		t.Fatalf("CreateHost: %v", err)
	}
	iID, _ := inventory.ParseIdentityID("id-prompt-pw")
	user, _ := option.ParseUsername("ops")
	identObj, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iID, User: user, Auth: inventory.NewAuthPasswordPrompt()})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	if _, err := eng.Inventory().CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: identObj}); err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	nID, _ := inventory.ParseNodeID("node-db")
	nodeObj, err := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.Some(iID), Origin: inventory.NewOriginManaged(),
		Execution: nodeExec, Privilege: priv, PrivilegePasswordRef: privPassRef,
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	if _, err := eng.Inventory().CreateNode(ctx, engine.NodeMutationRequest{Node: nodeObj}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	return hID, nID
}

func TestEngine_HostAliasesResolvedMetaAndPrivilegeProbe(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk, rng, auditClust, auditSink, scopedFS, invStore, dialer := mustM1T4SimBase(t, 20261203)
	vault := sim.NewSimVault(rng.Fork())
	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword([]byte("priv-pass-42"))
	esc := &spyEscalator{inner: simEsc}

	profGlobal := mustLaunchProfile(t, execution.DialectPOSIX, execution.InterpreterZsh)
	profNode := mustLaunchProfile(t, execution.DialectFish, execution.InterpreterFish)
	privAuto, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy(auto): %v", err)
	}
	passRef, _ := secret.NewRef("vault", "db-priv")

	dialer.onCmd = func(_ context.Context, cmd execution.CommandPlan, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		if strings.Contains(cmd.Command(), "XOPS_PRIV=") {
			_, _ = io.WriteString(stdout, "XOPS_PRIV=doas\n")
		}
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}

	var zeroLocalID ports.LocalIdentityInfo
	var zeroProbe ports.ShellProbeResult
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  engine.DefaultGuardrailConfig(),
			AuditSink:  auditSink,
			Reconciler: auditClust,
		},
		Runtime: engine.RuntimeConfig{
			Clock:    clk,
			Entropy:  rng.Fork(),
			ScopedFS: scopedFS,
			Env:      sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		},
		Vault: engine.VaultConfig{
			Vault:       vault,
			Control:     vault,
			KnownStores: []string{"vault"},
		},
		Storage: engine.StorageConfig{
			InventoryStore:   invStore,
			DefaultExecution: algebraic.Some(profGlobal),
		},
		Network: engine.NetworkConfig{
			HostTrust:           sim.NewSimHostTrust(),
			PrivilegeEscalation: esc,
			ShellProbe:          sim.NewSimShellProbe(zeroProbe),
			Dialer:              dialer,
		},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer closeEngineChecked(t, eng)

	hID, _ := seedM1T4ManagedNode(t, ctx, eng, vault, algebraic.Some(profNode), algebraic.Some(privAuto), algebraic.Some(passRef))
	assertLookupHostAliases(t, ctx, eng, hID)

	resolved, err := eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "node-db"})
	if err != nil {
		t.Fatalf("ResolveTarget(node-db): %v", err)
	}
	assertResolvedTargetPrivilegeMeta(t, resolved, profNode, passRef)
	assertProbeAndExecPrivilegedAuto(t, ctx, eng, resolved, profNode, esc)
}

func assertLookupHostAliases(t *testing.T, ctx context.Context, eng *engine.Engine, hID inventory.HostID) {
	t.Helper()
	for _, key := range []string{"host-db", "db-primary", "pg-main"} {
		h, _, err := eng.Inventory().LookupHost(ctx, key, engine.InventoryQueryRequest{})
		if err != nil || !h.ID().Equal(hID) {
			t.Fatalf("LookupHost(%q) 期望 %s，实际 host=%+v err=%v", key, hID, h, err)
		}
	}
	if _, _, err := eng.Inventory().LookupHost(ctx, "no-such-alias", engine.InventoryQueryRequest{}); !errors.Is(err, engine.ErrNotFound) {
		t.Fatalf("LookupHost(unknown) 期望 ErrNotFound，实际=%v", err)
	}
	if _, _, err := eng.Inventory().LookupHost(ctx, "   ", engine.InventoryQueryRequest{}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("LookupHost(empty) 期望 ErrInvalidRequest，实际=%v", err)
	}
}

func assertResolvedTargetPrivilegeMeta(t *testing.T, resolved engine.ResolvedTarget, profNode execution.LaunchProfile, passRef secret.Ref) {
	t.Helper()
	if p, ok := resolved.Privilege().Get(); !ok || p.Method() != inventory.PrivilegePolicyAuto {
		t.Fatalf("ResolvedTarget.Privilege() 失配: (%+v, %v)", p, ok)
	}
	if r, ok := resolved.PrivilegePasswordRef().Get(); !ok || !r.Equal(passRef) {
		t.Fatalf("ResolvedTarget.PrivilegePasswordRef() 失配: (%+v, %v)", r, ok)
	}
	if !resolved.EffectiveDefaultProfile().Equal(profNode) {
		t.Fatalf("ResolvedTarget.EffectiveDefaultProfile() = %+v，期望 Node 层 %+v", resolved.EffectiveDefaultProfile(), profNode)
	}
}

func assertProbeAndExecPrivilegedAuto(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	resolved engine.ResolvedTarget,
	profNode execution.LaunchProfile,
	esc *spyEscalator,
) {
	t.Helper()
	method, err := eng.Session().ProbePrivilegeMethod(ctx, engine.ProbeShellRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{Target: resolved}},
	})
	if err != nil || method != engine.PrivilegeMethodDoas {
		t.Fatalf("ProbePrivilegeMethod 期望 doas，实际=(%v, %v)", method, err)
	}
	rawCmd, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id",
	})
	if out, err := eng.Session().ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{Target: resolved}},
		Command:    algebraic.Some(rawCmd),
	}); err != nil || out.Kind() != execution.OutcomeKindCompleted {
		t.Fatalf("ExecPrivileged(inherited auto) 失败: out=%#v err=%v", out, err)
	}
	calls := esc.snapshot()
	if len(calls) != 1 || calls[0].Method() != ports.PrivilegeMethodDoas || !calls[0].Command().Profile().Equal(profNode) {
		t.Fatalf("ExecPrivileged 未解析为 doas+NodeProfile: %+v", calls)
	}
}

func TestEngine_SixLevelExecutionPlaybookPrivilegeAndSafeRetry(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rawClk, rng, auditClust, auditSink, scopedFS, invStore, dialer := mustM1T4SimBase(t, 20261204)
	clk := &autoAdvanceClock{SimClock: rawClk}
	vault := sim.NewSimVault(rng.Fork())
	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword([]byte("priv-pass-42"))
	esc := &spyEscalator{inner: simEsc}

	profGlobal := mustLaunchProfile(t, execution.DialectPOSIX, execution.InterpreterZsh)
	profNode := mustLaunchProfile(t, execution.DialectFish, execution.InterpreterFish)
	profSettings := mustLaunchProfile(t, execution.DialectPOSIX, execution.InterpreterBash)
	profStep := mustLaunchProfile(t, execution.DialectPOSIX, execution.InterpreterSH)
	profCLI := mustLaunchProfile(t, execution.DialectCsh, execution.InterpreterCsh)
	privSuPat, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySu, PromptPattern: algebraic.Some(`(?i)custom-su:`),
	})
	passRef, _ := secret.NewRef("vault", "pb-priv")

	var mu sync.Mutex
	var seenProfiles []execution.LaunchProfile
	var transientCalls, unknownCalls atomic.Int32
	dialer.onCmd = func(_ context.Context, cmd execution.CommandPlan, _ io.Writer, _ io.Writer) (execution.ExecutionOutcome, error) {
		mu.Lock()
		seenProfiles = append(seenProfiles, cmd.Profile())
		mu.Unlock()
		switch cmd.Command() {
		case "flaky-cmd":
			if transientCalls.Add(1) == 1 {
				return execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
			}
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		case "unknown-cmd":
			unknownCalls.Add(1)
			return execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, "transport_lost", "dropped")
		default:
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		}
	}

	var zeroLocalID ports.LocalIdentityInfo
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  engine.DefaultGuardrailConfig(),
			AuditSink:  auditSink,
			Reconciler: auditClust,
		},
		Runtime: engine.RuntimeConfig{
			Clock:    clk,
			Entropy:  rng.Fork(),
			ScopedFS: scopedFS,
			Env:      sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		},
		Vault: engine.VaultConfig{
			Vault:       vault,
			Control:     vault,
			KnownStores: []string{"vault"},
		},
		Storage: engine.StorageConfig{
			InventoryStore:   invStore,
			DefaultExecution: algebraic.Some(profGlobal),
		},
		Network: engine.NetworkConfig{
			HostTrust:           sim.NewSimHostTrust(),
			PrivilegeEscalation: esc,
			Dialer:              dialer,
		},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer closeEngineChecked(t, eng)

	_, nID := seedM1T4ManagedNode(t, ctx, eng, vault, algebraic.Some(profNode), algebraic.Some(privSuPat), algebraic.Some(passRef))
	resolved, err := eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "node-db"})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}

	assertExecProfileInheritance(t, ctx, eng, resolved, profGlobal, profNode, profCLI, &mu, &seenProfiles)
	assertPlaybookPrivAndSafeRetries(t, ctx, eng, clk, resolved, nID, profSettings, profStep, esc, simEsc, &transientCalls, &unknownCalls)
}

func assertPlaybookPrivAndSafeRetries(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	clk *autoAdvanceClock,
	resolved engine.ResolvedTarget,
	nID inventory.NodeID,
	profSettings, profStep execution.LaunchProfile,
	esc *spyEscalator,
	simEsc *sim.SimPrivilegeEscalator,
	transientCalls, unknownCalls *atomic.Int32,
) {
	t.Helper()
	pb := mustM1T4RetryAndPrivPlaybook(t, nID, profSettings, profStep)
	targetUser, _ := option.ParseUsername("admin")
	res, err := eng.Automation().RunPlaybook(ctx, engine.PlaybookRequest{
		Playbook: pb, Targets: []engine.ResolvedTarget{resolved}, UseNodePrivilegeFallback: true,
		PrivilegeTargetUser: algebraic.Some(targetUser),
	})
	if err != nil || res.Report().Status() != playbook.NodeStatusChanged {
		t.Fatalf("RunPlaybook(priv+retry) 失败: status=%v err=%v", res.Report().Status(), err)
	}
	if transientCalls.Load() != 2 || len(clk.recordedSleeps()) != 1 || clk.recordedSleeps()[0] != 5*time.Second {
		t.Fatalf("期望 flaky-cmd 重试至第 2 次并虚拟休眠 5s，实际 calls=%d sleeps=%v", transientCalls.Load(), clk.recordedSleeps())
	}
	calls := esc.snapshot()
	if len(calls) != 1 || calls[0].Method() != ports.PrivilegeMethodSu || !calls[0].Command().Profile().Equal(profStep) {
		t.Fatalf("Playbook 提权调用异常: %+v", calls)
	}
	if pat, ok := simEsc.LastPromptPattern().Get(); !ok || pat != `(?i)custom-su:` {
		t.Fatalf("Playbook 节点 PromptPattern 未透传: (%q, %v)", pat, ok)
	}

	pbUnk := mustM1T4UnknownRetryPlaybook(t, nID)
	if _, err := eng.Automation().RunPlaybook(ctx, engine.PlaybookRequest{Playbook: pbUnk, Targets: []engine.ResolvedTarget{resolved}}); !errors.Is(err, engine.ErrOutcomeUnknown) {
		t.Fatalf("OutcomeUnknown Playbook 期望 ErrOutcomeUnknown，实际=%v", err)
	}
	if unknownCalls.Load() != 1 {
		t.Fatalf("OutcomeUnknown 严禁自动重试，期望 1 次，实际=%d", unknownCalls.Load())
	}
}

func assertExecProfileInheritance(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	resolved engine.ResolvedTarget,
	profGlobal, profNode, profCLI execution.LaunchProfile,
	mu *sync.Mutex,
	seen *[]execution.LaunchProfile,
) {
	t.Helper()
	gotP, err := eng.Session().ResolveExecutionProfile(engine.ExecutionInheritanceSpec{})
	if err != nil || !gotP.Equal(profGlobal) {
		t.Fatalf("ResolveExecutionProfile(empty) 期望 Global %+v，实际=(%+v, %v)", profGlobal, gotP, err)
	}
	for _, req := range []engine.ExecRequest{
		{TargetSpec: "ops@10.61.0.99:22", Command: "echo g"},
		{Target: resolved, Command: "echo n"},
		{Target: resolved, Command: "echo c", ExecutionOverride: algebraic.Some(profCLI)},
	} {
		if _, err := eng.Session().Exec(ctx, req); err != nil {
			t.Fatalf("Exec(%q): %v", req.Command, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(*seen) < 3 || !(*seen)[0].Equal(profGlobal) || !(*seen)[1].Equal(profNode) || !(*seen)[2].Equal(profCLI) {
		t.Fatalf("Exec 继承顺序异常: got=%+v", *seen)
	}
}

func mustM1T4RetryAndPrivPlaybook(t *testing.T, nID inventory.NodeID, profSettings, profStep execution.LaunchProfile) playbook.Playbook {
	t.Helper()
	pbID, _ := playbook.ParsePlaybookID("pb-m1t4")
	s1ID, _ := playbook.ParseStepID("step-retry")
	s2ID, _ := playbook.ParseStepID("step-priv")
	privNone, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})
	a1, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "flaky-cmd", Privilege: algebraic.Some(privNone)})
	a2, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "id", Profile: algebraic.Some(profStep)})
	st1, err := playbook.NewStep(playbook.StepSpec{
		ID: s1ID, Name: "retry", Action: a1, Retries: 2,
		RetryDelay: algebraic.Some(algebraic.FromStdDuration(5 * time.Second)),
	})
	if err != nil {
		t.Fatalf("NewStep(retry): %v", err)
	}
	st2, err := playbook.NewStep(playbook.StepSpec{ID: s2ID, Name: "priv", Action: a2})
	if err != nil {
		t.Fatalf("NewStep(priv): %v", err)
	}
	settings, err := playbook.NewPlaybookSettings(playbook.PlaybookSettingsSpec{Execution: algebraic.Some(profSettings)})
	if err != nil {
		t.Fatalf("NewPlaybookSettings: %v", err)
	}
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Nodes: []inventory.NodeID{nID}})
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "m1t4",
		OnError: playbook.OnErrorFailFast, Target: sel, Settings: algebraic.Some(settings),
		Steps: algebraic.NewNonEmpty(st1, st2),
	})
	if err != nil {
		t.Fatalf("NewPlaybook: %v", err)
	}
	return pb
}

func mustM1T4UnknownRetryPlaybook(t *testing.T, nID inventory.NodeID) playbook.Playbook {
	t.Helper()
	pbID, _ := playbook.ParsePlaybookID("pb-unk")
	sID, _ := playbook.ParseStepID("step-unk")
	privNone, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})
	act, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "unknown-cmd", Privilege: algebraic.Some(privNone)})
	st, _ := playbook.NewStep(playbook.StepSpec{
		ID: sID, Name: "unk", Action: act, Retries: 3,
		RetryDelay: algebraic.Some(algebraic.FromStdDuration(2 * time.Second)),
	})
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Nodes: []inventory.NodeID{nID}})
	pb, _ := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "unk",
		OnError: playbook.OnErrorFailFast, Target: sel, Steps: algebraic.NewNonEmpty(st),
	})
	return pb
}
