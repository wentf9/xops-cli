package engine_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestEngine_ADR021_PreResolvedNon22AdHocHonorsNodeOverrides 端到端回归测试（ADR-021 P2 评审 Minor #1）：
// 验证经 Engine.ResolveTarget 预解析得到的非 22 端口 AdHoc 目标（合成 NodeID 为 adhoc-10.88.1.9-2222），
// 直接通过 BatchExecRequest.Targets / PlaybookRequest.Targets 传入时，仍经 PolicySubjects 命中针对
// "10.88.1.9" 的 guardrail.node_overrides 显式 Deny 规则（绝不漏拦截），而未命中规则的同端口目标正常放行。
func TestEngine_ADR021_PreResolvedNon22AdHocHonorsNodeOverrides(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261223)
	auditClust := sim.NewSimAuditCluster()
	auditSink, _ := auditClust.NewSinkFromEntropy(rng.Fork())
	invStore, _ := sim.NewSimInventoryStore(inventory.EmptyGraph())

	denyRule, err := security.NewNodeOverrideRuleWithFloor("10.88.1.9", security.RiskSafe, security.DecisionKindDeny)
	if err != nil {
		t.Fatalf("NewNodeOverrideRuleWithFloor: %v", err)
	}
	overrides, err := security.NewNodeOverrides(denyRule)
	if err != nil {
		t.Fatalf("NewNodeOverrides: %v", err)
	}
	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskDangerous
	gCfg.NodeOverrides = algebraic.Some(overrides)
	var zeroID ports.LocalIdentityInfo

	eng, err := engine.New(engine.Config{
		Profile:        engine.PolicyProfileDirectOperator,
		Guardrail:      gCfg,
		Clock:          clk,
		Entropy:        rng.Fork(),
		AuditSink:      auditSink,
		ScopedFS:       sim.NewSimScopedRootFS(clk),
		HostTrust:      sim.NewSimHostTrust(),
		Env:            sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroID),
		InventoryStore: invStore,
		Dialer:         sim.NewSimDialer(clk, rng.Fork()),
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer closeEngineChecked(t, eng)

	deniedRT, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "ops@10.88.1.9:2222"})
	if err != nil {
		t.Fatalf("ResolveTarget(denied): %v", err)
	}
	allowedRT, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "ops@10.88.1.10:2222"})
	if err != nil {
		t.Fatalf("ResolveTarget(allowed): %v", err)
	}

	cmdPlan, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "echo check",
	})
	// 1. BatchExec 传入预解析非 22 端口被禁目标 -> 必被 node_overrides 拦截。
	if _, err := eng.BatchExec(ctx, engine.BatchExecRequest{
		Targets: []engine.ResolvedTarget{deniedRT},
		Command: cmdPlan,
	}); !errors.Is(err, engine.ErrAuthorizationDenied) {
		t.Fatalf("BatchExec 预解析非 22 端口 AdHoc 目标期望命中 node_overrides 返回 ErrAuthorizationDenied，实际=%v", err)
	}
	// 对照：未命中规则的同端口目标正常执行成功。
	if rep, err := eng.BatchExec(ctx, engine.BatchExecRequest{
		Targets: []engine.ResolvedTarget{allowedRT},
		Command: cmdPlan,
	}); err != nil || len(rep.Results()) != 1 || !rep.Results()[0].Succeeded() {
		t.Fatalf("BatchExec 未命中拦截规则的非 22 端口目标期望成功: err=%v rep=%+v", err, rep)
	}

	// 2. RunPlaybook 传入预解析非 22 端口被禁目标 -> 同样必被 node_overrides 拦截。
	stID, _ := playbook.ParseStepID("s1")
	shAct, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo pb-check"})
	st, _ := playbook.NewStep(playbook.StepSpec{ID: stID, Name: "s1", Action: shAct})
	pbID, _ := playbook.ParsePlaybookID("pb-node-override")
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	pb, _ := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "pb-node-override", OnError: playbook.OnErrorFailFast,
		Target: sel, Steps: algebraic.NewNonEmpty(st),
	})
	if _, err := eng.RunPlaybook(ctx, engine.PlaybookRequest{
		Playbook: pb,
		Targets:  []engine.ResolvedTarget{deniedRT},
	}); !errors.Is(err, engine.ErrAuthorizationDenied) {
		t.Fatalf("RunPlaybook 预解析非 22 端口 AdHoc 目标期望命中 node_overrides 返回 ErrAuthorizationDenied，实际=%v", err)
	}
	if res, err := eng.RunPlaybook(ctx, engine.PlaybookRequest{
		Playbook: pb,
		Targets:  []engine.ResolvedTarget{allowedRT},
	}); err != nil || !res.IsValid() || res.Aborted() {
		t.Fatalf("RunPlaybook 未命中拦截规则的非 22 端口目标期望成功: err=%v res=%+v", err, res)
	}
}
