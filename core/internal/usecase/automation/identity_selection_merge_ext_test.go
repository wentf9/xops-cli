package automation_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubOpenSSHJumpSource struct {
	vhs    []ports.OpenSSHVirtualHost
	layers map[string]option.OptionLayer
}

func (s *stubOpenSSHJumpSource) ListVirtualHosts(context.Context) ([]ports.OpenSSHVirtualHost, error) {
	return slices.Clone(s.vhs), nil
}

func (s *stubOpenSSHJumpSource) ResolveTier4(_ context.Context, target option.OriginalHostSpec, _ algebraic.Option[netaddr.Endpoint]) (option.OptionLayer, error) {
	if l, ok := s.layers[target.String()]; ok {
		return l, nil
	}
	return option.UnsetOptionLayer(), nil
}

func newPolicyGuardAutomationRig(t *testing.T, overrides security.NodeOverrides, openSSH ports.OpenSSHConfigSource) (*ucauto.Service, *ucinv.Service, func()) {
	t.Helper()
	clock := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(9901)
	bus, err := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 16})
	mustOK(t, err, "NewSystemBus")
	clust := sim.NewSimAuditCluster()
	pid, _ := ports.ParseProcessInstanceID("proc-auto-policy-guard")
	sink, err := clust.NewSink(pid)
	mustOK(t, err, "NewSink")
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackDeny,
		NodeOverrides:     algebraic.Some(overrides),
	})
	mustOK(t, err, "NewGuardrailPolicy")
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clock, Entropy: rng.Fork(),
	})
	mustOK(t, err, "NewGate")
	dialer := newScriptedDialer(clock)
	p, err := pool.NewPool(context.Background(), pool.PoolConfig{Dialer: dialer, Clock: clock, Entropy: rng.Fork(), Bus: bus})
	mustOK(t, err, "NewPool")
	emptyGraph, err := inventory.NewGraph(inventory.GraphSpec{})
	mustOK(t, err, "NewGraph")
	store, err := sim.NewSimInventoryStore(emptyGraph)
	mustOK(t, err, "NewSimInventoryStore")
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{OpenSSH: openSSH, Store: store, Gate: g})
	mustOK(t, err, "NewInventoryService")
	svc, err := ucauto.NewService(ucauto.ServiceConfig{
		Gate: g, Pool: p, Clock: clock, Entropy: rng.Fork(), Inventory: invSvc, SystemBus: bus,
	})
	mustOK(t, err, "NewAutomationService")
	cleanup := func() {
		_ = p.Close()
		bus.Close()
		_ = sink.Close()
	}
	return svc, invSvc, cleanup
}

// TestAutomation_PolicySubjectsEnforcedInGateNodeOverrides 验证 BatchExec 与 RunPlaybook 将全部选中目标的
// PolicySubjects 折入 OperationBinding.NodeIDs，阻断多用户合成 ID、:2222 端口、OpenSSH 虚拟别名与大写 DNS 绕过 node_overrides。
func TestAutomation_PolicySubjectsEnforcedInGateNodeOverrides(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	ruleDenyIP, _ := security.NewNodeOverrideRuleWithFloor("10.9.0.1", security.RiskSafe, security.DecisionKindDeny)
	ruleDenyJump, _ := security.NewNodeOverrideRuleWithFloor("jump-prod", security.RiskSafe, security.DecisionKindDeny)
	ruleDenyDNS, _ := security.NewNodeOverrideRuleWithFloor("prod.example.com", security.RiskSafe, security.DecisionKindDeny)
	ov, err := security.NewNodeOverrides(ruleDenyIP, ruleDenyJump, ruleDenyDNS)
	mustOK(t, err, "NewNodeOverrides")

	vhJump, _ := ports.NewOpenSSHVirtualHost(ports.OpenSSHVirtualHostSpec{Alias: "jump-prod", SourceFile: "/tmp/ssh"})
	uOps, _ := option.ParseUsername("ops")
	hnJump, _ := option.ParseHostNameSpec("10.10.1.5")
	osh := &stubOpenSSHJumpSource{
		vhs: []ports.OpenSSHVirtualHost{vhJump},
		layers: map[string]option.OptionLayer{
			"jump-prod": option.UnsetOptionLayer().WithHostName(hnJump).WithUser(uOps),
		},
	}

	svc, _, cleanup := newPolicyGuardAutomationRig(t, ov, osh)
	defer cleanup()
	cmdPlan := makeCmdPlan(t, "echo hi")

	// 1. BatchExec 多用户非 22 端口 AdHoc 目标（alice@10.9.0.1:2222, bob@10.9.0.1:2222）不得绕过 10.9.0.1 Deny 规则！
	if _, err := svc.BatchExec(ctx, ucauto.BatchExecRequest{
		Selection: algebraic.Some(resolver.SelectionRequest{
			Targets: []string{"alice@10.9.0.1:2222", "bob@10.9.0.1:2222"},
		}),
		Command: cmdPlan,
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("BatchExec 多用户 :2222 不得绕过 10.9.0.1 Deny 规则，实际=%v", err)
	}

	// 2. BatchExec OpenSSH 虚拟主机 jump-prod:2222 不得绕过 jump-prod Deny 规则！
	if _, err := svc.BatchExec(ctx, ucauto.BatchExecRequest{
		Selection: algebraic.Some(resolver.SelectionRequest{
			Targets: []string{"jump-prod:2222"},
		}),
		Command: cmdPlan,
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("BatchExec jump-prod:2222 不得绕过 jump-prod Deny 规则，实际=%v", err)
	}

	// 3. BatchExec 大写 DNS ops@PROD.EXAMPLE.COM 不得绕过 prod.example.com Deny 规则！
	if _, err := svc.BatchExec(ctx, ucauto.BatchExecRequest{
		Selection: algebraic.Some(resolver.SelectionRequest{
			Targets: []string{"ops@PROD.EXAMPLE.COM"},
		}),
		Command: cmdPlan,
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("BatchExec 大写 DNS 不得绕过 prod.example.com Deny 规则，实际=%v", err)
	}

	// 4. RunPlaybook 同样将 PolicySubjects 折入 Gate 绑定，阻断 jump-prod:2222 绕过！
	pbID, _ := playbook.ParsePlaybookID("pb-policy-guard")
	selAll, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	stID, _ := playbook.ParseStepID("s1")
	act, err := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo ok"})
	mustOK(t, err, "NewStepShell")
	step, err := playbook.NewStep(playbook.StepSpec{ID: stID, Name: "s1", Action: act})
	mustOK(t, err, "NewStep")
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "policy guard", OnError: playbook.OnErrorFailFast,
		Target: selAll, Steps: algebraic.NewNonEmpty(step),
	})
	mustOK(t, err, "NewPlaybook")
	if _, err := svc.RunPlaybook(ctx, ucauto.PlaybookRequest{
		Playbook: pb,
		Selection: algebraic.Some(resolver.SelectionRequest{
			Targets: []string{"jump-prod:2222"},
		}),
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("RunPlaybook jump-prod:2222 不得绕过 jump-prod Deny 规则，实际=%v", err)
	}
}

// TestAutomation_UnifiedSelectionMergePreservesTopLevelFields 验证：
// 当 BatchExecRequest / PlaybookRequest 的 Selection 为 Some 时，顶层 ExcludeNodes、ExcludeTags、Targets 与非空 CLIOptions
// 均被干净合并进 SelectionRequest 而绝不静默丢弃，且不篡改调用方切片。
func TestAutomation_UnifiedSelectionMergePreservesTopLevelFields(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rig := newAutoRig(t, autoRigOpts{withInventory: true})
	defer rig.close()
	cmdPlan := makeCmdPlan(t, "echo ok")

	// 1. BatchExec: Selection{All: true} + 顶层 ExcludeNodes(inv-web-1) -> 不得静默丢弃顶层 ExcludeNodes！
	web1ID, _ := inventory.ParseNodeID("inv-web-1")
	if _, err := rig.svc.BatchExec(ctx, ucauto.BatchExecRequest{
		Selection:    algebraic.Some(resolver.SelectionRequest{All: true}),
		ExcludeNodes: []inventory.NodeID{web1ID},
		Command:      cmdPlan,
	}); !errors.Is(err, ucauto.ErrNoTargets) && !errors.Is(err, resolver.ErrNoTargets) {
		t.Fatalf("Selection=Some 时顶层 ExcludeNodes 必须生效并排除 inv-web-1，实际=%v", err)
	}

	// 2. BatchExec: Selection{All: true} + 顶层 ExcludeTags(web) -> 不得静默丢弃顶层 ExcludeTags！
	tagWeb, _ := inventory.ParseTag("web")
	if _, err := rig.svc.BatchExec(ctx, ucauto.BatchExecRequest{
		Selection:   algebraic.Some(resolver.SelectionRequest{All: true}),
		ExcludeTags: []inventory.Tag{tagWeb},
		Command:     cmdPlan,
	}); !errors.Is(err, ucauto.ErrNoTargets) && !errors.Is(err, resolver.ErrNoTargets) {
		t.Fatalf("Selection=Some 时顶层 ExcludeTags 必须生效并排除 inv-web-1，实际=%v", err)
	}

	// 3. BatchExec: Selection{ExcludeNodes: ["extra-2"]} + 顶层 Targets=[extra-1, extra-2] -> 保留 extra-1、排除 extra-2！
	tExtra1 := makeTargetNode(t, "extra-1", "10.99.0.1")
	tExtra2 := makeTargetNode(t, "extra-2", "10.99.0.2")
	repMerge, err := rig.svc.BatchExec(ctx, ucauto.BatchExecRequest{
		Targets:   []ucauto.TargetNode{tExtra1, tExtra2},
		Selection: algebraic.Some(resolver.SelectionRequest{ExcludeNodes: []string{"extra-2"}}),
		Command:   cmdPlan,
	})
	mustOK(t, err, "BatchExec(Selection + top-level Targets)")
	if len(repMerge.Results()) != 1 || repMerge.Results()[0].NodeID().String() != "extra-1" {
		t.Fatalf("Selection=Some 必须合并顶层 Targets 并施加排除: %+v", repMerge.Results())
	}

	// 4. BatchExec: Selection{Targets: ["10.99.0.5"]} + 顶层 CLIOptions(User=ops, Port=2222) -> 合并顶层 CLIOptions 生效！
	uOps, _ := option.ParseUsername("ops")
	repCLI, err := rig.svc.BatchExec(ctx, ucauto.BatchExecRequest{
		Selection:  algebraic.Some(resolver.SelectionRequest{Targets: []string{"10.99.0.5"}}),
		CLIOptions: option.UnsetOptionLayer().WithUser(uOps).WithPort(2222),
		Command:    cmdPlan,
	})
	mustOK(t, err, "BatchExec(Selection + top-level CLIOptions)")
	if len(repCLI.Results()) != 1 || repCLI.Results()[0].NodeID().String() != "adhoc-10.99.0.5-2222" {
		t.Fatalf("顶层 CLIOptions(Port=2222, User=ops) 必须合并进 SelectionRequest: %+v", repCLI.Results())
	}

	// 5. Playbook: Selection{ExcludeNodes: ["extra-2"]} + 顶层 Targets=[extra-1, extra-2] + 顶层 CLIOptions(ForwardAgent=yes) 被拒绝！
	pbID, _ := playbook.ParsePlaybookID("pb-merge-test")
	selAll, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	stID, _ := playbook.ParseStepID("s1")
	act, err := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo ok"})
	mustOK(t, err, "NewStepShell")
	step, err := playbook.NewStep(playbook.StepSpec{ID: stID, Name: "s1", Action: act})
	mustOK(t, err, "NewStep")
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "merge test", OnError: playbook.OnErrorFailFast,
		Target: selAll, Steps: algebraic.NewNonEmpty(step),
	})
	mustOK(t, err, "NewPlaybook")
	pbRes, err := rig.svc.RunPlaybook(ctx, ucauto.PlaybookRequest{
		Playbook:  pb,
		Targets:   []ucauto.TargetNode{tExtra1, tExtra2},
		Selection: algebraic.Some(resolver.SelectionRequest{ExcludeNodes: []string{"extra-2"}}),
	})
	mustOK(t, err, "RunPlaybook(Selection + top-level Targets)")
	if len(pbRes.Report().Nodes()) != 1 || pbRes.Report().Nodes()[0].NodeID().String() != "extra-1" {
		t.Fatalf("Playbook Selection=Some 必须合并顶层 Targets 并施加排除: %+v", pbRes.Report().Nodes())
	}
	if _, faErr := rig.svc.RunPlaybook(ctx, ucauto.PlaybookRequest{
		Playbook:   pb,
		Selection:  algebraic.Some(resolver.SelectionRequest{All: true}),
		CLIOptions: option.UnsetOptionLayer().WithForwardAgent(true),
	}); !errors.Is(faErr, ucauto.ErrInvalidRequest) {
		t.Fatalf("Playbook Selection=Some 时顶层 CLIOptions(ForwardAgent=true) 必须被拒绝，实际=%v", faErr)
	}
}
