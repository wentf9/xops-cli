package automation_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

func newPlaybookForwardX11Rig(t *testing.T, disallowX11 bool) (*automation.Service, *ucinv.Service, *sim.SimDiagnosticSink, *forwardAgentRecordingDialer, func()) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261212)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile:   gate.PolicyProfileDirectOperator,
		Policy:    pol,
		AuditSink: auditSink,
		Clock:     clk,
		Entropy:   rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	recDialer := &forwardAgentRecordingDialer{inner: sim.NewSimDialer(clk, rng.Fork())}
	p, err := pool.NewPool(context.Background(), pool.PoolConfig{Dialer: recDialer, Clock: clk, Entropy: rng.Fork()})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	hID, _ := inventory.ParseHostID("h-x11")
	ep, _ := netaddr.ParseEndpoint("10.91.0.10:22")
	hostObj, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	idID, _ := inventory.ParseIdentityID("id-x11")
	uOps, _ := option.ParseUsername("ops")
	authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	identObj, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idID, User: uOps, Auth: authAg})
	nID, _ := inventory.ParseNodeID("web-x11")
	tagWeb, _ := inventory.ParseTag("web")
	nodeObj, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.Some(idID), Tags: []inventory.Tag{tagWeb}, Origin: inventory.NewOriginManaged(),
	})
	graph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hostObj}, Identities: []inventory.Identity{identObj}, Nodes: []inventory.Node{nodeObj},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	invStore, err := sim.NewSimInventoryStore(graph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	diagSink := sim.NewSimDiagnosticSink()
	var zeroLocalID ports.LocalIdentityInfo
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store:          invStore,
		Gate:           g,
		Env:            sim.NewSimEnvPort(map[string]string{"USER": "ops", "DISPLAY": ":0"}, zeroLocalID),
		GlobalOptions:  option.UnsetOptionLayer().WithForwardX11(true).WithForwardX11Trusted(true),
		Clock:          clk,
		Entropy:        rng.Fork(),
		DiagnosticSink: diagSink,
	})
	if err != nil {
		t.Fatalf("ucinv.NewService: %v", err)
	}
	autoSvc, err := automation.NewService(automation.ServiceConfig{
		Gate:               g,
		Pool:               p,
		Inventory:          invSvc,
		ScopedFS:           sim.NewSimScopedRootFS(clk),
		Clock:              clk,
		Entropy:            rng.Fork(),
		DiagnosticSink:     diagSink,
		DisallowForwardX11: disallowX11,
	})
	if err != nil {
		t.Fatalf("automation.NewService: %v", err)
	}
	cleanup := func() { _ = p.Close() }
	return autoSvc, invSvc, diagSink, recDialer, cleanup
}

func hasForwardX11ClipDiag(recs []ports.DiagnosticRecord) bool {
	for _, r := range recs {
		if strings.Contains(r.Message(), "ForwardX11") && strings.Contains(r.Message(), "clipped") {
			return true
		}
	}
	return false
}

func TestAutomation_PlaybookForwardX11ClipAndExplicitReject(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	autoSvc, _, diagSink, dialer, cleanup := newPlaybookForwardX11Rig(t, false)
	defer cleanup()

	pb := mustSimplePlaybook(t)
	for _, cliOpts := range []option.OptionLayer{
		option.UnsetOptionLayer().WithForwardX11(true),
		option.UnsetOptionLayer().WithForwardX11(true).WithForwardX11Trusted(true),
	} {
		if _, err := autoSvc.RunPlaybook(ctx, automation.PlaybookRequest{Playbook: pb, CLIOptions: cliOpts}); !errors.Is(err, automation.ErrInvalidRequest) || !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("Playbook explicit ForwardX11 expected ErrInvalidRequest+ErrUnsupported, got %v", err)
		}
		if _, err := autoSvc.RunPlaybook(ctx, automation.PlaybookRequest{
			Playbook: pb,
			Selection: algebraic.Some(resolver.SelectionRequest{
				Nodes:      []string{"web-x11"},
				CLIOptions: cliOpts,
			}),
		}); !errors.Is(err, automation.ErrInvalidRequest) || !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("Playbook Selection.CLIOptions ForwardX11 expected ErrInvalidRequest+ErrUnsupported, got %v", err)
		}
	}
	if dialer.count() != 0 {
		t.Fatalf("Playbook explicit ForwardX11 rejection must perform 0 dials, got %d", dialer.count())
	}

	res, err := autoSvc.RunPlaybook(ctx, automation.PlaybookRequest{Playbook: pb})
	if err != nil || !res.IsValid() || res.Aborted() || res.HasUnknownOutcome() {
		t.Fatalf("Playbook inherited ForwardX11 clipping expected success, got err=%v res=%+v", err, res)
	}
	if hops := dialer.snapshotHops(); len(hops) == 0 || hops[0].Transport().ForwardX11() || hops[0].Transport().ForwardX11Trusted() {
		t.Fatalf("Playbook dialed hop must have ForwardX11 stripped, got hops=%+v", hops)
	}
	if !hasForwardX11ClipDiag(diagSink.Records()) {
		t.Fatalf("expected ForwardX11 clipped diagnostic, got %+v", diagSink.Records())
	}

	assertPreResolvedPlaybookForwardX11Clip(t, ctx, pb)
	assertBatchExecDisallowForwardX11(t, ctx)
}

func assertPreResolvedPlaybookForwardX11Clip(t *testing.T, ctx context.Context, pb playbook.Playbook) {
	t.Helper()
	autoSvc, invSvc, diagSink, dialer, cleanup := newPlaybookForwardX11Rig(t, false)
	defer cleanup()

	preResolved, err := invSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "web-x11"})
	if err != nil || !preResolved.Policy().ForwardX11() || !preResolved.Policy().ForwardX11Trusted() {
		t.Fatalf("pre-resolved target expected ForwardX11=true,Trusted=true, got err=%v fx11=%v tr=%v",
			err, preResolved.Policy().ForwardX11(), preResolved.Policy().ForwardX11Trusted())
	}
	nid, _ := inventory.ParseNodeID("web-x11")
	tagWeb, _ := inventory.ParseTag("web")
	tn, err := automation.NewTargetNode(automation.TargetNodeSpec{NodeID: nid, Plan: preResolved.Plan(), Tags: []inventory.Tag{tagWeb}})
	if err != nil {
		t.Fatalf("NewTargetNode: %v", err)
	}
	res, err := autoSvc.RunPlaybook(ctx, automation.PlaybookRequest{Playbook: pb, Targets: []automation.TargetNode{tn}})
	if err != nil || !res.IsValid() || res.Aborted() {
		t.Fatalf("pre-resolved TargetNode Playbook failed: err=%v res=%+v", err, res)
	}
	if hops := dialer.snapshotHops(); len(hops) == 0 || hops[0].Transport().ForwardX11() || hops[0].Transport().ForwardX11Trusted() {
		t.Fatalf("pre-resolved TargetNode dialed hop must strip ForwardX11, got hops=%+v", hops)
	}
	if !hasForwardX11ClipDiag(diagSink.Records()) {
		t.Fatalf("pre-resolved TargetNode expected ForwardX11 clipped diagnostic, got %+v", diagSink.Records())
	}
}

func assertBatchExecDisallowForwardX11(t *testing.T, ctx context.Context) {
	t.Helper()
	autoSvc, _, diagSink, dialer, cleanup := newPlaybookForwardX11Rig(t, true)
	defer cleanup()

	tagWeb, _ := inventory.ParseTag("web")
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Tags: []inventory.Tag{tagWeb}})
	cmdPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan: %v", err)
	}
	if _, err := autoSvc.BatchExec(ctx, automation.BatchExecRequest{
		Selector:   algebraic.Some(sel),
		CLIOptions: option.UnsetOptionLayer().WithForwardX11(true),
		Command:    cmdPlan,
	}); !errors.Is(err, automation.ErrInvalidRequest) || !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("DisallowForwardX11 BatchExec explicit ForwardX11 expected ErrInvalidRequest+ErrUnsupported, got %v", err)
	}
	if dialer.count() != 0 {
		t.Fatalf("DisallowForwardX11 explicit reject must do 0 dials, got %d", dialer.count())
	}
	rep, err := autoSvc.BatchExec(ctx, automation.BatchExecRequest{
		Selector: algebraic.Some(sel),
		Command:  cmdPlan,
	})
	if err != nil || rep.FailedCount() != 0 {
		t.Fatalf("DisallowForwardX11 BatchExec inherited clipping failed: err=%v failed=%d", err, rep.FailedCount())
	}
	if hops := dialer.snapshotHops(); len(hops) == 0 || hops[0].Transport().ForwardX11() || hops[0].Transport().ForwardX11Trusted() {
		t.Fatalf("DisallowForwardX11 BatchExec hop must have ForwardX11 clipped, got hops=%+v", hops)
	}
	if !hasForwardX11ClipDiag(diagSink.Records()) {
		t.Fatalf("DisallowForwardX11 BatchExec expected ForwardX11 clipped diagnostic, got %+v", diagSink.Records())
	}
}
