package tools

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

func newTestExecRegistry(t *testing.T) *Registry {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261128)
	auditSink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = auditSink.Close() })
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	reg, err := NewRegistry(RegistryConfig{Gate: g})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return reg
}

func assertOutcomeUnknownError(t *testing.T, got error, wantKey domi18n.MessageID, wantSubs []string) {
	t.Helper()
	if !errors.Is(got, protocol.ErrOutcomeUnknown) {
		t.Fatalf("期望 errors.Is(protocol.ErrOutcomeUnknown)，实际=%v", got)
	}
	if id, ok := domi18n.ErrorID(got); !ok || id != wantKey {
		t.Fatalf("ErrorID 期望 %q，实际 ok=%v id=%q", wantKey, ok, id)
	}
	code, payload := protocol.ClassifyError(got)
	if code != protocol.CodeUncertainOutcome || !payload.Uncertain {
		t.Fatalf("ClassifyError 期望 CodeUncertainOutcome & Uncertain=true，实际 code=%d payload=%+v", code, payload)
	}
	for _, sub := range wantSubs {
		if !strings.Contains(got.Error(), sub) || !strings.Contains(payload.Message, sub) {
			t.Fatalf("缺少禁止自动重试语义 %q: err=%q payload=%q", sub, got.Error(), payload.Message)
		}
	}
}

func TestCheckExecOutcomeError_PreservesOutcomeUnknownNoRetrySemantics(t *testing.T) {
	reg := newTestExecRegistry(t)
	unkWithReason, err := execution.NewOutcomeUnknown(execution.ExecPhaseRunning, "disconnect_mid_flight", "peer closed channel")
	if err != nil {
		t.Fatalf("NewOutcomeUnknown(reason): %v", err)
	}
	unkNoReason, err := execution.NewOutcomeUnknown(execution.ExecPhaseRunning, "timeout_after_start", "")
	if err != nil {
		t.Fatalf("NewOutcomeUnknown(no reason): %v", err)
	}
	cases := []struct {
		name     string
		out      execution.ExecutionOutcome
		execErr  error
		wantKey  domi18n.MessageID
		wantSubs []string
	}{
		{
			name:     "with_exec_err",
			out:      unkWithReason,
			execErr:  ports.ErrDialFailed,
			wantKey:  domi18n.KeyMCPProtoOutcomeUnkDetail,
			wantSubs: []string{"remote execution outcome is unknown", "automatic retry is forbidden", "disconnect_mid_flight", ports.ErrDialFailed.Error()},
		},
		{
			name:     "without_exec_err_with_reason",
			out:      unkWithReason,
			execErr:  nil,
			wantKey:  domi18n.KeyMCPProtoOutcomeUnkReason,
			wantSubs: []string{"remote execution outcome is unknown", "automatic retry is forbidden", "disconnect_mid_flight", "peer closed channel"},
		},
		{
			name:     "without_exec_err_no_reason",
			out:      unkNoReason,
			execErr:  nil,
			wantKey:  domi18n.KeyMCPProtoOutcomeUnkDetail,
			wantSubs: []string{"remote execution outcome is unknown", "automatic retry is forbidden", "timeout_after_start"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertOutcomeUnknownError(t, reg.checkExecOutcomeError(tc.out, tc.execErr), tc.wantKey, tc.wantSubs)
		})
	}
}

// TestResolveTargetNodes_PreservesNodePrivilegePasswordRefAndNodeExecution 验证 MCP terminal_exec
// 在显式 targets 下完整保留受管与 OpenSSH 派生节点的 Privilege / PrivilegePasswordRef / NodeExecution，
// 同时确保未配置节点级 Execution 的节点与 AdHoc 目标不被服务 Global DefaultExecution 污染。
func TestResolveTargetNodes_PreservesNodePrivilegePasswordRefAndNodeExecution(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	reg, sudoPol, doasPol, privRef, nodeCshProf := mustBuildTargetNodesTestRegistry(t)
	nodes, err := reg.resolveTargetNodes(ctx, []string{"priv-managed", "plain-managed", "priv-derived", "ops@10.20.0.99"})
	if err != nil {
		t.Fatalf("resolveTargetNodes: %v", err)
	}
	if len(nodes) != 4 {
		t.Fatalf("期望解析 4 个目标节点，实际=%d", len(nodes))
	}

	assertResolvedTargetNodeMeta(t, "priv-managed", nodes[0], algebraic.Some(nodeCshProf), algebraic.Some(sudoPol), algebraic.Some(privRef), []string{"prod"})
	assertResolvedTargetNodeMeta(t, "plain-managed", nodes[1], algebraic.None[execution.LaunchProfile](), algebraic.None[inventory.PrivilegePolicy](), algebraic.None[secret.Ref](), nil)
	assertResolvedTargetNodeMeta(t, "priv-derived", nodes[2], algebraic.Some(nodeCshProf), algebraic.Some(doasPol), algebraic.Some(privRef), nil)
	assertResolvedTargetNodeMeta(t, "adhoc", nodes[3], algebraic.None[execution.LaunchProfile](), algebraic.None[inventory.PrivilegePolicy](), algebraic.None[secret.Ref](), nil)
}

func assertResolvedTargetNodeMeta(
	t *testing.T,
	label string,
	got ucauto.TargetNode,
	wantProf algebraic.Option[execution.LaunchProfile],
	wantPriv algebraic.Option[inventory.PrivilegePolicy],
	wantRef algebraic.Option[secret.Ref],
	wantTags []string,
) {
	t.Helper()
	assertOptEqual(t, label+".NodeExecution", got.DefaultProfile(), wantProf)
	assertOptEqual(t, label+".Privilege", got.Privilege(), wantPriv)
	assertOptEqual(t, label+".PrivilegePasswordRef", got.PrivilegePasswordRef(), wantRef)
	if len(got.Tags()) != len(wantTags) {
		t.Fatalf("%s Tags 长度失配: got=%v want=%v", label, got.Tags(), wantTags)
	}
	for i, w := range wantTags {
		if got.Tags()[i].String() != w {
			t.Fatalf("%s Tags[%d] 失配: got=%s want=%s", label, i, got.Tags()[i], w)
		}
	}
}

func assertOptEqual[T interface{ Equal(T) bool }](t *testing.T, field string, got, want algebraic.Option[T]) {
	t.Helper()
	wv, wOK := want.Get()
	gv, gOK := got.Get()
	if gOK != wOK || (wOK && !gv.Equal(wv)) {
		t.Fatalf("%s 失配: got=(%+v,%v) want=(%+v,%v)", field, gv, gOK, wv, wOK)
	}
}

func mustBuildTargetNodesTestRegistry(t *testing.T) (
	*Registry,
	inventory.PrivilegePolicy,
	inventory.PrivilegePolicy,
	secret.Ref,
	execution.LaunchProfile,
) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261129)
	auditSink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = auditSink.Close() })
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	globalFish, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectFish), Interpreter: execution.InterpreterFish, Login: execution.LoginModeInherit,
	})
	nodeCsh, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectCsh), Interpreter: execution.InterpreterCsh, Login: execution.LoginModeInherit,
	})
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	doasPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyDoas, NonInteractive: true})
	privRef, _ := secret.ParseRef("sim-aes256gcm/mcp-priv-pw")

	hid, _ := inventory.ParseHostID("h-mcp")
	ch, _ := netaddr.ParseCanonicalHost("10.20.0.10")
	ep, _ := netaddr.NewEndpoint(ch, 22)
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	iid, _ := inventory.ParseIdentityID("id-mcp")
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth})
	tagProd, _ := inventory.ParseTag("prod")

	nidPriv, _ := inventory.ParseNodeID("priv-managed")
	nPriv, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidPriv, HostRef: hid, IdentityRef: iid, Tags: []inventory.Tag{tagProd},
		Execution: algebraic.Some(nodeCsh), Privilege: algebraic.Some(sudoPol),
		PrivilegePasswordRef: algebraic.Some(privRef), Origin: inventory.NewOriginManaged(),
	})
	nidPlain, _ := inventory.ParseNodeID("plain-managed")
	nPlain, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidPlain, HostRef: hid, IdentityRef: iid, Origin: inventory.NewOriginManaged(),
	})
	nidDerived, _ := inventory.ParseNodeID("priv-derived")
	origDerived, _ := inventory.NewOriginOpenSSHDerived("ssh-alias-1", "/home/ops/.ssh/config")
	nDerived, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidDerived, HostRef: hid, IdentityRef: iid,
		Execution: algebraic.Some(nodeCsh), Privilege: algebraic.Some(doasPol),
		PrivilegePasswordRef: algebraic.Some(privRef), Origin: origDerived,
	})

	graph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident},
		Nodes: []inventory.Node{nPriv, nPlain, nDerived}, KnownStores: []string{"sim-aes256gcm"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	store, err := sim.NewSimInventoryStore(graph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	idInfo, _ := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{LocalHost: "ws", LocalUser: "ops", LocalUID: "1000", HomeDir: "/home/ops"})
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Env: sim.NewSimEnvPort(nil, idInfo), Store: store, Gate: g, Clock: clk, Entropy: rng.Fork(),
		DefaultExecution: algebraic.Some(globalFish), KnownStores: []string{"sim-aes256gcm"},
	})
	if err != nil {
		t.Fatalf("ucinv.NewService: %v", err)
	}
	reg, err := NewRegistry(RegistryConfig{Gate: g, Inventory: invSvc})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return reg, sudoPol, doasPol, privRef, nodeCsh
}
