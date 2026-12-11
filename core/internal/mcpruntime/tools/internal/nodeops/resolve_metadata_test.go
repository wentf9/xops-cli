package nodeops_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/nodeops"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

func TestNodeops_ResolveMetadataSummaryAndNoSecretOrOracleLeak(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := newResolveMetadataFixture(t)
	resolveFn := func(c context.Context, target string, cli option.OptionLayer) (ucinv.ResolvedTarget, error) {
		return fx.inv.ResolveTarget(c, ucinv.ResolveTargetRequest{Target: target, CLIOptions: cli})
	}

	assertResolveAuthorizedMetadata(t, ctx, fx, resolveFn)
	assertResolveMinimalOmitZero(t, ctx, fx, resolveFn)
	assertResolveDeniedFailedAndHaltedNoLeak(t, ctx, fx, resolveFn)
}

func newResolveMetadataFixture(t *testing.T) nodeopsFixture {
	t.Helper()
	clk, rng := sim.NewSimClock(sim.DefaultBaseTime()), sim.NewSeededRand(202612042)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	denyRule, err := security.NewNodeOverrideRuleWithFloor("prod-*", security.RiskSafe, security.DecisionKindDeny)
	if err != nil {
		t.Fatalf("NewNodeOverrideRuleWithFloor: %v", err)
	}
	overrides, err := security.NewNodeOverrides(denyRule)
	if err != nil {
		t.Fatalf("NewNodeOverrides: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NodeOverrides:     algebraic.Some(overrides),
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	store, err := sim.NewSimInventoryStore(buildResolveMetadataGraph(t))
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	inv, err := ucinv.NewService(ucinv.ServiceConfig{Store: store, Gate: g, Clock: clk, Entropy: rng.Fork()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return nodeopsFixture{g: g, cluster: cluster, sink: sink, inv: inv.ForMCPSandbox()}
}

func buildResolveMetadataGraph(t *testing.T) inventory.Graph {
	t.Helper()
	h1ID, _ := inventory.ParseHostID("h-jump")
	ep1, _ := netaddr.ParseEndpoint("10.30.0.10:22")
	h1, _ := inventory.NewHost(inventory.HostSpec{ID: h1ID, Endpoint: ep1})
	h2ID, _ := inventory.ParseHostID("h-app")
	ep2, _ := netaddr.ParseEndpoint("10.30.0.20:22")
	h2, _ := inventory.NewHost(inventory.HostSpec{ID: h2ID, Endpoint: ep2})

	iJumpID, _ := inventory.ParseIdentityID("id-jump")
	uJump, _ := option.ParseUsername("jump")
	aJump, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idJump, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iJumpID, User: uJump, Auth: aJump})
	iPassID, _ := inventory.ParseIdentityID("id-deploy")
	uDeploy, _ := option.ParseUsername("deploy")
	loginRef, _ := secret.ParseRef("vault-corp/login-pass-secret")
	aPass, _ := inventory.NewAuthPassword(loginRef)
	idDeploy, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iPassID, User: uDeploy, Auth: aPass})

	jumpID, _ := inventory.ParseNodeID("bastion")
	nJump, _ := inventory.NewNode(inventory.NodeSpec{ID: jumpID, HostRef: h1ID, IdentityRef: algebraic.Some(iJumpID), Origin: inventory.NewOriginManaged()})
	hopTarget, _ := option.ParseHopTarget("bastion")
	proxyJump, _ := option.NewProxyJumpChain(algebraic.NewNonEmpty(hopTarget))
	launchProf, _ := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeDisabled)
	privPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})
	privRef, _ := secret.ParseRef("vault-corp/priv-pass-secret")

	appID, _ := inventory.ParseNodeID("app-meta")
	nApp, _ := inventory.NewNode(inventory.NodeSpec{
		ID: appID, HostRef: h2ID, IdentityRef: algebraic.Some(iPassID), Origin: inventory.NewOriginManaged(),
		Proxy: proxyJump, Execution: algebraic.Some(launchProf), Privilege: algebraic.Some(privPol), PrivilegePasswordRef: algebraic.Some(privRef),
	})
	prodID, _ := inventory.ParseNodeID("prod-secret")
	nProd, _ := inventory.NewNode(inventory.NodeSpec{
		ID: prodID, HostRef: h2ID, IdentityRef: algebraic.Some(iPassID), Origin: inventory.NewOriginManaged(),
		Execution: algebraic.Some(launchProf), Privilege: algebraic.Some(privPol), PrivilegePasswordRef: algebraic.Some(privRef),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h1, h2}, Identities: []inventory.Identity{idJump, idDeploy}, Nodes: []inventory.Node{nJump, nApp, nProd},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}

func assertResolveAuthorizedMetadata(t *testing.T, ctx context.Context, fx nodeopsFixture, resolveFn nodeops.ResolveTargetFunc) {
	t.Helper()
	res, err := nodeops.Inspect(ctx, fx.inv, fx.g, resolveFn, nodeops.Args{Action: "resolve", Target: "app-meta"}, ucinv.QueryRequest{})
	if err != nil || res.IsError {
		t.Fatalf("Inspect(resolve, app-meta) 失败: res=%+v err=%v", res, err)
	}
	raw := string(res.StructuredContent)
	for _, banned := range []string{"vault-corp", "login-pass-secret", "priv-pass-secret", "password_ref", "secret_ref"} {
		if strings.Contains(raw, banned) || (len(res.Content) > 0 && strings.Contains(res.Content[0].Text, banned)) {
			t.Fatalf("nodes.resolve 严禁泄露机密或凭据引用 %q: raw=%s", banned, raw)
		}
	}
	var body struct {
		NodeID     string                                      `json:"node_id"`
		OriginKind option.OriginKind                           `json:"origin_kind"`
		PlanDigest string                                      `json:"plan_digest"`
		HopCount   int                                         `json:"hop_count"`
		Endpoints  []string                                    `json:"endpoints"`
		User       string                                      `json:"user"`
		AuthKind   inventory.AuthMethodKind                    `json:"auth_kind"`
		Execution  algebraic.Option[execution.LaunchProfile]   `json:"execution"`
		Privilege  algebraic.Option[inventory.PrivilegePolicy] `json:"privilege"`
	}
	if err := jsonv2.Unmarshal(res.StructuredContent, &body); err != nil {
		t.Fatalf("反序列化 resolve 响应失败: %v raw=%s", err, raw)
	}
	execProf, hasExec := body.Execution.Get()
	privPol, hasPriv := body.Privilege.Get()
	if body.NodeID != "app-meta" || body.OriginKind != option.OriginManaged || body.PlanDigest == "" ||
		body.HopCount != 2 || len(body.Endpoints) != 2 || body.User != "deploy" ||
		body.AuthKind != inventory.AuthMethodKindPassword || !hasExec ||
		execProf.Dialect() != execution.DialectPOSIX || execProf.Interpreter() != execution.InterpreterBash ||
		!hasPriv || privPol.Method() != inventory.PrivilegePolicySudo || !privPol.NonInteractive() {
		t.Fatalf("多跳 resolve 元数据摘要失配: body=%+v raw=%s", body, raw)
	}
}

func assertResolveMinimalOmitZero(t *testing.T, ctx context.Context, fx nodeopsFixture, resolveFn nodeops.ResolveTargetFunc) {
	t.Helper()
	res, err := nodeops.Inspect(ctx, fx.inv, fx.g, resolveFn, nodeops.Args{Action: "resolve", Target: "bastion"}, ucinv.QueryRequest{})
	if err != nil || res.IsError {
		t.Fatalf("Inspect(resolve, bastion) 失败: res=%+v err=%v", res, err)
	}
	var m map[string]any
	if err := jsonv2.Unmarshal(res.StructuredContent, &m); err != nil {
		t.Fatalf("反序列化 bastion resolve 失败: %v", err)
	}
	if m["user"] != "jump" || m["auth_kind"] != "agent" {
		t.Fatalf("bastion user/auth_kind 失配: %+v", m)
	}
	if _, hasExec := m["execution"]; hasExec {
		t.Fatalf("未配置 execution 时必须 omitzero 省略: %+v", m)
	}
	if _, hasPriv := m["privilege"]; hasPriv {
		t.Fatalf("未配置 privilege 时必须 omitzero 省略: %+v", m)
	}
	var zeroTarget ucinv.ResolvedTarget
	zeroRes, err := nodeops.EncodeResolvedTarget(zeroTarget)
	if err == nil || len(zeroRes.Content) != 0 || len(zeroRes.StructuredContent) != 0 {
		t.Fatalf("零值 ResolvedTarget 编码必须失败关闭且零 panic: res=%+v err=%v", zeroRes, err)
	}
}

func assertResolveDeniedFailedAndHaltedNoLeak(t *testing.T, ctx context.Context, fx nodeopsFixture, resolveFn nodeops.ResolveTargetFunc) {
	t.Helper()
	deniedRes, err := nodeops.Inspect(ctx, fx.inv, fx.g, resolveFn, nodeops.Args{Action: "resolve", Target: "prod-secret"}, ucinv.QueryRequest{})
	if !errors.Is(err, gate.ErrAuthorizationDenied) || len(deniedRes.Content) != 0 || len(deniedRes.StructuredContent) != 0 {
		t.Fatalf("受限节点 prod-secret 必须被拒绝且零载荷返回: res=%+v err=%v", deniedRes, err)
	}
	missRes, err := nodeops.Inspect(ctx, fx.inv, fx.g, resolveFn, nodeops.Args{Action: "resolve", Target: "missing-node"}, ucinv.QueryRequest{})
	if err == nil || len(missRes.Content) != 0 || len(missRes.StructuredContent) != 0 {
		t.Fatalf("缺失节点 resolve 必须报错且零载荷返回: res=%+v err=%v", missRes, err)
	}
	assertFailedResolveAuditNoLeak(t, fx.cluster)
	triggerHalt(t, fx.g, fx.cluster, fx.sink)
	calledAfterHalt := false
	haltRes, err := nodeops.Inspect(ctx, fx.inv, fx.g, func(context.Context, string, option.OptionLayer) (ucinv.ResolvedTarget, error) {
		calledAfterHalt = true
		var zero ucinv.ResolvedTarget
		return zero, nil
	}, nodeops.Args{Action: "resolve", Target: "app-meta"}, ucinv.QueryRequest{})
	if !errors.Is(err, gate.ErrGateHalted) || calledAfterHalt || len(haltRes.Content) != 0 || len(haltRes.StructuredContent) != 0 {
		t.Fatalf("Halted 下 resolve 必须立即熔断且不调用 resolveFn: called=%v res=%+v err=%v", calledAfterHalt, haltRes, err)
	}
}

func assertFailedResolveAuditNoLeak(t *testing.T, cluster *sim.SimAuditCluster) {
	t.Helper()
	for _, entry := range cluster.Entries() {
		b := entry.Binding()
		if !b.IsValid() || b.Parameters()["target"] != "missing-node" {
			continue
		}
		for _, forbid := range []string{"resolved_node_id", "user", "auth_kind", "execution", "privilege"} {
			if _, exists := b.Parameters()[forbid]; exists {
				t.Fatalf("失败 resolve 审计不得泄露 %q: params=%+v", forbid, b.Parameters())
			}
		}
	}
}
