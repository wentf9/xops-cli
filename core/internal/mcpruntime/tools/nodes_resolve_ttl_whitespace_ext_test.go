package tools_test

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

func newCustomNodesSecurityFixture(t *testing.T, graph inventory.Graph, maxJumpDepth int, rules ...security.NodeOverrideRule) nodesSecurityFixture {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(202612039)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })

	var ovOpt algebraic.Option[security.NodeOverrides]
	if len(rules) > 0 {
		ov, oErr := security.NewNodeOverrides(rules...)
		if oErr != nil {
			t.Fatalf("NewNodeOverrides: %v", oErr)
		}
		ovOpt = algebraic.Some(ov)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackChallenge,
		NodeOverrides:     ovOpt,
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
	st, err := sim.NewSimInventoryStore(graph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: st, Gate: g, Clock: clk, Entropy: rng.Fork(), MaxJumpDepth: maxJumpDepth,
	})
	if err != nil {
		t.Fatalf("ucinv.NewService: %v", err)
	}
	reg, err := tools.NewRegistry(tools.RegistryConfig{Gate: g, Inventory: invSvc})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return nodesSecurityFixture{g: g, cluster: cluster, sink: sink, invSvc: invSvc, reg: reg}
}

// TestMCPNodes_Resolve_T9_T10_T11_PolicyBindingAndZeroOracle 验证方案一 P1-8 全套对抗不变量：
//   - T9：损坏托管节点经 :port、Host ID/Alias 或规范端点访问时，离线反查绑定规范 NodeID 并受 prod-*=deny 拦截；
//   - T10：AdHoc 非 22 端口与大写域名无论成功或缺失用户名失败，均绑定完整 PolicySubjects 并命中 node_overrides；
//   - T11：失败路径与歧义路径的审批挑战 Parameters 仅含 {"target": safeTarget}、ScopeSummary 恒为 "resolve target "+safeTarget（零存在性预言机）。
func TestMCPNodes_Resolve_T9_T10_T11_PolicyBindingAndZeroOracle(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertResolveT9BrokenHostEndpointAndPort(t, ctx)
	assertResolveT10AdHocNon22AndUppercase(t, ctx)
	assertResolveT11ZeroOracleOnFailureChallenge(t, ctx)
}

func assertResolveT9BrokenHostEndpointAndPort(t *testing.T, ctx context.Context) {
	t.Helper()
	ruleDenyProd, _ := security.NewNodeOverrideRuleWithFloor("prod-*", security.RiskSafe, security.DecisionKindDeny)
	fx := newCustomNodesSecurityFixture(t, buildNodesSecurityGraph(t), 1, ruleDenyProd)

	for _, target := range []string{
		"pb:22", "ops@pb:22", "managed:pb:22",
		"h-prod", "h-prod:22", "hp", "hp:22",
		"10.10.0.10:22", "ops@10.10.0.10:22",
	} {
		_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"resolve","target":"`+target+`"}`))
		if !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("T9: nodes(resolve, %q) 损坏/受限托管目标必须被 prod-*=deny 拦截，实际=%v", target, err)
		}
		if strings.Contains(err.Error(), "prod-broken") || strings.Contains(err.Error(), "prod-web") {
			t.Fatalf("T9: 拒绝错误不得泄露托管节点名: target=%q err=%q", target, err.Error())
		}
	}
}

func assertResolveT10AdHocNon22AndUppercase(t *testing.T, ctx context.Context) {
	t.Helper()
	ruleDenyProd, _ := security.NewNodeOverrideRuleWithFloor("prod-*", security.RiskSafe, security.DecisionKindDeny)
	ruleDenyIP, _ := security.NewNodeOverrideRuleWithFloor("10.10.0.55", security.RiskSafe, security.DecisionKindDeny)
	fx := newCustomNodesSecurityFixture(t, buildNodesSecurityGraph(t), 2, ruleDenyProd, ruleDenyIP)

	// 成功路径：AdHoc 非 22 端口与大写域名必须绑定完整 PolicySubjects，不可绕过 node_overrides。
	for _, target := range []string{
		"ops@10.10.0.55:2222",
		"ops@PROD-EDGE.INTERNAL:2222",
		"ops@Prod-Edge.Internal",
	} {
		_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"resolve","target":"`+target+`"}`))
		if !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("T10(success): AdHoc %q 必须被 node_overrides deny 拦截，实际=%v", target, err)
		}
	}

	// 失败路径（缺用户名触发 ErrMissingUsername）：仍经 ResolveTargetAuthSubjectsOffline 归约小写/去端口主体并拦截。
	for _, target := range []string{
		"10.10.0.55:2222",
		"PROD-EDGE.INTERNAL:2222",
	} {
		_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"resolve","target":"`+target+`"}`))
		if !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("T10(failure): 缺用户名 AdHoc %q 仍须经离线主体反查被 deny 拦截，实际=%v", target, err)
		}
	}
}

func assertResolveT11ZeroOracleOnFailureChallenge(t *testing.T, ctx context.Context) {
	t.Helper()
	ruleApproveProd, _ := security.NewNodeOverrideRuleWithFloor("prod-*", security.RiskSafe, security.DecisionKindNeedApproval)
	fx := newCustomNodesSecurityFixture(t, buildNodesSecurityGraph(t), 1, ruleApproveProd)

	for _, target := range []string{"pb", "hp:22", "10.10.0.10:22"} {
		_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(`{"action":"resolve","target":"`+target+`"}`))
		chErr, ok := errors.AsType[*gate.ApprovalChallengeError](err)
		if !ok || chErr == nil || !chErr.IsValid() {
			t.Fatalf("T11: nodes(resolve, %q) 期望 ApprovalChallengeError，实际=%v", target, err)
		}
		env := chErr.Envelope()
		wantScope := "resolve target " + target
		if env.ScopeSummary() != wantScope {
			t.Fatalf("T11: 失败路径 ScopeSummary 不得泄露规范节点名: got=%q want=%q", env.ScopeSummary(), wantScope)
		}
		params := env.Binding().Parameters()
		if _, hasResolved := params["resolved_node_id"]; hasResolved || len(params) != 1 || params["target"] != target {
			t.Fatalf("T11: 失败路径 Parameters 仅允许 {\"target\":%q}，严禁写入 resolved_node_id: got=%+v", target, params)
		}
	}
}

// TestMCPTunnelTTL_TargetPolicyBindingEnforcement 验证方案一 Tunnel TTL 策略主体绑定闭环：
//  1. 零值无效 TargetPolicyBinding 在 CanAutoRecordTunnelTTLAudit 与 BuildTunnelTTLExpireGateRequest 中均严格失败关闭；
//  2. AdHoc 非 22 端口/大写域名绑定在 node_overrides 对小写无端口主体设限（deny/need_approval）时，
//     CanAutoRecordTunnelTTLAudit 返回 false（绝不绕过策略或制造孤儿审批挑战）；
//  3. 允许免审批时 BuildTunnelTTLExpireGateRequest 同时绑定 SlotID 与 GateNodeIDs()，RecordTunnelTTLExpiry 落盘完整主体审计与总线事件。
func TestMCPTunnelTTL_TargetPolicyBindingEnforcement(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// 构建 AdHoc 非 22 端口 + 大写域名连接计划并派生 TargetPolicyBinding。
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	unset := option.UnsetOptionLayer()
	orig, _ := option.ParseOriginalHost("Prod-Edge.Internal")
	effPol, err := option.ResolveEffectivePolicyWithOriginalHost(option.OriginAdHoc, orig, 2222, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicyWithOriginalHost: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "Prod-Edge.Internal:2222", user, auth, effPol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	adhocBinding, err := plan.DeriveTargetPolicyBindingFromHop("adhoc-prod-edge-2222", hop)
	if err != nil {
		t.Fatalf("DeriveTargetPolicyBindingFromHop: %v", err)
	}
	if len(adhocBinding.GateNodeIDs()) == 0 || !slices.Contains(adhocBinding.PolicySubjects(), "prod-edge.internal") {
		t.Fatalf("AdHoc TargetPolicyBinding 应包含多策略主体与小写域名: %+v", adhocBinding.PolicySubjects())
	}

	// 1. 零值无效绑定严格失败关闭。
	var zeroBinding plan.TargetPolicyBinding
	allowPol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskModerate})
	if toolutil.CanAutoRecordTunnelTTLAudit(allowPol, zeroBinding) {
		t.Fatal("零值 TargetPolicyBinding 必须使 CanAutoRecordTunnelTTLAudit 返回 false")
	}
	if _, err := toolutil.BuildTunnelTTLExpireGateRequest(toolutil.TunnelKindForward, "tok-zero", zeroBinding, 30); !errors.Is(err, protocol.ErrInvalidParams) {
		t.Fatalf("零值 TargetPolicyBinding BuildTunnelTTLExpireGateRequest 期望 ErrInvalidParams，实际=%v", err)
	}

	// 2. node_overrides 针对小写无端口主机名 prod-edge.internal 设 deny/need_approval 时，CanAutoRecordTunnelTTLAudit 必须返回 false。
	for _, kind := range []security.DecisionKind{security.DecisionKindDeny, security.DecisionKindNeedApproval} {
		rule, _ := security.NewNodeOverrideRuleWithFloor("prod-edge.internal", security.RiskSafe, kind)
		ov, _ := security.NewNodeOverrides(rule)
		pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
			ApprovalThreshold: security.RiskModerate,
			NodeOverrides:     algebraic.Some(ov),
		})
		if toolutil.CanAutoRecordTunnelTTLAudit(pol, adhocBinding) {
			t.Fatalf("规则 kind=%v 命中 prod-edge.internal 时，CanAutoRecordTunnelTTLAudit 必须返回 false", kind)
		}
	}

	// 3. 放行策略下 BuildTunnelTTLExpireGateRequest 绑定 SlotID + GateNodeIDs()，RecordTunnelTTLExpiry 落盘完整主体。
	assertAdHocTunnelTTLAuditBinding(t, ctx, allowPol, adhocBinding)
}

func assertAdHocTunnelTTLAuditBinding(t *testing.T, ctx context.Context, pol gate.GuardrailPolicy, binding plan.TargetPolicyBinding) {
	t.Helper()
	gReq, err := toolutil.BuildTunnelTTLExpireGateRequest(toolutil.TunnelKindForward, "tok-adhoc", binding, 60)
	if err != nil {
		t.Fatalf("BuildTunnelTTLExpireGateRequest: %v", err)
	}
	if gReq.Binding().NodeID() != binding.SlotID() || !slices.Equal(gReq.Binding().NodeIDs(), binding.GateNodeIDs()) {
		t.Fatalf("TTL 门控请求未完整绑定 SlotID/GateNodeIDs: got=(%q, %v) want=(%q, %v)",
			gReq.Binding().NodeID(), gReq.Binding().NodeIDs(), binding.SlotID(), binding.GateNodeIDs())
	}

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(202612041)
	bus, _ := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 8})
	defer bus.Close()
	sub, _ := bus.Subscribe()
	defer sub.Close()
	cluster := sim.NewSimAuditCluster()
	sink, _ := cluster.NewSinkFromEntropy(rng.Fork())
	defer func() { _ = sink.Close() }()
	g, _ := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(),
	})

	toolutil.RecordTunnelTTLExpiry(ctx, g, bus, clk, func() uint64 { return 1 }, toolutil.TunnelKindForward, "tok-adhoc", binding, 60, toolutil.DeriveTunnelTTLTraceID(ctx, "tok-adhoc"))
	found := false
	for _, entry := range cluster.Entries() {
		b := entry.Binding()
		if b.Tool() == protocol.ToolNameTunnel && b.Action() == "ttl_expire" &&
			b.NodeID() == binding.SlotID() && slices.Equal(b.NodeIDs(), binding.GateNodeIDs()) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("RecordTunnelTTLExpiry 必须写入携带完整 NodeIDs=%v 的审计记录", binding.GateNodeIDs())
	}
	waitCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	ev, ok, err := sub.Next(waitCtx)
	dEv, okD := ev.(*events.DiagnosticEvent)
	if err != nil || !ok || !okD || dEv.Code() != "tunnel_ttl_expired" {
		t.Fatalf("RecordTunnelTTLExpiry 期望发射 tunnel_ttl_expired 诊断事件: ok=%v err=%v ev=%T", ok, err, ev)
	}
}

// TestMCPNodes_WhitespaceSymmetry_P2_7 验证方案五 MCP 强类型资产 ID 空白对称性闭环：
//  1. update_node / update_host 对带首尾空白的规范 ID（" dev-web " / " h-dev "）与别名（" dw " / " hd "）100% 对称拒绝；
//  2. delete_node / delete_host / rename_node / set_default_identity 对含首尾空白或纯空白标识均严格拒绝；
//  3. 无空白合法别名（"dw" / "hd"）与合法身份 ID（"id-ops"）仍正常工作。
func TestMCPNodes_WhitespaceSymmetry_P2_7(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := newNodesSecurityFixture(t, buildNodesSecurityGraph(t), 2)

	rejectPayloads := []struct {
		name    string
		payload string
	}{
		{"update_node_canonical_spaces", `{"action":"update_node","node":{"id":" dev-web ","host":"h-dev","identity":"id-ops","aliases":["dw"],"origin":{"kind":"managed"}}}`},
		{"update_node_alias_spaces", `{"action":"update_node","node":{"id":" dw ","host":"h-dev","identity":"id-ops","aliases":["dw"],"origin":{"kind":"managed"}}}`},
		{"update_host_canonical_spaces", `{"action":"update_host","host":{"id":" h-dev ","endpoint":"10.10.0.20:22","aliases":["hd"]}}`},
		{"update_host_alias_spaces", `{"action":"update_host","host":{"id":" hd ","endpoint":"10.10.0.20:22","aliases":["hd"]}}`},
		{"delete_node_canonical_spaces", `{"action":"delete_node","id":" dev-web "}`},
		{"delete_node_alias_spaces", `{"action":"delete_node","id":" dw "}`},
		{"delete_host_canonical_spaces", `{"action":"delete_host","id":" h-dev "}`},
		{"delete_host_alias_spaces", `{"action":"delete_host","id":" hd "}`},
		{"rename_node_old_canonical_spaces", `{"action":"rename_node","old_id":" dev-web ","new_id":"dev-web-2"}`},
		{"rename_node_old_alias_spaces", `{"action":"rename_node","old_id":" dw ","new_id":"dev-web-2"}`},
		{"rename_node_new_spaces", `{"action":"rename_node","old_id":"dev-web","new_id":" dev-web-2 "}`},
		{"set_default_identity_spaces", `{"action":"set_default_identity","identity_id":" id-ops "}`},
		{"set_default_identity_blank", `{"action":"set_default_identity","identity_id":"   "}`},
	}
	for _, tc := range rejectPayloads {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(tc.payload))
			if !errors.Is(err, protocol.ErrInvalidParams) {
				t.Fatalf("%s 期望对称拒绝 protocol.ErrInvalidParams，实际=%v", tc.name, err)
			}
		})
	}

	// 正例：无空白合法别名 update_node("dw") 与 set_default_identity("id-ops") 必须放行。
	okUpdate := `{"action":"update_node","node":{"id":"dw","host":"h-dev","identity":"id-ops","aliases":["dw"],"origin":{"kind":"managed"},"description":"trimmed-ok"}}`
	if _, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(okUpdate)); err != nil {
		t.Fatalf("无空白合法别名 update_node 失败: %v", err)
	}
	okDefault := `{"action":"set_default_identity","identity_id":"id-ops"}`
	if _, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(okDefault)); err != nil {
		t.Fatalf("无空白合法 set_default_identity 失败: %v", err)
	}
}
