package plan

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
)

func mustOriginHop(t *testing.T, idx uint32, origin option.OriginKind, nodeID, origHostStr, epStr string) HopSpec {
	t.Helper()
	ep, err := netaddr.ParseEndpoint(epStr)
	if err != nil {
		t.Fatalf("ParseEndpoint(%q) 失败: %v", epStr, err)
	}
	origHost, err := option.ParseOriginalHost(origHostStr)
	if err != nil {
		t.Fatalf("ParseOriginalHost(%q) 失败: %v", origHostStr, err)
	}
	pol, err := option.ResolveEffectivePolicy(origin, ep, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer())
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy 失败: %v", err)
	}
	tp, err := TransportPolicyFromEffective(pol)
	if err != nil {
		t.Fatalf("TransportPolicyFromEffective 失败: %v", err)
	}
	user, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername 失败: %v", err)
	}
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent 失败: %v", err)
	}
	hop, err := NewHopSpec(HopSpecInput{
		HopIndex: idx, NodeID: nodeID, Origin: origin,
		Endpoint: ep, OriginalHost: origHost, Username: user, Auth: auth, Transport: tp,
	})
	if err != nil {
		t.Fatalf("NewHopSpec 失败: %v", err)
	}
	return hop
}

func TestTargetPolicyBindingZeroAndManagedIdentityLaw(t *testing.T) {
	var zero TargetPolicyBinding
	if zero.IsValid() || !zero.IsZero() || zero.SlotID() != "" || zero.Origin() != option.OriginInvalid ||
		zero.PolicySubjects() != nil || zero.GateNodeIDs() != nil || zero.Equal(zero) {
		t.Fatalf("零值 TargetPolicyBinding 未失败关闭: %+v", zero)
	}
	if _, err := DeriveTargetPolicyBinding("app-01", SealedConnectionPlan{}); !errors.Is(err, ErrInvalidConnectionPlan) {
		t.Fatalf("零值 SealedConnectionPlan 期望 ErrInvalidConnectionPlan，实际=%v", err)
	}
	if _, err := DeriveTargetPolicyBindingFromHop("app-01", HopSpec{}); !errors.Is(err, ErrInvalidHopSpec) {
		t.Fatalf("零值 HopSpec 期望 ErrInvalidHopSpec，实际=%v", err)
	}

	bastion := mustOriginHop(t, 0, option.OriginManaged, "bastion-01", "bastion.internal", "10.0.0.1:22")
	target := mustOriginHop(t, 1, option.OriginManaged, "prod-web-01", "web.prod.internal", "10.0.1.10:22")
	connPlan := mustSealPlan(t, bastion, target)

	tbAuto, err := DeriveTargetPolicyBinding("", connPlan)
	if err != nil {
		t.Fatalf("Managed 空 slotID 派生失败: %v", err)
	}
	tbExact, err := DeriveTargetPolicyBinding("prod-web-01", connPlan)
	if err != nil {
		t.Fatalf("Managed 同名 slotID 派生失败: %v", err)
	}
	if !tbAuto.IsValid() || tbAuto.IsZero() || !tbAuto.Equal(tbExact) {
		t.Fatalf("Managed 自动与显式 slotID 期望等价: auto=%+v exact=%+v", tbAuto, tbExact)
	}
	if tbAuto.SlotID() != "prod-web-01" || tbAuto.Origin() != option.OriginManaged ||
		!slices.Equal(tbAuto.PolicySubjects(), []string{"prod-web-01"}) || tbAuto.GateNodeIDs() != nil {
		t.Fatalf("Managed 投影异常: slot=%q origin=%v subjects=%v gate=%v", tbAuto.SlotID(), tbAuto.Origin(), tbAuto.PolicySubjects(), tbAuto.GateNodeIDs())
	}

	// 同 slotID 不同 Origin 的绑定永不相等。
	adHocSameID, err := DeriveTargetPolicyBindingFromHop("", mustOriginHop(t, 0, option.OriginAdHoc, "prod-web-01", "prod-web-01", "prod-web-01:22"))
	if err != nil || tbAuto.Equal(adHocSameID) {
		t.Fatalf("同 SlotID 但异 Origin 的 TargetPolicyBinding 不得相等: err=%v", err)
	}
	for _, mismatch := range []string{"bastion-01", "prod-web-02", " prod-web-01 "} {
		if _, err := DeriveTargetPolicyBinding(mismatch, connPlan); !errors.Is(err, ErrInvalidHopSpec) {
			t.Fatalf("Managed 槽位错配(%q) 期望 ErrInvalidHopSpec，实际=%v", mismatch, err)
		}
	}
}

func TestTargetPolicyBindingAdHocPlainAndCaseExpansion(t *testing.T) {
	// 1. 平凡小写 IPv4 AdHoc：PolicySubjects 退化为单元素且等于 SlotID -> GateNodeIDs 返 nil。
	plainHop := mustOriginHop(t, 0, option.OriginAdHoc, "10.20.30.40", "10.20.30.40", "10.20.30.40:22")
	tbPlain, err := DeriveTargetPolicyBindingFromHop("", plainHop)
	if err != nil {
		t.Fatalf("平凡小写 AdHoc 派生失败: %v", err)
	}
	if tbPlain.SlotID() != "10.20.30.40" || tbPlain.Origin() != option.OriginAdHoc ||
		!slices.Equal(tbPlain.PolicySubjects(), []string{"10.20.30.40"}) || tbPlain.GateNodeIDs() != nil {
		t.Fatalf("平凡小写 AdHoc 投影异常: slot=%q subjects=%v gate=%v", tbPlain.SlotID(), tbPlain.PolicySubjects(), tbPlain.GateNodeIDs())
	}

	// 2. 大写域名 AdHoc：含大小写双主体，GateNodeIDs 必须展开（不得退化为 nil）。
	mixedHop := mustOriginHop(t, 0, option.OriginAdHoc, "Prod-Web", "Prod-Web", "prod-web:22")
	tbMixed, err := DeriveTargetPolicyBindingFromHop("", mixedHop)
	if err != nil {
		t.Fatalf("混合大小写 AdHoc 派生失败: %v", err)
	}
	wantMixed := []string{"Prod-Web", "prod-web"}
	if tbMixed.SlotID() != "Prod-Web" || !slices.Equal(tbMixed.PolicySubjects(), wantMixed) || !slices.Equal(tbMixed.GateNodeIDs(), wantMixed) {
		t.Fatalf("混合大小写 AdHoc 投影失配: slot=%q subjects=%v gate=%v", tbMixed.SlotID(), tbMixed.PolicySubjects(), tbMixed.GateNodeIDs())
	}

	// 3. 非法 slotID 必须 fail-closed 拒绝。
	for _, badSlot := range []string{"bad slot", "bad\nid", "bad\u202eid", strings.Repeat("a", maxNodeIDLen+1)} {
		if _, err := DeriveTargetPolicyBindingFromHop(badSlot, plainHop); !errors.Is(err, ErrInvalidHopSpec) {
			t.Fatalf("非法 AdHoc slotID(%q) 期望 ErrInvalidHopSpec，实际=%v", badSlot, err)
		}
	}
}

func TestTargetPolicyBindingAdHocFrozenCanonicalAndDefensiveCopy(t *testing.T) {
	dnsHop := mustOriginHop(t, 0, option.OriginAdHoc, "App-01.Prod", "App-01.Prod", "web.example.com:2222")
	canonHost, err := netaddr.ParseCanonicalHost("app-01.prod.corp.local")
	if err != nil {
		t.Fatalf("ParseCanonicalHost 失败: %v", err)
	}
	// 仅冻结 CanonicalHost（无 ResolvedEndpoint）亦须纳入主体集。
	onlyCHHop, err := dnsHop.WithFrozenCanonical(algebraic.Some(canonHost), algebraic.None[netaddr.Endpoint]())
	if err != nil {
		t.Fatalf("WithFrozenCanonical(onlyCH) 失败: %v", err)
	}
	tbOnlyCH, err := DeriveTargetPolicyBindingFromHop("", onlyCHHop)
	if err != nil {
		t.Fatalf("仅 CanonicalHost 派生失败: %v", err)
	}
	if !slices.Contains(tbOnlyCH.PolicySubjects(), "app-01.prod.corp.local") {
		t.Fatalf("缺少冻结 CanonicalHost 主体: %v", tbOnlyCH.PolicySubjects())
	}

	// 同时冻结 CanonicalHost 与 IPv6 ResolvedEndpoint，且指定独立合成 SlotID。
	frozenIP, err := netaddr.ParseEndpoint("[2001:db8::0001]:2222")
	if err != nil {
		t.Fatalf("ParseEndpoint 失败: %v", err)
	}
	fullHop, err := dnsHop.WithFrozenCanonical(algebraic.Some(canonHost), algebraic.Some(frozenIP))
	if err != nil {
		t.Fatalf("WithFrozenCanonical(full) 失败: %v", err)
	}
	tbRich, err := DeriveTargetPolicyBindingFromHop("AdHoc-A1B2", fullHop)
	if err != nil {
		t.Fatalf("多主体 AdHoc 派生失败: %v", err)
	}
	wantSubjects := []string{
		"2001:db8::1",
		"AdHoc-A1B2",
		"App-01.Prod",
		"adhoc-a1b2",
		"app-01.prod",
		"app-01.prod.corp.local",
		"web.example.com",
	}
	if tbRich.SlotID() != "AdHoc-A1B2" || !slices.Equal(tbRich.PolicySubjects(), wantSubjects) || !slices.Equal(tbRich.GateNodeIDs(), wantSubjects) {
		t.Fatalf("多主体 AdHoc 失配:\nwant=%v\nsub =%v\ngate=%v", wantSubjects, tbRich.PolicySubjects(), tbRich.GateNodeIDs())
	}
	subjs := tbRich.PolicySubjects()
	subjs[0] = "tampered"
	gateIDs := tbRich.GateNodeIDs()
	gateIDs[0] = "tampered"
	if !slices.Equal(tbRich.PolicySubjects(), wantSubjects) || !slices.Equal(tbRich.GateNodeIDs(), wantSubjects) {
		t.Fatalf("修改返回切片后污染了 TargetPolicyBinding 内部状态")
	}
}

func TestBindPlanTargetManagedAdHocAndFailClosed(t *testing.T) {
	managedHop := mustOriginHop(t, 0, option.OriginManaged, "prod-db-01", "db.prod.local", "10.1.0.5:22")
	managedPlan := mustSealPlan(t, managedHop)

	boundManaged, err := BindPlanTarget(managedPlan, "", security.OperationBindingSpec{
		Capability:     security.CapabilityMutate,
		Tool:           "sftp",
		Action:         "upload",
		NodeIDs:        []string{"stale-node"},
		CanonicalPaths: []string{"/etc/app.conf"},
		Parameters:     map[string]string{"mode": "overwrite"},
	})
	if err != nil {
		t.Fatalf("BindPlanTarget(managed) 失败: %v", err)
	}
	assertManagedBoundSpec(t, managedHop, managedPlan, boundManaged)

	// 非 22 端口合成槽位 AdHoc 经 BindPlanTarget 回填 NodeIDs，确保 EvaluateBinding 命中域名覆写规则。
	adHocHop := mustOriginHop(t, 0, option.OriginAdHoc, "Prod-Web", "Prod-Web", "10.2.0.8:2222")
	adHocPlan := mustSealPlan(t, adHocHop)
	boundAdHoc, err := BindPlanTarget(adHocPlan, "adhoc-deadbeef", security.OperationBindingSpec{
		Capability: security.CapabilityExecute, Tool: "ssh", Action: "exec",
	})
	if err != nil {
		t.Fatalf("BindPlanTarget(adhoc) 失败: %v", err)
	}
	opBinding, err := security.NewOperationBinding(boundAdHoc)
	if err != nil {
		t.Fatalf("NewOperationBinding(adhoc) 失败: %v", err)
	}
	rule, _ := security.NewNodeOverrideRuleWithFloor("prod-*", security.RiskSafe, security.DecisionKindDeny)
	ov, _ := security.NewNodeOverrides(rule)
	if dec := ov.EvaluateBinding(security.RiskDangerous, security.RiskSafe, opBinding); dec.Kind() != security.DecisionKindDeny {
		t.Fatalf("合成槽位 AdHoc 经 BindPlanTarget 后应命中 prod-* Deny 规则，实际=%v", dec.Kind())
	}

	// 失败关闭：无效计划返回零值规格，Managed 错配槽位返回 ErrInvalidHopSpec。
	if spec, err := BindPlanTarget(SealedConnectionPlan{}, "x", security.OperationBindingSpec{Tool: "ssh"}); !errors.Is(err, ErrInvalidConnectionPlan) || spec.Tool != "" {
		t.Fatalf("无效计划 BindPlanTarget 期望零值规格与 ErrInvalidConnectionPlan: spec=%+v err=%v", spec, err)
	}
	if _, err := BindPlanTarget(managedPlan, "wrong-slot", security.OperationBindingSpec{}); !errors.Is(err, ErrInvalidHopSpec) {
		t.Fatalf("Managed 错配槽位 BindPlanTarget 期望 ErrInvalidHopSpec，实际=%v", err)
	}
}

func assertManagedBoundSpec(t *testing.T, hop HopSpec, connPlan SealedConnectionPlan, spec security.OperationBindingSpec) {
	t.Helper()
	if spec.NodeID != "prod-db-01" || spec.NodeIDs != nil {
		t.Fatalf("Managed BindPlanTarget NodeID/NodeIDs 异常: id=%q ids=%v", spec.NodeID, spec.NodeIDs)
	}
	if ep, ok := spec.Endpoint.Get(); !ok || !ep.Equal(hop.Endpoint()) {
		t.Fatalf("Managed BindPlanTarget Endpoint 失配: got=%v", spec.Endpoint)
	}
	if pd, ok := spec.PlanDigest.Get(); !ok || !pd.Equal(connPlan.PlanDigest().SecurityDigest()) {
		t.Fatalf("Managed BindPlanTarget PlanDigest 失配: got=%v", spec.PlanDigest)
	}
	if spec.Tool != "sftp" || spec.Action != "upload" || !slices.Equal(spec.CanonicalPaths, []string{"/etc/app.conf"}) {
		t.Fatalf("BindPlanTarget 未保留调用方字段: %+v", spec)
	}
	if _, err := security.NewOperationBinding(spec); err != nil {
		t.Fatalf("BindPlanTarget(managed) 产物构造 OperationBinding 失败: %v", err)
	}
}

func TestMergePolicySubjectsAggregationAndFailClosed(t *testing.T) {
	if _, err := MergePolicySubjects(); !errors.Is(err, ErrInvalidHopSpec) {
		t.Fatalf("空 MergePolicySubjects 期望 ErrInvalidHopSpec，实际=%v", err)
	}
	managedPlan := mustSealPlan(t, mustOriginHop(t, 0, option.OriginManaged, "prod-db-01", "db.prod.local", "10.1.0.5:22"))
	adHocPlan := mustSealPlan(t, mustOriginHop(t, 0, option.OriginAdHoc, "Prod-Web", "Prod-Web", "10.2.0.8:2222"))

	tbManaged, err := DeriveTargetPolicyBinding("", managedPlan)
	if err != nil {
		t.Fatalf("DeriveTargetPolicyBinding(managed): %v", err)
	}
	tbAdHoc, err := DeriveTargetPolicyBinding("adhoc-deadbeef", adHocPlan)
	if err != nil {
		t.Fatalf("DeriveTargetPolicyBinding(adhoc): %v", err)
	}
	if _, err := MergePolicySubjects(tbManaged, TargetPolicyBinding{}); !errors.Is(err, ErrInvalidHopSpec) {
		t.Fatalf("含无效绑定的 MergePolicySubjects 期望 ErrInvalidHopSpec，实际=%v", err)
	}
	merged, err := MergePolicySubjects(tbAdHoc, tbManaged, tbManaged)
	if err != nil {
		t.Fatalf("MergePolicySubjects 失败: %v", err)
	}
	wantMerged := []string{"10.2.0.8", "Prod-Web", "adhoc-deadbeef", "prod-db-01", "prod-web"}
	if !slices.Equal(merged, wantMerged) {
		t.Fatalf("MergePolicySubjects 失配:\nwant=%v\ngot =%v", wantMerged, merged)
	}
}
