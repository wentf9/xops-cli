package engineutil_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestToAutoTargetNodes_PopulatesPolicySubjectsForNon22AdHocAndManaged(t *testing.T) {
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	unset := option.UnsetOptionLayer()

	managedEP, _ := netaddr.ParseEndpoint("10.10.0.5:2222")
	managedPol, err := option.ResolveEffectivePolicy(option.OriginManaged, managedEP, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(managed): %v", err)
	}
	managedHop, err := plan.NewHopSpecFromAuth(0, "app-prod", user, auth, managedPol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth(managed): %v", err)
	}
	managedPlan, _ := plan.SealConnectionPlan(managedHop)
	managedHostID, _ := inventory.ParseHostID("h-app-prod")
	managedHostAlias, _ := inventory.ParseAlias("hap")
	managedRT := resolver.NewResolvedTarget(resolver.ResolvedTargetSpec{
		NodeID:      "app-prod",
		Origin:      inventory.NewOriginManaged(),
		HostID:      algebraic.Some(managedHostID),
		HostAliases: []inventory.Alias{managedHostAlias},
		Policy:      managedPol,
		Plan:        managedPlan,
	})

	adhocOrig, _ := option.ParseOriginalHost("Web-Edge.Internal")
	adhocPol, err := option.ResolveEffectivePolicyWithOriginalHost(option.OriginAdHoc, adhocOrig, 2222, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicyWithOriginalHost(adhoc): %v", err)
	}
	adhocHop, err := plan.NewHopSpecFromAuth(0, "Web-Edge.Internal:2222", user, auth, adhocPol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth(adhoc): %v", err)
	}
	adhocPlan, _ := plan.SealConnectionPlan(adhocHop)
	originAdHoc, _ := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	adhocRT := resolver.NewResolvedTarget(resolver.ResolvedTargetSpec{
		NodeID: "Web-Edge.Internal:2222",
		Origin: originAdHoc,
		Policy: adhocPol,
		Plan:   adhocPlan,
	})

	nodes, err := engineutil.ToAutoTargetNodes([]resolver.ResolvedTarget{managedRT, adhocRT})
	if err != nil {
		t.Fatalf("ToAutoTargetNodes: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("期望 2 个 TargetNode，实际=%d", len(nodes))
	}
	if got := nodes[0].PolicySubjects(); !slices.Equal(got, []string{"app-prod"}) {
		t.Fatalf("Managed TargetNode PolicySubjects 失配: got=%v", got)
	}
	if gotHID, ok := nodes[0].HostID().Get(); !ok || !gotHID.Equal(managedHostID) {
		t.Fatalf("Managed TargetNode 必须透传 HostID: got=(%v, %v)", gotHID, ok)
	}
	if gotHA := nodes[0].HostAliases(); len(gotHA) != 1 || !gotHA[0].Equal(managedHostAlias) {
		t.Fatalf("Managed TargetNode 必须透传 HostAliases: got=%v", gotHA)
	}
	adhocSubjects := nodes[1].PolicySubjects()
	for _, want := range []string{nodes[1].NodeID().String(), "web-edge.internal", "Web-Edge.Internal"} {
		if !slices.Contains(adhocSubjects, want) {
			t.Fatalf("非 22 端口 AdHoc TargetNode PolicySubjects 缺少 %q: id=%s subjects=%v", want, nodes[1].NodeID(), adhocSubjects)
		}
	}

	assertBatchSCPPolicyBindingValidation(t, managedRT, adhocRT)
}

func assertBatchSCPPolicyBindingValidation(t *testing.T, managedRT, adhocRT resolver.ResolvedTarget) {
	t.Helper()
	wrongSlot, _ := inventory.ParseNodeID("other-node")
	if _, err := engineutil.ToBatchSCPTargets([]engineutil.BatchSCPTarget{
		{Target: managedRT, SlotNodeID: wrongSlot},
	}, uctrans.PrivilegeOptions{}); !errors.Is(err, engineutil.ErrInvalidRequest) {
		t.Fatalf("Managed BatchSCPTarget 错配 SlotNodeID 期望 ErrInvalidRequest，实际=%v", err)
	}
	if batchTargets, err := engineutil.ToBatchSCPTargets([]engineutil.BatchSCPTarget{
		{Target: managedRT},
		{Target: adhocRT},
	}, uctrans.PrivilegeOptions{}); err != nil || len(batchTargets) != 2 {
		t.Fatalf("合法 BatchSCPTarget 转换失败: len=%d err=%v", len(batchTargets), err)
	}
}

func TestInheritTransferPrivilege_PromptModePrecedenceAndSubFieldRules(t *testing.T) {
	privRT, plainRT, sudoPol, nodeRef := buildPrivInheritTestTargets(t)
	assertInheritTransferPrivForceAndExplicit(t, privRT, sudoPol)
	assertInheritTransferPrivNodeDefaultAndNoInherit(t, privRT, plainRT, nodeRef)
	assertBatchSCPPromptModeNoInheritAndPriv(t, privRT, plainRT)
	assertBatchSCPPromptModeMixed(t, privRT, plainRT, sudoPol)
	assertBatchSCPRequestDenyPreservedOnItemOverrides(t, privRT, plainRT, sudoPol)
}

func assertInheritTransferPrivForceAndExplicit(t *testing.T, privRT resolver.ResolvedTarget, sudoPol inventory.PrivilegePolicy) {
	t.Helper()
	reqRef, _ := secret.ParseRef("vault/req-pw")
	forced := engineutil.InheritTransferPrivilege(uctrans.PrivilegeOptions{
		Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce,
	}, privRT)
	if !forced.IsActive() || forced.PasswordRef.IsSome() || forced.PromptMode != ports.PrivilegePromptForce {
		t.Fatalf("Force 必须压制节点 PasswordRef: %+v", forced)
	}
	explicit := engineutil.InheritTransferPrivilege(uctrans.PrivilegeOptions{
		Policy: algebraic.Some(sudoPol), PasswordRef: algebraic.Some(reqRef),
	}, privRT)
	if got, ok := explicit.PasswordRef.Get(); !ok || !got.Equal(reqRef) {
		t.Fatalf("显式 PasswordRef 应优先生效: got=(%v,%v)", got, ok)
	}
	forceNoPol := engineutil.InheritTransferPrivilege(uctrans.PrivilegeOptions{PromptMode: ports.PrivilegePromptForce}, privRT)
	if forceNoPol.Policy.IsSome() || forceNoPol.PasswordRef.IsSome() {
		t.Fatalf("Force 无 Policy 不可静默继承节点策略: %+v", forceNoPol)
	}
}

func assertInheritTransferPrivNodeDefaultAndNoInherit(t *testing.T, privRT, plainRT resolver.ResolvedTarget, nodeRef secret.Ref) {
	t.Helper()
	onDemandNoInherit := engineutil.InheritTransferPrivilege(uctrans.PrivilegeOptions{PromptMode: ports.PrivilegePromptOnDemand}, privRT)
	if onDemandNoInherit.IsActive() || onDemandNoInherit.PasswordRef.IsSome() || onDemandNoInherit.PromptMode != ports.PrivilegePromptOnDemand {
		t.Fatalf("默认关闭隐式继承时 OnDemand 无 Policy 不应提权: %+v", onDemandNoInherit)
	}
	denyNoInherit := engineutil.InheritTransferPrivilege(uctrans.PrivilegeOptions{PromptMode: ports.PrivilegePromptDeny}, privRT)
	if denyNoInherit.IsActive() || denyNoInherit.PasswordRef.IsSome() || denyNoInherit.PromptMode != ports.PrivilegePromptDeny {
		t.Fatalf("默认关闭隐式继承时 Deny 无 Policy 不应提权: %+v", denyNoInherit)
	}
	onDemandPriv := engineutil.InheritTransferPrivilege(uctrans.PrivilegeOptions{UseNodeDefault: true, PromptMode: ports.PrivilegePromptOnDemand}, privRT)
	if !onDemandPriv.IsActive() || onDemandPriv.UseNodeDefault || onDemandPriv.PromptMode != ports.PrivilegePromptOnDemand || !onDemandPriv.PasswordRef.IsSome() {
		t.Fatalf("显式 --priv 应继承节点策略与口令引用: %+v", onDemandPriv)
	}
	denyPriv := engineutil.InheritTransferPrivilege(uctrans.PrivilegeOptions{UseNodeDefault: true, PromptMode: ports.PrivilegePromptDeny}, privRT)
	if !denyPriv.IsActive() || denyPriv.PromptMode != ports.PrivilegePromptDeny || !denyPriv.PasswordRef.IsSome() {
		t.Fatalf("显式 --priv + Deny 应继承节点策略与口令引用并保留 Deny: %+v", denyPriv)
	}
	if got, _ := denyPriv.PasswordRef.Get(); !got.Equal(nodeRef) {
		t.Fatalf("Deny 继承节点 PasswordRef 失配: %v", got)
	}
	autoFallback := engineutil.InheritTransferPrivilege(uctrans.PrivilegeOptions{UseNodeDefault: true, PromptMode: ports.PrivilegePromptDeny}, plainRT)
	if pol, ok := autoFallback.Policy.Get(); !ok || pol.Method() != inventory.PrivilegePolicyAuto || autoFallback.PromptMode != ports.PrivilegePromptDeny {
		t.Fatalf("无提权节点 --priv 应回落 auto 并保留 Deny: %+v", autoFallback)
	}
	denyPlain := engineutil.InheritTransferPrivilege(uctrans.PrivilegeOptions{PromptMode: ports.PrivilegePromptDeny}, plainRT)
	if denyPlain.Policy.IsSome() || denyPlain.PasswordRef.IsSome() || denyPlain.PromptMode != ports.PrivilegePromptDeny {
		t.Fatalf("无提权节点 Deny 应保持非提权空操作: %+v", denyPlain)
	}
}

func assertBatchSCPPromptModeNoInheritAndPriv(t *testing.T, privRT, plainRT resolver.ResolvedTarget) {
	t.Helper()
	gotNoInherit, err := engineutil.ToBatchSCPTargets([]engineutil.BatchSCPTarget{
		{Target: privRT},
		{Target: plainRT},
	}, uctrans.PrivilegeOptions{PromptMode: ports.PrivilegePromptDeny})
	if err != nil || len(gotNoInherit) != 2 {
		t.Fatalf("ToBatchSCPTargets(default Deny): len=%d err=%v", len(gotNoInherit), err)
	}
	if gotNoInherit[0].Privilege.IsActive() || gotNoInherit[0].Privilege.PromptMode != ports.PrivilegePromptDeny {
		t.Fatalf("未传 --priv 时不应隐式继承节点提权: %+v", gotNoInherit[0].Privilege)
	}
	if gotNoInherit[1].Privilege.IsActive() || gotNoInherit[1].Privilege.PromptMode != ports.PrivilegePromptDeny {
		t.Fatalf("顶层 Deny 对无提权目标应保持非提权 Deny: %+v", gotNoInherit[1].Privilege)
	}
	gotDeny, err := engineutil.ToBatchSCPTargets([]engineutil.BatchSCPTarget{
		{Target: privRT},
		{Target: plainRT},
	}, uctrans.PrivilegeOptions{UseNodeDefault: true, PromptMode: ports.PrivilegePromptDeny})
	if err != nil || len(gotDeny) != 2 {
		t.Fatalf("ToBatchSCPTargets(--priv Deny): len=%d err=%v", len(gotDeny), err)
	}
	if !gotDeny[0].Privilege.IsActive() || gotDeny[0].Privilege.PromptMode != ports.PrivilegePromptDeny || !gotDeny[0].Privilege.PasswordRef.IsSome() {
		t.Fatalf("顶层 --priv Deny 应传播至继承节点策略的目标: %+v", gotDeny[0].Privilege)
	}
	if pol, ok := gotDeny[1].Privilege.Policy.Get(); !ok || pol.Method() != inventory.PrivilegePolicyAuto || gotDeny[1].Privilege.PromptMode != ports.PrivilegePromptDeny {
		t.Fatalf("顶层 --priv Deny 对无提权目标应回落 auto: %+v", gotDeny[1].Privilege)
	}
}

func assertBatchSCPPromptModeMixed(t *testing.T, privRT, plainRT resolver.ResolvedTarget, sudoPol inventory.PrivilegePolicy) {
	t.Helper()
	gotMixed, err := engineutil.ToBatchSCPTargets([]engineutil.BatchSCPTarget{
		{Target: privRT},
		{Target: plainRT, Privilege: uctrans.PrivilegeOptions{PromptMode: ports.PrivilegePromptDeny}},
	}, uctrans.PrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce})
	if err != nil || len(gotMixed) != 2 {
		t.Fatalf("ToBatchSCPTargets(mixed Force/Deny): len=%d err=%v", len(gotMixed), err)
	}
	if gotMixed[0].Privilege.PromptMode != ports.PrivilegePromptForce || gotMixed[0].Privilege.PasswordRef.IsSome() {
		t.Fatalf("顶层 Force 应压制节点 PasswordRef: %+v", gotMixed[0].Privilege)
	}
	if !gotMixed[1].Privilege.IsActive() || gotMixed[1].Privilege.PromptMode != ports.PrivilegePromptDeny {
		t.Fatalf("目标级 Deny 应覆盖顶层 Force 并继承顶层 Policy: %+v", gotMixed[1].Privilege)
	}
}

func assertBatchSCPRequestDenyPreservedOnItemOverrides(
	t *testing.T,
	privRT, plainRT resolver.ResolvedTarget,
	sudoPol inventory.PrivilegePolicy,
) {
	t.Helper()
	doasPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyDoas})
	targetUser, _ := option.ParseUsername("admin")
	reqRef, _ := secret.ParseRef("vault/item-pw")

	got, err := engineutil.ToBatchSCPTargets([]engineutil.BatchSCPTarget{
		{Target: plainRT, Privilege: uctrans.PrivilegeOptions{Policy: algebraic.Some(sudoPol)}},
		{Target: privRT, Privilege: uctrans.PrivilegeOptions{Policy: algebraic.Some(doasPol), PasswordRef: algebraic.Some(reqRef)}},
		{Target: privRT, Privilege: uctrans.PrivilegeOptions{TargetUser: algebraic.Some(targetUser)}},
		{Target: plainRT, Privilege: uctrans.PrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce}},
	}, uctrans.PrivilegeOptions{PromptMode: ports.PrivilegePromptDeny})
	if err != nil || len(got) != 4 {
		t.Fatalf("ToBatchSCPTargets(request Deny with item overrides): len=%d err=%v", len(got), err)
	}
	if !got[0].Privilege.IsActive() || got[0].Privilege.PromptMode != ports.PrivilegePromptDeny {
		t.Fatalf("目标项显式 Policy 未设 PromptMode 时必须继承请求级 Deny: %+v", got[0].Privilege)
	}
	if !got[1].Privilege.IsActive() || got[1].Privilege.PromptMode != ports.PrivilegePromptDeny || !got[1].Privilege.PasswordRef.IsSome() {
		t.Fatalf("目标项显式 Policy+PasswordRef 时必须继承请求级 Deny 且保留 PasswordRef: %+v", got[1].Privilege)
	}
	if got[2].Privilege.PromptMode != ports.PrivilegePromptDeny || !got[2].Privilege.TargetUser.IsSome() {
		t.Fatalf("目标项仅设子字段 TargetUser 时必须继承请求级 Deny: %+v", got[2].Privilege)
	}
	if got[3].Privilege.PromptMode != ports.PrivilegePromptForce {
		t.Fatalf("目标项显式 Force 不应被请求级 Deny 覆盖: %+v", got[3].Privilege)
	}
}

func buildPrivInheritTestTargets(t *testing.T) (resolver.ResolvedTarget, resolver.ResolvedTarget, inventory.PrivilegePolicy, secret.Ref) {
	t.Helper()
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	unset := option.UnsetOptionLayer()
	ep1, _ := netaddr.ParseEndpoint("10.10.1.1:22")
	pol1, _ := option.ResolveEffectivePolicy(option.OriginManaged, ep1, unset, unset, unset, unset)
	hop1, _ := plan.NewHopSpecFromAuth(0, "priv-node", user, auth, pol1)
	p1, _ := plan.SealConnectionPlan(hop1)
	ep2, _ := netaddr.ParseEndpoint("10.10.1.2:22")
	pol2, _ := option.ResolveEffectivePolicy(option.OriginManaged, ep2, unset, unset, unset, unset)
	hop2, _ := plan.NewHopSpecFromAuth(0, "plain-node", user, auth, pol2)
	p2, _ := plan.SealConnectionPlan(hop2)
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	nodeRef, _ := secret.ParseRef("vault/node-sudo")
	privRT := resolver.NewResolvedTarget(resolver.ResolvedTargetSpec{
		NodeID: "priv-node", Origin: inventory.NewOriginManaged(), Policy: pol1, Plan: p1,
		Privilege: algebraic.Some(sudoPol), PrivilegePasswordRef: algebraic.Some(nodeRef),
	})
	plainRT := resolver.NewResolvedTarget(resolver.ResolvedTargetSpec{
		NodeID: "plain-node", Origin: inventory.NewOriginManaged(), Policy: pol2, Plan: p2,
	})
	return privRT, plainRT, sudoPol, nodeRef
}
