package inventory_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestRenameNode_CascadeProxyJumpParentAliasAndGuards 验证单次 CAS 重命名的全量级联重写与五重安全防线。
func TestRenameNode_CascadeProxyJumpParentAliasAndGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	h := newInvHarness(t, nil)
	host := mustHostWithAliases(t, "h1", "10.0.0.1", 22)
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident := mustIdentWithAuth(t, "id1", "root", agentAuth)
	mustCreateHost(t, h.svc, host)
	mustCreateIdentity(t, h.svc, ident)

	alGW, _ := inventory.ParseAlias("gw")
	bastion := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "bastion"), HostRef: host.ID(), IdentityRef: ident.ID(),
		Aliases: []inventory.Alias{alGW}, Origin: inventory.NewOriginManaged(),
	})
	pj, _ := option.ParseProxyJump("ops@bastion:2222")
	app := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "app"), HostRef: host.ID(), IdentityRef: ident.ID(),
		Proxy: pj, Origin: inventory.NewOriginManaged(),
	})
	childOrig, _ := inventory.NewOriginAdHoc(algebraic.Some(bastion.ID()))
	child := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "child"), HostRef: host.ID(), IdentityRef: ident.ID(), Origin: childOrig,
	})
	for _, n := range []inventory.Node{bastion, app, child} {
		mustCreateNode(t, h.svc, n)
	}

	// 1. !CascadeReferences && !KeepOldIDAsAlias 时因存在反向引用必须 fail-closed 返回 ErrAssetStillReferenced。
	if _, err := h.svc.RenameNode(ctx, ucinv.RenameNodeRequest{
		OldID: bastion.ID(), NewID: mustParseNodeID(t, "gw"),
	}); !errors.Is(err, ucinv.ErrAssetStillReferenced) {
		t.Fatalf("未开启级联与保留别名应返回 ErrAssetStillReferenced，实际=%v", err)
	}

	// 2. 自身别名升级为新 ID（bastion -> gw）不自冲突，且级联重写 ProxyJump（保留 ops@ 与 :2222）与 OriginAdHoc.ParentNode。
	res, err := h.svc.RenameNode(ctx, ucinv.RenameNodeRequest{
		OldID: bastion.ID(), NewID: mustParseNodeID(t, "gw"),
		KeepOldIDAsAlias: true, CascadeReferences: true,
	})
	if err != nil || !res.IsValid() || res.NewID().String() != "gw" || !res.KeptOldAlias() {
		t.Fatalf("RenameNode(bastion->gw) 失败: res=%+v err=%v", res, err)
	}
	if len(res.RewrittenJumpNodes()) != 1 || res.RewrittenJumpNodes()[0].String() != "app" {
		t.Fatalf("RewrittenJumpNodes = %v, want [app]", res.RewrittenJumpNodes())
	}
	if len(res.RewrittenParentNodes()) != 1 || res.RewrittenParentNodes()[0].String() != "child" {
		t.Fatalf("RewrittenParentNodes = %v, want [child]", res.RewrittenParentNodes())
	}
	gotApp, _, _ := h.svc.GetNode(ctx, app.ID(), ucinv.QueryRequest{})
	jc, _ := gotApp.Proxy().(*option.ProxyJumpChain)
	if jc == nil || jc.Hops().Slice()[0].String() != "ops@gw:2222" {
		t.Fatalf("app ProxyJump 应保留 user@ 与 :port 并改写为 ops@gw:2222，实际=%v", gotApp.Proxy())
	}
	gotChild, _, _ := h.svc.GetNode(ctx, child.ID(), ucinv.QueryRequest{})
	var zeroNodeID inventory.NodeID
	if gotOrig, ok := gotChild.Origin().(*inventory.OriginAdHoc); !ok || gotOrig.ParentNode().OrElse(zeroNodeID).String() != "gw" {
		t.Fatalf("child ParentNode 应级联更新为 gw: %+v", gotChild.Origin())
	}
	// LookupNode 按旧 ID（现别名）与新 ID 均可查到。
	if looked, _, lErr := h.svc.LookupNode(ctx, "bastion", ucinv.QueryRequest{}); lErr != nil || looked.ID().String() != "gw" {
		t.Fatalf("LookupNode(old alias bastion) = (%+v, %v)", looked, lErr)
	}

	// 3. 顶层 options.proxy、入站 ~/.ssh/config、活跃首连租约与护栏降级防线验证。
	assertExternalAndPolicyRenameGuards(t, ctx)
}

func assertExternalAndPolicyRenameGuards(t *testing.T, ctx context.Context) {
	t.Helper()
	pjOpenSSH, _ := option.ParseProxyJump("prod-db")
	oshInbound := mustVirtualHost(t, "ext-app", "198.51.100.88", 22, "ops", option.UnsetOptionLayer().WithProxyRoute(pjOpenSSH))
	oshSrc := &staticOpenSSHStub{vhs: []ports.OpenSSHVirtualHost{oshInbound}}

	ruleProd, _ := security.NewNodeOverrideRuleWithFloor("prod-*", security.RiskSafe, security.DecisionKindNeedApproval)
	overrides, _ := security.NewNodeOverrides(ruleProd)
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackDeny,
		NodeOverrides:     algebraic.Some(overrides),
	})

	h := newInvHarness(t, nil)
	host := mustHostWithAliases(t, "h-p", "10.0.0.9", 22)
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident := mustIdentWithAuth(t, "id-p", "root", agentAuth)
	mustCreateHost(t, h.svc, host)
	mustCreateIdentity(t, h.svc, ident)
	prodDB := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-db"), HostRef: host.ID(), IdentityRef: ident.ID(), Origin: inventory.NewOriginManaged(),
	})
	mustCreateNode(t, h.svc, prodDB)

	// 3a. 顶层 globalOptions.Proxy 指向 prod-db 时，!KeepOldIDAsAlias 必须拒绝。
	pjGlobal, _ := option.ParseProxyJump("prod-db")
	svcGlobal, _ := ucinv.NewService(ucinv.ServiceConfig{
		Store: h.store, Gate: h.gate, GlobalOptions: option.UnsetOptionLayer().WithProxyRoute(pjGlobal),
	})
	if _, err := svcGlobal.RenameNode(ctx, ucinv.RenameNodeRequest{
		OldID: prodDB.ID(), NewID: mustParseNodeID(t, "prod-db2"), CascadeReferences: true,
	}); !errors.Is(err, ucinv.ErrAssetStillReferenced) {
		t.Fatalf("顶层 globalOptions.Proxy 依赖时未保留旧别名应返回 ErrAssetStillReferenced，实际=%v", err)
	}

	// 3b. 入站 ~/.ssh/config 虚拟主机跳板依赖 prod-db 时，!KeepOldIDAsAlias 必须拒绝。
	svcOSH, _ := ucinv.NewService(ucinv.ServiceConfig{Store: h.store, Gate: h.gate, OpenSSH: oshSrc})
	if _, err := svcOSH.RenameNode(ctx, ucinv.RenameNodeRequest{
		OldID: prodDB.ID(), NewID: mustParseNodeID(t, "prod-db2"), CascadeReferences: true,
	}); !errors.Is(err, ucinv.ErrAssetStillReferenced) {
		t.Fatalf("入站 OpenSSH 跳板依赖时未保留旧别名应返回 ErrAssetStillReferenced，实际=%v", err)
	}

	// 3c. 护栏单调性：strict_agent 下 prod-db -> dev-db（护栏减弱）必须返回 gate.ErrScopeEscalated；
	// DirectOperator 下默认放行并返回 PolicyDriftWarnings（StrictPolicyDrift=true 亦拦截）。
	assertGuardrailDriftBehavior(t, ctx, h, pol, prodDB.ID())

	// 3d. 活跃零机密 AuthAgent PendingEnrollmentLease 期间禁止对目标节点重命名或删除。
	stagedNode := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "staging-enroll"), HostRef: host.ID(), IdentityRef: ident.ID(), Origin: inventory.NewOriginManaged(),
	})
	_, _ = h.svc.WithPendingEnrollment(ctx, ucinv.PendingEnrollmentRequest{Node: stagedNode}, func(sc context.Context, lease *ucinv.PendingEnrollmentLease) error {
		if _, err := h.svc.RenameNode(sc, ucinv.RenameNodeRequest{OldID: mustParseNodeID(t, "dev-db"), NewID: stagedNode.ID()}); !errors.Is(err, ucinv.ErrInvalidRequest) {
			t.Fatalf("目标新 ID 正处于活跃首连暂存租约时应拦截，实际=%v", err)
		}
		return lease.Cancel(sc, "done")
	})
}

func assertGuardrailDriftBehavior(t *testing.T, ctx context.Context, h *invTestHarness, pol gate.GuardrailPolicy, prodID inventory.NodeID) {
	t.Helper()
	pid1, _ := ports.ParseProcessInstanceID("proc-rename-strict")
	sinkStrict, err := h.cluster.NewSink(pid1)
	if err != nil {
		t.Fatalf("NewSink(strict): %v", err)
	}
	t.Cleanup(func() { _ = sinkStrict.Close() })
	// strict_agent 下：规则将 "10.0.0.9-*" 设为需审批（高于默认 RiskDangerous 阈值），
	// 通过 UpdateHost(SyncDerivedNodeIDs=true) 企图将 10.0.0.9-22 同步改名为 10.0.0.88-22（削弱护栏）必须返回 ErrScopeEscalated！
	ruleIP, _ := security.NewNodeOverrideRuleWithFloor("10.0.0.9-*", security.RiskSafe, security.DecisionKindNeedApproval)
	ovIP, _ := security.NewNodeOverrides(ruleIP)
	polStrict, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous, NoElicitFallback: gate.NoElicitFallbackDeny,
		NodeOverrides: algebraic.Some(ovIP),
	})
	strictGate, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: polStrict, AuditSink: sinkStrict, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate(strict): %v", err)
	}
	svcStrict, _ := ucinv.NewService(ucinv.ServiceConfig{Store: h.store, Gate: strictGate})
	idP, _ := inventory.ParseIdentityID("id-p")
	ipNode := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "10.0.0.9-22"), HostRef: mustParseHostID(t, "h-p"), IdentityRef: idP, Origin: inventory.NewOriginManaged(),
	})
	mustCreateNode(t, h.svc, ipNode)
	if _, err := svcStrict.UpdateHost(ctx, ucinv.HostMutationRequest{
		Host: mustHostWithAliases(t, "h-p", "10.0.0.88", 22), SyncDerivedNodeIDs: true,
	}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("strict_agent 下派生同步削弱护栏应返回 ErrScopeEscalated，实际=%v", err)
	}

	pid2, _ := ports.ParseProcessInstanceID("proc-rename-cli")
	sinkCLI, err := h.cluster.NewSink(pid2)
	if err != nil {
		t.Fatalf("NewSink(cli): %v", err)
	}
	t.Cleanup(func() { _ = sinkCLI.Close() })
	cliGate, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileDirectOperator, Policy: pol, AuditSink: sinkCLI, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate(cli): %v", err)
	}
	svcCLI, _ := ucinv.NewService(ucinv.ServiceConfig{Store: h.store, Gate: cliGate})
	devID := mustParseNodeID(t, "dev-db")
	if _, err := svcCLI.RenameNode(ctx, ucinv.RenameNodeRequest{
		OldID: prodID, NewID: devID, StrictPolicyDrift: true,
	}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("StrictPolicyDrift=true 削弱护栏应返回 ErrScopeEscalated，实际=%v", err)
	}
	resCLI, err := svcCLI.RenameNode(ctx, ucinv.RenameNodeRequest{OldID: prodID, NewID: devID})
	if err != nil || len(resCLI.PolicyDriftWarnings()) == 0 {
		t.Fatalf("DirectOperator 削弱护栏应成功并返回 PolicyDriftWarnings: res=%+v err=%v", resCLI, err)
	}
}

// TestUpdateHostAndIdentity_SyncDerivedNodeIDsAndBundlePrune 验证：
//  1. 共享 Host 更新端点时，默认不静默改名且发射 StaleNodeIDWarning；开启 SyncDerivedNodeIDs 时单次 CAS 批量同步并级联批内跳板；
//  2. UpdateIdentity 修改用户时对称同步派生 NodeID；
//  3. UpdateNode 移除被跳板引用别名时支持默认拒绝与 CascadeRemovedAliasRefs 原子改写；
//  4. UpsertManagedNodeBundle(RenameFrom) 单次 CAS 改名、级联跳板并清理孤儿独占旧 Host/Identity。
func TestUpdateHostAndIdentity_SyncDerivedNodeIDsAndBundlePrune(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	h := newInvHarness(t, nil)
	hostShared := mustHostWithAliases(t, "10.0.0.1-10039", "10.0.0.1", 10039)
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idRoot := mustIdentWithAuth(t, "id-root", "root", agentAuth)
	idOps := mustIdentWithAuth(t, "id-ops", "ops", agentAuth)
	mustCreateHost(t, h.svc, hostShared)
	mustCreateIdentity(t, h.svc, idRoot)
	mustCreateIdentity(t, h.svc, idOps)

	nRoot := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "root-10.0.0.1-10039"), HostRef: hostShared.ID(), IdentityRef: idRoot.ID(), Origin: inventory.NewOriginManaged(),
	})
	pjToRoot, _ := option.ParseProxyJump("root-10.0.0.1-10039")
	nOps := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "ops-10.0.0.1-10039"), HostRef: hostShared.ID(), IdentityRef: idOps.ID(),
		Proxy: pjToRoot, Origin: inventory.NewOriginManaged(),
	})
	nSemantic := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-vm39"), HostRef: hostShared.ID(), IdentityRef: idRoot.ID(), Origin: inventory.NewOriginManaged(),
	})
	for _, n := range []inventory.Node{nRoot, nOps, nSemantic} {
		mustCreateNode(t, h.svc, n)
	}

	// 1. 默认不静默改名，返回 2 条 StaleNodeIDWarning（不含语义名 prod-vm39）。
	hostStep1 := mustHostWithAliases(t, "10.0.0.1-10039", "10.0.0.5", 10039)
	mutWarn, err := h.svc.UpdateHost(ctx, ucinv.HostMutationRequest{Host: hostStep1})
	if err != nil || len(mutWarn.RenamedNodes()) != 0 || len(mutWarn.Warnings()) != 2 {
		t.Fatalf("默认 UpdateHost 期望 0 改名 + 2 告警: renamed=%v warnings=%+v err=%v", mutWarn.RenamedNodes(), mutWarn.Warnings(), err)
	}
	// 还原回 10.0.0.1:10039 后再测 SyncDerivedNodeIDs=true 批量同步。
	if _, err := h.svc.UpdateHost(ctx, ucinv.HostMutationRequest{Host: hostShared}); err != nil {
		t.Fatalf("restore host: %v", err)
	}
	hostNew := mustHostWithAliases(t, "10.0.0.1-10039", "10.0.0.2", 20022)
	mutSync, err := h.svc.UpdateHost(ctx, ucinv.HostMutationRequest{Host: hostNew, SyncDerivedNodeIDs: true})
	if err != nil || len(mutSync.RenamedNodes()) != 2 {
		t.Fatalf("SyncDerivedNodeIDs UpdateHost 期望 2 条改名记录: renamed=%+v err=%v", mutSync.RenamedNodes(), err)
	}
	gotOps, _, err := h.svc.GetNode(ctx, mustParseNodeID(t, "ops-10.0.0.2-20022"), ucinv.QueryRequest{})
	if err != nil {
		t.Fatalf("ops 节点应已同步为 ops-10.0.0.2-20022: %v", err)
	}
	if jc, ok := gotOps.Proxy().(*option.ProxyJumpChain); !ok || jc.Hops().Slice()[0].Host() != "root-10.0.0.2-20022" {
		t.Fatalf("批内互指 ProxyJump 应级联更新为 root-10.0.0.2-20022: %v", gotOps.Proxy())
	}
	if _, _, err := h.svc.GetNode(ctx, nSemantic.ID(), ucinv.QueryRequest{}); err != nil {
		t.Fatalf("业务语义名 prod-vm39 绝不得误改: %v", err)
	}

	// 2. UpdateIdentity(SyncDerivedNodeIDs=true) 同步用户名派生 NodeID。
	idAdmin := mustIdentWithAuth(t, "id-root", "admin", agentAuth)
	mutIDSync, err := h.svc.UpdateIdentity(ctx, ucinv.IdentityMutationRequest{Identity: idAdmin, SyncDerivedNodeIDs: true})
	if err != nil || len(mutIDSync.RenamedNodes()) != 1 || mutIDSync.RenamedNodes()[0].NewID.String() != "admin-10.0.0.2-20022" {
		t.Fatalf("UpdateIdentity SyncDerivedNodeIDs 失配: renamed=%+v err=%v", mutIDSync.RenamedNodes(), err)
	}

	// 3. UpsertManagedNodeBundle(RenameFrom) 单次 CAS 改名、级联跳板并清理孤儿旧独占实体。
	assertBundleRenameAndAliasCascade(t, ctx, h, agentAuth)
}

func assertBundleRenameAndAliasCascade(t *testing.T, ctx context.Context, h *invTestHarness, agentAuth inventory.AuthMethod) {
	t.Helper()
	hOld := mustHostWithAliases(t, "host-solo-old", "10.0.9.1", 22)
	idOld := mustIdentWithAuth(t, "id-solo-old", "deploy", agentAuth)
	mustCreateHost(t, h.svc, hOld)
	mustCreateIdentity(t, h.svc, idOld)
	alSolo, _ := inventory.ParseAlias("solo-al")
	nSolo := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "solo-old"), HostRef: hOld.ID(), IdentityRef: idOld.ID(),
		Aliases: []inventory.Alias{alSolo}, Origin: inventory.NewOriginManaged(),
	})
	pjAl, _ := option.ParseProxyJump("solo-al")
	nDown := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "down-solo"), HostRef: hOld.ID(), IdentityRef: idOld.ID(),
		Proxy: pjAl, Origin: inventory.NewOriginManaged(),
	})
	mustCreateNode(t, h.svc, nSolo)
	mustCreateNode(t, h.svc, nDown)

	// 移除被引用别名 solo-al：默认拒绝，CascadeRemovedAliasRefs=true 改写为规范 ID solo-old。
	nSoloNoAl := mustNewNode(t, inventory.NodeSpec{
		ID: nSolo.ID(), HostRef: hOld.ID(), IdentityRef: idOld.ID(), Origin: inventory.NewOriginManaged(),
	})
	if _, err := h.svc.UpdateNode(ctx, ucinv.NodeMutationRequest{Node: nSoloNoAl}); !errors.Is(err, ucinv.ErrAssetStillReferenced) {
		t.Fatalf("移除被跳板引用别名默认应返回 ErrAssetStillReferenced，实际=%v", err)
	}
	if _, err := h.svc.UpdateNode(ctx, ucinv.NodeMutationRequest{Node: nSoloNoAl, CascadeRemovedAliasRefs: true}); err != nil {
		t.Fatalf("CascadeRemovedAliasRefs=true 失败: %v", err)
	}
	gotDown, _, _ := h.svc.GetNode(ctx, nDown.ID(), ucinv.QueryRequest{})
	if jc, ok := gotDown.Proxy().(*option.ProxyJumpChain); !ok || jc.Hops().Slice()[0].Host() != "solo-old" {
		t.Fatalf("被删别名引用应改写为 solo-old: %v", gotDown.Proxy())
	}

	// 将 down-solo 改为使用另一独立 Host 后，solo-old 独占 host-solo-old，再用 Bundle RenameFrom 验证清理旧独占 Host。
	hOther := mustHostWithAliases(t, "host-other", "10.0.9.2", 22)
	mustCreateHost(t, h.svc, hOther)
	nDownRebound := mustNewNode(t, inventory.NodeSpec{
		ID: nDown.ID(), HostRef: hOther.ID(), IdentityRef: idOld.ID(), Proxy: gotDown.Proxy(), Origin: inventory.NewOriginManaged(),
	})
	if _, err := h.svc.UpdateNode(ctx, ucinv.NodeMutationRequest{Node: nDownRebound}); err != nil {
		t.Fatalf("rebind down-solo: %v", err)
	}

	hNew := mustHostWithAliases(t, "host-solo-new", "10.0.9.9", 2222)
	nSoloNew := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "solo-new"), HostRef: hNew.ID(), IdentityRef: idOld.ID(), Origin: inventory.NewOriginManaged(),
	})
	mutB, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: hNew, Identity: idOld, Node: nSoloNew,
		RenameFrom: algebraic.Some(nSolo.ID()), CascadeReferences: true, PruneOrphanedEntities: true,
	})
	if err != nil || len(mutB.RenamedNodes()) != 1 {
		t.Fatalf("UpsertManagedNodeBundle(RenameFrom) 失败: res=%+v err=%v", mutB, err)
	}
	if _, _, err := h.svc.GetHost(ctx, hOld.ID(), ucinv.QueryRequest{}); !errors.Is(err, ucinv.ErrAssetNotFound) {
		t.Fatalf("孤儿独占旧 Host host-solo-old 应在同笔 CAS 中清理，实际 err=%v", err)
	}
	gotDown2, _, _ := h.svc.GetNode(ctx, nDown.ID(), ucinv.QueryRequest{})
	if jc, ok := gotDown2.Proxy().(*option.ProxyJumpChain); !ok || jc.Hops().Slice()[0].Host() != "solo-new" {
		t.Fatalf("down-solo 跳板应级联更新为 solo-new: %v", gotDown2.Proxy())
	}
}

type staticOpenSSHStub struct {
	vhs []ports.OpenSSHVirtualHost
}

func (s *staticOpenSSHStub) ListVirtualHosts(context.Context) ([]ports.OpenSSHVirtualHost, error) {
	return s.vhs, nil
}
func (s *staticOpenSSHStub) ResolveTier4(context.Context, option.OriginalHostSpec, algebraic.Option[netaddr.Endpoint]) (option.OptionLayer, error) {
	return option.UnsetOptionLayer(), nil
}

// TestDoctor_NodeIDEndpointMismatchGlobalProxyAndHostShadow 验证 Doctor 新增的 3 项静态防线：
//  1. node_id_endpoint_mismatch（节点 ID 内嵌陈旧 IP/端口）；
//  2. global_proxy_hop_missing（顶层 options.proxy 跳板悬空）；
//  3. openssh_alias_shadowed 覆盖托管 Host 端点/主机别名冲突。
func TestDoctor_NodeIDEndpointMismatchGlobalProxyAndHostShadow(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	h := newInvHarness(t, nil)
	host := mustHostWithAliases(t, "h-stale", "10.0.0.2", 20022, "host-al-shadow")
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident := mustIdentWithAuth(t, "id-stale", "root", agentAuth)
	mustCreateHost(t, h.svc, host)
	mustCreateIdentity(t, h.svc, ident)
	// NodeID 含过期 IP 10.0.0.1（实际端点 10.0.0.2:20022）。
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "root-10.0.0.1-10039"), HostRef: host.ID(), IdentityRef: ident.ID(), Origin: inventory.NewOriginManaged(),
	}))

	pjMissing, _ := option.ParseProxyJump("missing-global-gw")
	vhShadow := mustVirtualHost(t, "host-al-shadow", "198.51.100.99", 22, "ops", option.UnsetOptionLayer())
	svcDoc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store:         h.store,
		Gate:          h.gate,
		OpenSSH:       &staticOpenSSHStub{vhs: []ports.OpenSSHVirtualHost{vhShadow}},
		GlobalOptions: option.UnsetOptionLayer().WithProxyRoute(pjMissing),
	})
	if err != nil {
		t.Fatalf("NewService(doctor): %v", err)
	}
	rep, err := svcDoc.Doctor(ctx, ucinv.DoctorRequest{})
	if err != nil {
		t.Fatalf("Doctor: %v", err)
	}
	seen := make(map[string]bool)
	for _, f := range rep.Findings {
		seen[f.Code] = true
	}
	for _, want := range []string{"node_id_endpoint_mismatch", "global_proxy_hop_missing", "openssh_alias_shadowed"} {
		if !seen[want] {
			t.Fatalf("Doctor 缺少预期告警码 %q，实际 findings=%+v", want, rep.Findings)
		}
	}
}
