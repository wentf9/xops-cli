package inventory

import (
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
)

// TestSyncBlocker1_NoCrossExternalIDTheftAndOrderIndependentRemap 回归验证评审 Blocker #1：
// (a) 删除原 ExternalID 并新增同 ID 异 ExternalID 节点不得零冲突窃取原节点 Vault 提权凭据/Profiles/IdentityRef；
// (b) 同 ID 新主机（字典序更小）与同源重映射主机共存时，两遍匹配不受字典序影响且不丢失 nodeRemap。
func TestSyncBlocker1_NoCrossExternalIDTheftAndOrderIndependentRemap(t *testing.T) {
	scopeKey := "/home/ops/.ssh/config"
	scope := mustScopeOpt(t, "openssh", scopeKey)
	epProd, _ := netaddr.ParseEndpoint("10.0.0.1:22")
	epEvil, _ := netaddr.ParseEndpoint("192.168.1.99:22")
	u, _ := option.ParseUsername("ops")
	ag, _ := NewAuthAgent(algebraic.None[AgentSpec]())
	profProd, _ := NewProfile(ProfileSpec{ID: mustProfileIDTest(t, "prod-prof")})
	privRef := mustSecretRef(t, "offline", "corp-gw-sudo")

	hProd, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-gw"), Endpoint: epProd, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "10.0.0.1", "")})
	idManual, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "id-manual"), User: u, Auth: ag})
	idSync, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "id-sync"), User: u, Auth: ag, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "ops", "")})
	nGW, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "corp-gw"), HostRef: hProd.ID(), IdentityRef: algebraic.Some(idManual.ID()),
		Profiles: []ProfileID{profProd.ID()}, PrivilegePasswordRef: algebraic.Some(privRef),
		Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "10.0.0.1", ""),
	})
	existing, err := NewGraph(GraphSpec{
		Hosts: []Host{hProd}, Identities: []Identity{idManual, idSync}, Profiles: []Profile{profProd}, Nodes: []Node{nGW},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}

	// 场景 (a)：外部源删除 ExternalID="10.0.0.1" 并新增同 ID 但 ExternalID="corp-gw" 的无关主机。
	hEvil, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-evil"), Endpoint: epEvil, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "corp-gw", "")})
	nEvil, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "corp-gw"), HostRef: hEvil.ID(), IdentityRef: algebraic.Some(idSync.ID()),
		Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "corp-gw", ""),
	})
	bA, _ := NewImportBundle(ImportBundleSpec{SourceFormat: "openssh", Hosts: []Host{hEvil}, Identities: []Identity{idSync}, Nodes: []Node{nEvil}})
	resA, err := ComputeImportPlan(existing, bA, ImportPlanOptions{SyncMode: ImportSyncPrune, SyncScope: scope})
	if err != nil {
		t.Fatalf("ComputeImportPlan(a): %v", err)
	}
	if !hasImportConflict(resA.Report, "node", "corp-gw", "external_id_mismatch") {
		t.Fatalf("跨 ExternalID 同 ID 节点必须报 external_id_mismatch 冲突: %+v", resA.Report.Entries)
	}
	if !hasImportConflict(resA.Report, "node", "corp-gw", "entity_has_vault_secrets") {
		t.Fatalf("原带 Vault 凭据的 corp-gw 必须仍受 Prune 保护: %+v", resA.Report.Entries)
	}
	if gwAfter := findNodeByIDTest(t, resA.Nodes, "corp-gw"); !gwAfter.HostRef().Equal(hProd.ID()) {
		t.Fatalf("corp-gw 不得被跨 ExternalID 新主机篡改 HostRef: got=%v", gwAfter.HostRef())
	}

	// 场景 (b)：同时含 "corp-gw"(ExternalID="corp-gw") 与 "ssh-deadbeef"(ExternalID="10.0.0.1") 及跳板下游 app -> ssh-deadbeef。
	hRemap, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-deadbeef"), Endpoint: epProd, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "10.0.0.1", "")})
	nRemap, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "ssh-deadbeef"), HostRef: hRemap.ID(), IdentityRef: algebraic.Some(idSync.ID()),
		Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "10.0.0.1", ""),
	})
	pjRemap, _ := option.ParseProxyJump("ssh-deadbeef")
	nApp, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "app"), HostRef: hRemap.ID(), IdentityRef: algebraic.Some(idSync.ID()),
		Proxy: pjRemap, Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "app", ""),
	})
	bB, _ := NewImportBundle(ImportBundleSpec{
		SourceFormat: "openssh", Hosts: []Host{hEvil, hRemap}, Identities: []Identity{idSync}, Nodes: []Node{nEvil, nRemap, nApp},
	})
	resB, err := ComputeImportPlan(existing, bB, ImportPlanOptions{SyncMode: ImportSyncUpsert, SyncScope: scope})
	if err != nil {
		t.Fatalf("ComputeImportPlan(b): %v", err)
	}
	if !hasImportConflict(resB.Report, "node", "corp-gw", "external_id_mismatch") {
		t.Fatalf("字典序更小的异源 corp-gw 必须报 external_id_mismatch: %+v", resB.Report.Entries)
	}
	pjWant, _ := option.ParseProxyJump("corp-gw")
	if appAfter := findNodeByIDTest(t, resB.Nodes, "app"); !option.EqualProxyRoute(appAfter.Proxy(), pjWant) {
		t.Fatalf("Pass 1 须保留 nodeRemap[ssh-deadbeef]=corp-gw 并重写 app 跳板: got=%#v", appAfter.Proxy())
	}
}

// TestSyncBlocker2And3_MissingSyncSourceAndAdHocParentClosure 回归验证评审 Blocker #2 与 Blocker #3：
// (1) Upsert/Prune 遇到缺少 SyncSource 的 Host/Identity/Node 必须返回 ErrInvalidSyncSource；
// (2) 悬空/自指 OriginAdHoc.ParentNode 在 AddOnly/Upsert 下必报冲突；随 nRemap 重写的 ParentNode 0 冲突且通过 NewGraph；
// (3) 同步更新不得静默改变节点 OriginManaged <-> OriginAdHoc。
func TestSyncBlocker2And3_MissingSyncSourceAndAdHocParentClosure(t *testing.T) {
	scopeKey := "/home/ops/.ssh/config"
	scope := mustScopeOpt(t, "openssh", scopeKey)
	ep, _ := netaddr.ParseEndpoint("10.60.0.1:22")
	u, _ := option.ParseUsername("ops")
	ag, _ := NewAuthAgent(algebraic.None[AgentSpec]())

	hNoSS, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h1"), Endpoint: ep})
	hSS, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h1"), Endpoint: ep, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "h1", "")})
	idNoSS, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "i1"), User: u, Auth: ag})
	idSS, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "i1"), User: u, Auth: ag, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "i1", "")})
	nNoSS, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "n1"), HostRef: hSS.ID(), IdentityRef: algebraic.Some(idSS.ID()), Origin: NewOriginManaged()})

	for i, spec := range []ImportBundleSpec{
		{SourceFormat: "openssh", Hosts: []Host{hNoSS}},
		{SourceFormat: "openssh", Hosts: []Host{hSS}, Identities: []Identity{idNoSS}},
		{SourceFormat: "openssh", Hosts: []Host{hSS}, Identities: []Identity{idSS}, Nodes: []Node{nNoSS}},
	} {
		b, _ := NewImportBundle(spec)
		if _, err := PlanImportWithOptions(EmptyGraph(), b, ImportPlanOptions{SyncMode: ImportSyncUpsert, SyncScope: scope}); !errors.Is(err, ErrInvalidSyncSource) {
			t.Fatalf("Blocker #2 case[%d]: 缺少 SyncSource 期望 ErrInvalidSyncSource，实际=%v", i, err)
		}
	}

	// Blocker #3：悬空与自指 ParentNode 必须在 finalizeImportReport 中报 adhoc_parent 冲突。
	ghostOrig, _ := NewOriginAdHoc(algebraic.Some(mustNodeIDTest(t, "ghost-parent")))
	nDangling, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "n-dang"), HostRef: hNoSS.ID(), IdentityRef: algebraic.Some(idNoSS.ID()), Origin: ghostOrig})
	bDang, _ := NewImportBundle(ImportBundleSpec{SourceFormat: "openssh", Hosts: []Host{hNoSS}, Identities: []Identity{idNoSS}, Nodes: []Node{nDangling}})
	if rep, err := PlanImport(EmptyGraph(), bDang); err != nil || !rep.HasConflicts() || !hasImportConflict(rep, "graph", "adhoc_parent", rep.Entries[len(rep.Entries)-1].Reason) {
		t.Fatalf("悬空 OriginAdHoc.ParentNode 期望报 graph/adhoc_parent 冲突: err=%v rep=%+v", err, rep)
	}
	selfID := mustNodeIDTest(t, "n-self")
	selfOrig, _ := NewOriginAdHoc(algebraic.Some(selfID))
	nSelf, _ := NewNode(NodeSpec{ID: selfID, HostRef: hNoSS.ID(), IdentityRef: algebraic.Some(idNoSS.ID()), Origin: selfOrig})
	bSelf, _ := NewImportBundle(ImportBundleSpec{SourceFormat: "openssh", Hosts: []Host{hNoSS}, Identities: []Identity{idNoSS}, Nodes: []Node{nSelf}})
	if rep, err := PlanImport(EmptyGraph(), bSelf); err != nil || !rep.HasConflicts() || !hasImportConflict(rep, "graph", "adhoc_parent", rep.Entries[len(rep.Entries)-1].Reason) {
		t.Fatalf("自指 OriginAdHoc.ParentNode 期望报 graph/adhoc_parent 冲突: err=%v rep=%+v", err, rep)
	}
	assertAdHocParentRemapAndOriginGuard(t, scopeKey, scope, hSS, idSS)
}

func assertAdHocParentRemapAndOriginGuard(t *testing.T, scopeKey string, scope algebraic.Option[SyncScope], hSS Host, idSS Identity) {
	t.Helper()
	nParentPrev, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "corp-gw"), HostRef: hSS.ID(), IdentityRef: algebraic.Some(idSS.ID()),
		Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "gw-ext", ""),
	})
	existing, _ := NewGraph(GraphSpec{Hosts: []Host{hSS}, Identities: []Identity{idSS}, Nodes: []Node{nParentPrev}})

	// 新入站父节点 ID 变为 ssh-11223344（ExternalID 命中 corp-gw），子节点 OriginAdHoc.ParentNode 指向 ssh-11223344 -> 须重写为 corp-gw。
	nParentInc, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "ssh-11223344"), HostRef: hSS.ID(), IdentityRef: algebraic.Some(idSS.ID()),
		Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "gw-ext", ""),
	})
	childOrig, _ := NewOriginAdHoc(algebraic.Some(nParentInc.ID()))
	nChildInc, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "ad-child"), HostRef: hSS.ID(), IdentityRef: algebraic.Some(idSS.ID()),
		Origin: childOrig, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "child-ext", ""),
	})
	bRemap, _ := NewImportBundle(ImportBundleSpec{
		SourceFormat: "openssh", Hosts: []Host{hSS}, Identities: []Identity{idSS}, Nodes: []Node{nParentInc, nChildInc},
	})
	res, err := ComputeImportPlan(existing, bRemap, ImportPlanOptions{SyncMode: ImportSyncUpsert, SyncScope: scope})
	if err != nil || res.Report.HasConflicts() {
		t.Fatalf("ParentNode 随 nRemap 重写期望 0 冲突: err=%v rep=%+v", err, res.Report)
	}
	if _, err := NewGraph(GraphSpec{Hosts: res.Hosts, Identities: res.Identities, Nodes: res.Nodes}); err != nil {
		t.Fatalf("ParentNode 重写后构建 NewGraph 失败: %v", err)
	}
	// 禁止同步将 OriginManaged 节点静默降级为 OriginAdHoc。
	downgradeOrig, _ := NewOriginAdHoc(algebraic.None[NodeID]())
	nDowngrade, _ := NewNode(NodeSpec{
		ID: nParentPrev.ID(), HostRef: hSS.ID(), IdentityRef: algebraic.Some(idSS.ID()),
		Origin: downgradeOrig, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "gw-ext", ""),
	})
	bDown, _ := NewImportBundle(ImportBundleSpec{SourceFormat: "openssh", Hosts: []Host{hSS}, Identities: []Identity{idSS}, Nodes: []Node{nDowngrade}})
	resDown, err := ComputeImportPlan(existing, bDown, ImportPlanOptions{SyncMode: ImportSyncUpsert, SyncScope: scope})
	if err != nil || !resDown.Report.HasConflicts() {
		t.Fatalf("静默将 OriginManaged 改为 OriginAdHoc 必须报冲突: err=%v rep=%+v", err, resDown.Report)
	}
}

// TestSyncMajor2And3_AddOnlyHostAvailAliasSwapPruneReuseAndGlobalProxy 回归验证评审 Major #2 与 Major #3：
// (1) AddOnly 主机别名冲突时下游节点不得误报 Add 或悬空写入 res.Nodes；
// (2) --sync --prune 同轮删旧节点并复用其别名/ID，无阻断时 0 冲突，遇阻断时正确回滚冲突；
// (3) CSV 同轮互换两节点别名 0 冲突；CSV 更新移除被 GlobalProxy 引用的别名必报 global_proxy_hop_missing。
func TestSyncMajor2And3_AddOnlyHostAvailAliasSwapPruneReuseAndGlobalProxy(t *testing.T) {
	ep, _ := netaddr.ParseEndpoint("10.70.0.1:22")
	u, _ := option.ParseUsername("ops")
	ag, _ := NewAuthAgent(algebraic.None[AgentSpec]())
	alDB, _ := ParseAlias("db")
	h1, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h1"), Endpoint: ep, Aliases: []Alias{alDB}})
	id1, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "i1"), User: u, Auth: ag})
	existingAddOnly, _ := NewGraph(GraphSpec{Hosts: []Host{h1}, Identities: []Identity{id1}})

	// Major #2：h2 别名撞 h1，下游 n2 引用 h2 必须报 dangling_host_or_identity_ref 而非 ActionAdd。
	h2Col, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h2"), Endpoint: ep, Aliases: []Alias{alDB}})
	n2Bad, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "n2"), HostRef: h2Col.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: NewOriginManaged()})
	bAddOnly, _ := NewImportBundle(ImportBundleSpec{SourceFormat: "csv", Hosts: []Host{h2Col}, Nodes: []Node{n2Bad}})
	resAO, err := ComputeImportPlan(existingAddOnly, bAddOnly, ImportPlanOptions{SyncMode: ImportSyncAddOnly})
	if err != nil {
		t.Fatalf("ComputeImportPlan(AddOnly): %v", err)
	}
	if !hasImportConflict(resAO.Report, "node", "n2", "dangling_host_or_identity_ref") || len(resAO.Nodes) != 0 {
		t.Fatalf("Major #2: 主机别名冲突后引用它的节点不得误加: rep=%+v nodes=%d", resAO.Report, len(resAO.Nodes))
	}

	assertPruneAliasReuseAndBlockedRollback(t, ep, u, ag)
	assertCSVAliasSwapAndGlobalProxyFinalGuard(t, ep, u, ag)
}

func assertPruneAliasReuseAndBlockedRollback(t *testing.T, ep netaddr.Endpoint, u option.Username, ag AuthMethod) {
	t.Helper()
	scopeKey := "/srv/fleet.csv"
	scope := mustScopeOpt(t, "csv", scopeKey)
	alWeb, _ := ParseAlias("web")
	hSS, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h1"), Endpoint: ep, SyncSource: mustSyncSrc(t, "csv", scopeKey, "h1", "")})
	idSS, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "i1"), User: u, Auth: ag, SyncSource: mustSyncSrc(t, "csv", scopeKey, "i1", "")})
	nOld, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "old-web"), HostRef: hSS.ID(), IdentityRef: algebraic.Some(idSS.ID()),
		Aliases: []Alias{alWeb}, Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "old", ""),
	})
	existing, _ := NewGraph(GraphSpec{Hosts: []Host{hSS}, Identities: []Identity{idSS}, Nodes: []Node{nOld}})

	// 同轮 --sync --prune 删 old-web(alias=web) 并新增 web(id=web)：无阻断时 0 冲突且通过 NewGraph。
	nNew, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "web"), HostRef: hSS.ID(), IdentityRef: algebraic.Some(idSS.ID()),
		Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "new", ""),
	})
	bReuse, _ := NewImportBundle(ImportBundleSpec{SourceFormat: "csv", Hosts: []Host{hSS}, Identities: []Identity{idSS}, Nodes: []Node{nNew}})
	resOK, err := ComputeImportPlan(existing, bReuse, ImportPlanOptions{SyncMode: ImportSyncPrune, SyncScope: scope})
	if err != nil || resOK.Report.HasConflicts() || resOK.Report.PruneCount != 1 || resOK.Report.AddCount != 1 {
		t.Fatalf("Major #3(a): 无阻断裁剪复用别名/ID 期望 0 冲突: err=%v rep=%+v", err, resOK.Report)
	}
	if _, err := NewGraph(GraphSpec{Hosts: resOK.Hosts, Identities: resOK.Identities, Nodes: resOK.Nodes}); err != nil {
		t.Fatalf("裁剪复用后构建 NewGraph 失败: %v", err)
	}

	// 若 old-web 被 ActiveEnrollNodes 阻断裁剪，则 web(id=web) 必须回滚并报 node_id_collides_with_alias:old-web。
	resBlk, err := ComputeImportPlan(existing, bReuse, ImportPlanOptions{
		SyncMode: ImportSyncPrune, SyncScope: scope, ActiveEnrollNodes: map[NodeID]bool{nOld.ID(): true},
	})
	if err != nil || !hasImportConflict(resBlk.Report, "node", "old-web", "active_enroll_lease") ||
		!hasImportConflict(resBlk.Report, "node", "web", "node_id_collides_with_alias:old-web") || len(resBlk.Nodes) != 1 {
		t.Fatalf("Major #3(a): 阻断裁剪时新节点必须回滚冲突: err=%v rep=%+v nodes=%d", err, resBlk.Report, len(resBlk.Nodes))
	}
}

func assertCSVAliasSwapAndGlobalProxyFinalGuard(t *testing.T, ep netaddr.Endpoint, u option.Username, ag AuthMethod) {
	t.Helper()
	scopeKey := "/srv/swap.csv"
	scope := mustScopeOpt(t, "csv", scopeKey)
	alA, _ := ParseAlias("alias-a")
	alB, _ := ParseAlias("alias-b")
	hSS, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h1"), Endpoint: ep, SyncSource: mustSyncSrc(t, "csv", scopeKey, "h1", "")})
	idSS, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "i1"), User: u, Auth: ag, SyncSource: mustSyncSrc(t, "csv", scopeKey, "i1", "")})
	n1Prev, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "n1"), HostRef: hSS.ID(), IdentityRef: algebraic.Some(idSS.ID()), Aliases: []Alias{alA}, Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "n1", "")})
	n2Prev, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "n2"), HostRef: hSS.ID(), IdentityRef: algebraic.Some(idSS.ID()), Aliases: []Alias{alB}, Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "n2", "")})
	existing, _ := NewGraph(GraphSpec{Hosts: []Host{hSS}, Identities: []Identity{idSS}, Nodes: []Node{n1Prev, n2Prev}})

	// CSV 同轮互换 n1/n2 别名：0 冲突且均 Update。
	n1Swap, _ := NewNode(NodeSpec{ID: n1Prev.ID(), HostRef: hSS.ID(), IdentityRef: algebraic.Some(idSS.ID()), Aliases: []Alias{alB}, Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "n1", "")})
	n2Swap, _ := NewNode(NodeSpec{ID: n2Prev.ID(), HostRef: hSS.ID(), IdentityRef: algebraic.Some(idSS.ID()), Aliases: []Alias{alA}, Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "n2", "")})
	bSwap, _ := NewImportBundle(ImportBundleSpec{SourceFormat: "csv", Hosts: []Host{hSS}, Identities: []Identity{idSS}, Nodes: []Node{n1Swap, n2Swap}})
	resSwap, err := ComputeImportPlan(existing, bSwap, ImportPlanOptions{SyncMode: ImportSyncUpsert, SyncScope: scope})
	if err != nil || resSwap.Report.HasConflicts() || resSwap.Report.UpdateCount != 2 {
		t.Fatalf("Major #3(a): CSV 同轮互换别名期望 0 冲突 2 Update: err=%v rep=%+v", err, resSwap.Report)
	}
	if _, err := NewGraph(GraphSpec{Hosts: resSwap.Hosts, Identities: resSwap.Identities, Nodes: resSwap.Nodes}); err != nil {
		t.Fatalf("CSV 互换别名后构建 NewGraph 失败: %v", err)
	}

	// Major #3(b)：CSV 更新移除被 GlobalProxy 引用的 alias-a，必须在终态报 global_proxy_hop_missing:alias-a。
	n1Drop, _ := NewNode(NodeSpec{ID: n1Prev.ID(), HostRef: hSS.ID(), IdentityRef: algebraic.Some(idSS.ID()), Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "n1", "")})
	bDrop, _ := NewImportBundle(ImportBundleSpec{SourceFormat: "csv", Hosts: []Host{hSS}, Identities: []Identity{idSS}, Nodes: []Node{n1Drop, n2Prev}})
	gProxy, _ := option.ParseProxyJump("alias-a")
	resGP, err := ComputeImportPlan(existing, bDrop, ImportPlanOptions{SyncMode: ImportSyncUpsert, SyncScope: scope, GlobalProxy: gProxy})
	if err != nil || !hasImportConflict(resGP.Report, "graph", "global_proxy", "global_proxy_hop_missing:alias-a") {
		t.Fatalf("Major #3(b): 移除 GlobalProxy 依赖别名必须报 global_proxy_hop_missing:alias-a: err=%v rep=%+v", err, resGP.Report)
	}
}
