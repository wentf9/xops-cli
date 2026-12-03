package inventory

import (
	"errors"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

func mustSyncSrc(t *testing.T, format, scopeKey, extID, originFile string) algebraic.Option[SyncSource] {
	t.Helper()
	ss, err := NewSyncSource(SyncSourceSpec{Format: format, SourceKey: scopeKey, ExternalID: extID, OriginFile: originFile})
	if err != nil {
		t.Fatalf("NewSyncSource: %v", err)
	}
	return algebraic.Some(ss)
}

func mustScopeOpt(t *testing.T, format, scopeKey string) algebraic.Option[SyncScope] {
	t.Helper()
	sc, err := NewSyncScope(format, scopeKey)
	if err != nil {
		t.Fatalf("NewSyncScope: %v", err)
	}
	return algebraic.Some(sc)
}

func TestPlanImportWithOptionsPreconditionsFailClosed(t *testing.T) {
	g := EmptyGraph()
	emptyBundle, _ := NewImportBundle(ImportBundleSpec{SourceFormat: "openssh"})
	scope := mustScopeOpt(t, "openssh", "/home/ops/.ssh/config")

	// 零值 SyncMode、空源 Upsert/Prune、缺失 SyncScope、格式失配、负 MaxJumpDepth、无效 AdHocRules 均须失败关闭。
	if _, err := PlanImportWithOptions(g, emptyBundle, ImportPlanOptions{}); !errors.Is(err, ErrInvalidImportBundle) {
		t.Fatalf("零值 SyncMode 期望 ErrInvalidImportBundle，实际=%v", err)
	}
	if _, err := PlanImportWithOptions(g, emptyBundle, ImportPlanOptions{SyncMode: ImportSyncUpsert}); !errors.Is(err, ErrInvalidImportBundle) {
		t.Fatalf("缺失 SyncScope 期望 ErrInvalidImportBundle，实际=%v", err)
	}
	if _, err := PlanImportWithOptions(g, emptyBundle, ImportPlanOptions{SyncMode: ImportSyncPrune, SyncScope: scope}); !errors.Is(err, ErrInvalidImportBundle) {
		t.Fatalf("空源 Prune 期望 ErrInvalidImportBundle，实际=%v", err)
	}
	csvScope := mustScopeOpt(t, "csv", "/tmp/hosts.csv")
	if _, err := PlanImportWithOptions(g, emptyBundle, ImportPlanOptions{SyncMode: ImportSyncUpsert, SyncScope: csvScope}); !errors.Is(err, ErrInvalidSyncSource) {
		t.Fatalf("Scope 格式与 Bundle 失配期望 ErrInvalidSyncSource，实际=%v", err)
	}
	if _, err := PlanImportWithOptions(g, emptyBundle, ImportPlanOptions{SyncMode: ImportSyncAddOnly, MaxJumpDepth: -1}); !errors.Is(err, ErrInvalidGraph) {
		t.Fatalf("负 MaxJumpDepth 期望 ErrInvalidGraph，实际=%v", err)
	}
	var zeroRS AdHocRuleSet
	if _, err := PlanImportWithOptions(g, emptyBundle, ImportPlanOptions{SyncMode: ImportSyncAddOnly, AdHocRules: algebraic.Some(zeroRS)}); !errors.Is(err, ErrInvalidAdHocRule) {
		t.Fatalf("无效 AdHocRuleSet 期望 ErrInvalidAdHocRule，实际=%v", err)
	}
	// Bundle 中夹带异源 SyncSource 实体必须拒绝。
	ep, _ := netaddr.ParseEndpoint("10.0.0.1:22")
	foreignHost, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-f"), Endpoint: ep, SyncSource: mustSyncSrc(t, "openssh", "/other/config", "web", "")})
	foreignBundle, _ := NewImportBundle(ImportBundleSpec{SourceFormat: "openssh", Hosts: []Host{foreignHost}})
	if _, err := PlanImportWithOptions(g, foreignBundle, ImportPlanOptions{SyncMode: ImportSyncUpsert, SyncScope: scope}); !errors.Is(err, ErrInvalidSyncSource) {
		t.Fatalf("异源 SyncSource 实体期望 ErrInvalidSyncSource，实际=%v", err)
	}
}

func TestOpenSSHSyncPreservesManualFieldsAndOriginRemap(t *testing.T) {
	scopeKey := "/home/ops/.ssh/config"
	scope := mustScopeOpt(t, "openssh", scopeKey)
	epOld, _ := netaddr.ParseEndpoint("10.1.0.1:22")
	epNew, _ := netaddr.ParseEndpoint("10.1.0.9:2222")
	epBast, _ := netaddr.ParseEndpoint("10.1.0.254:22")
	uAlice, _ := option.ParseUsername("alice")
	uBob, _ := option.ParseUsername("bob")
	ag, _ := NewAuthAgent(algebraic.None[AgentSpec]())
	tagMan, _ := ParseTag("manual-tag")
	alMan, _ := ParseAlias("my-web")
	lpMan, _ := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeDisabled)
	polSudo, _ := NewPrivilegePolicy(PrivilegePolicySpec{Method: PrivilegePolicySudo})
	privRef := mustSecretRef(t, "offline", "web-sudo")
	profBase, _ := NewProfile(ProfileSpec{ID: mustProfileIDTest(t, "base")})

	// 现有图：同步来的 bastion（曾重命名为 corp-gw）、web（挂手工标签/别名/Profile/提权，并手工改绑到手工身份 id-manual）、
	// 以及同步来的 worker（仍用同源身份 id-sync-a，预期随配置同步更新到 id-sync-b）+ 共享 Host 被人工节点引用。
	hBast, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-corp-gw"), Endpoint: epBast, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "bastion-ext", "/cfg/a.conf")})
	hWeb, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-web"), Endpoint: epOld, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "web-ext", "/cfg/a.conf")})
	hShared, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-shared"), Endpoint: epOld, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "shared-ext", "")})
	idManual, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "id-manual"), User: uAlice, Auth: ag})
	idSyncA, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "id-sync-a"), User: uAlice, Auth: ag, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "u-alice", "")})

	nBast, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "corp-gw"), HostRef: hBast.ID(), IdentityRef: algebraic.Some(idSyncA.ID()), Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "bastion-ext", "")})
	pjOld, _ := option.ParseProxyJump("corp-gw")
	nWeb, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "web"), HostRef: hWeb.ID(), IdentityRef: algebraic.Some(idManual.ID()),
		Profiles: []ProfileID{profBase.ID()}, Aliases: []Alias{alMan}, Tags: []Tag{tagMan}, Proxy: pjOld,
		Execution: algebraic.Some(lpMan), Privilege: algebraic.Some(polSudo), PrivilegePasswordRef: algebraic.Some(privRef),
		Description: "hand crafted", Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "web-ext", "/cfg/a.conf"),
	})
	nWorker, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "worker"), HostRef: hWeb.ID(), IdentityRef: algebraic.Some(idSyncA.ID()), Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "worker-ext", "")})
	nManual, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "manual-box"), HostRef: hShared.ID(), IdentityRef: algebraic.Some(idManual.ID()), Origin: NewOriginManaged()})

	existing, err := NewGraph(GraphSpec{
		Hosts: []Host{hBast, hWeb, hShared}, Identities: []Identity{idManual, idSyncA},
		Profiles: []Profile{profBase}, Nodes: []Node{nBast, nWeb, nWorker, nManual},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}

	// 新一轮 OpenSSH 同步：bastion 新 ID 为 ssh-deadbeef（裸 IP 重映射场景，经 ExternalID 命中 corp-gw），
	// web 的 IP 改新且 ProxyJump 指向 ssh-deadbeef（必须重写回 corp-gw），worker 改用 id-sync-b，shared 主机尝试改动必须因人工共享冲突。
	hBastInc, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-ssh-deadbeef"), Endpoint: epBast, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "bastion-ext", "/cfg/a.conf")})
	hWebInc, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-web-renamed"), Endpoint: epNew, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "web-ext", "/cfg/b.conf")})
	hSharedInc, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-shared"), Endpoint: epNew, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "shared-ext", "")})
	idSyncB, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "id-sync-b"), User: uBob, Auth: ag, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "u-bob", "")})
	pjInc, _ := option.ParseProxyJump("ssh-deadbeef")
	nBastInc, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "ssh-deadbeef"), HostRef: hBastInc.ID(), IdentityRef: algebraic.Some(idSyncA.ID()), Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "bastion-ext", "")})
	nWebInc, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "web"), HostRef: hWebInc.ID(), IdentityRef: algebraic.Some(idSyncB.ID()), Proxy: pjInc, Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "web-ext", "/cfg/b.conf")})
	nWorkerInc, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "worker"), HostRef: hWebInc.ID(), IdentityRef: algebraic.Some(idSyncB.ID()), Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "worker-ext", "")})

	bundle, err := NewImportBundle(ImportBundleSpec{
		SourceFormat: "openssh", Hosts: []Host{hBastInc, hWebInc, hSharedInc},
		Identities: []Identity{idSyncA, idSyncB}, Nodes: []Node{nBastInc, nWebInc, nWorkerInc},
	})
	if err != nil {
		t.Fatalf("NewImportBundle: %v", err)
	}
	res, err := ComputeImportPlan(existing, bundle, ImportPlanOptions{SyncMode: ImportSyncUpsert, SyncScope: scope})
	if err != nil {
		t.Fatalf("ComputeImportPlan: %v", err)
	}
	assertOpenSSHSyncResult(t, existing, res, epNew, idManual.ID(), idSyncB.ID(), profBase.ID(), alMan, tagMan, lpMan, polSudo, privRef)
}

func assertOpenSSHSyncResult(
	t *testing.T, existing Graph, res ImportPlanResult, epNew netaddr.Endpoint,
	idManual, idSyncB IdentityID, profID ProfileID, alMan Alias, tagMan Tag,
	lpMan execution.LaunchProfile, polSudo PrivilegePolicy, privRef secret.Ref,
) {
	t.Helper()
	if !hasImportConflict(res.Report, "host", "h-shared", "shared_with_manual_node") {
		t.Fatalf("共享给人工节点的 Host 期望报 shared_with_manual_node: %+v", res.Report.Entries)
	}
	nextG, err := NewGraph(GraphSpec{Hosts: res.Hosts, Identities: res.Identities, Profiles: existing.Profiles(), Nodes: res.Nodes})
	if err != nil {
		t.Fatalf("同步合并后构建 Graph 失败: %v", err)
	}
	if hWebAfter, ok := nextG.LookupHost("h-web"); !ok || !hWebAfter.Endpoint().Equal(epNew) {
		t.Fatalf("同源重命名 Host 应就地更新 h-web 端点: ok=%v ep=%v", ok, hWebAfter.Endpoint())
	}
	webAfter := findNodeByIDTest(t, nextG.Nodes(), "web")
	workerAfter := findNodeByIDTest(t, nextG.Nodes(), "worker")
	assertOpenSSHWebNodePreserved(t, webAfter, idManual, profID, alMan, tagMan, lpMan, polSudo, privRef)
	if iid, ok := workerAfter.IdentityRef().Get(); !ok || !iid.Equal(idSyncB) {
		t.Fatalf("未手工改绑的同源节点应同步更新 IdentityRef 至 id-sync-b: got=%v", workerAfter.IdentityRef())
	}
	if len(res.AffectedNodeIDs) < 2 {
		t.Fatalf("AffectedNodeIDs 缺失受影响节点: %v", res.AffectedNodeIDs)
	}
}

func findNodeByIDTest(t *testing.T, nodes []Node, id string) Node {
	t.Helper()
	for _, n := range nodes {
		if n.ID().String() == id {
			return n
		}
	}
	t.Fatalf("未找到节点 %q", id)
	return Node{}
}

func assertOpenSSHWebNodePreserved(
	t *testing.T, webAfter Node, idManual IdentityID, profID ProfileID,
	alMan Alias, tagMan Tag, lpMan execution.LaunchProfile, polSudo PrivilegePolicy, privRef secret.Ref,
) {
	t.Helper()
	iid, hasIID := webAfter.IdentityRef().Get()
	if !hasIID || !iid.Equal(idManual) || len(webAfter.Profiles()) != 1 || !webAfter.Profiles()[0].Equal(profID) {
		t.Fatalf("OpenSSH 同步未保留人工 IdentityRef/Profiles: web=%+v", webAfter)
	}
	if len(webAfter.Aliases()) != 1 || !webAfter.Aliases()[0].Equal(alMan) || len(webAfter.Tags()) != 1 || !webAfter.Tags()[0].Equal(tagMan) || webAfter.Description() != "hand crafted" {
		t.Fatalf("OpenSSH 同步未保留人工 Aliases/Tags/Description: web=%+v", webAfter)
	}
	if lp, ok := webAfter.Execution().Get(); !ok || !lp.Equal(lpMan) {
		t.Fatal("OpenSSH 同步不得覆盖 Execution")
	}
	if priv, ok := webAfter.Privilege().Get(); !ok || !priv.Equal(polSudo) {
		t.Fatal("OpenSSH 同步不得覆盖 Privilege")
	}
	if ref, ok := webAfter.PrivilegePasswordRef().Get(); !ok || !ref.Equal(privRef) {
		t.Fatal("OpenSSH 同步不得覆盖 PrivilegePasswordRef")
	}
	pjWant, _ := option.ParseProxyJump("corp-gw")
	if !option.EqualProxyRoute(webAfter.Proxy(), pjWant) {
		t.Fatalf("重映射跳板节点后 ProxyJump 期望重写回 corp-gw: got=%#v", webAfter.Proxy())
	}
}

func TestCSVSyncNativeMetadataAndVaultDowngradeGuard(t *testing.T) {
	scopeKey := "/srv/fleet.csv"
	scope := mustScopeOpt(t, "csv", scopeKey)
	ep, _ := netaddr.ParseEndpoint("10.30.0.1:22")
	u, _ := option.ParseUsername("ops")
	pwAuth, _ := NewAuthPassword(mustSecretRef(t, "offline", "csv-pw"))
	agAuth, _ := NewAuthAgent(algebraic.None[AgentSpec]())
	tagOld, _ := ParseTag("old")
	tagNew, _ := ParseTag("new")
	alOld, _ := ParseAlias("al-old")
	alNew, _ := ParseAlias("al-new")
	prof, _ := NewProfile(ProfileSpec{ID: mustProfileIDTest(t, "p-keep")})

	hPrev, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h1"), Endpoint: ep, SyncSource: mustSyncSrc(t, "csv", scopeKey, "row-1", "")})
	idPrev, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "id1"), User: u, Auth: pwAuth, SyncSource: mustSyncSrc(t, "csv", scopeKey, "row-1", "")})
	nPrev, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "n1"), HostRef: hPrev.ID(), IdentityRef: algebraic.Some(idPrev.ID()),
		Profiles: []ProfileID{prof.ID()}, Aliases: []Alias{alOld}, Tags: []Tag{tagOld},
		Description: "old desc", Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "row-1", ""),
	})
	existing, _ := NewGraph(GraphSpec{Hosts: []Host{hPrev}, Identities: []Identity{idPrev}, Profiles: []Profile{prof}, Nodes: []Node{nPrev}})

	// CSV 更新 tags/aliases/description 并尝试把带 Vault 密码的 Identity 降级为 agent（必须报 entity_has_vault_secrets）。
	idDowngrade, _ := NewIdentity(IdentitySpec{ID: idPrev.ID(), User: u, Auth: agAuth, SyncSource: mustSyncSrc(t, "csv", scopeKey, "row-1", "")})
	nInc, _ := NewNode(NodeSpec{
		ID: nPrev.ID(), HostRef: hPrev.ID(), IdentityRef: algebraic.Some(idPrev.ID()),
		Aliases: []Alias{alNew}, Tags: []Tag{tagNew}, Description: "new desc",
		Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "csv", scopeKey, "row-1", ""),
	})
	bundle, _ := NewImportBundle(ImportBundleSpec{SourceFormat: "csv", Hosts: []Host{hPrev}, Identities: []Identity{idDowngrade}, Nodes: []Node{nInc}})
	res, err := ComputeImportPlan(existing, bundle, ImportPlanOptions{SyncMode: ImportSyncUpsert, SyncScope: scope})
	if err != nil {
		t.Fatalf("ComputeImportPlan(csv): %v", err)
	}
	if !hasImportConflict(res.Report, "identity", "id1", "entity_has_vault_secrets") {
		t.Fatalf("降级含 Vault 凭据的 Identity 期望报 entity_has_vault_secrets: %+v", res.Report.Entries)
	}
	if res.Report.UpdateCount != 1 || len(res.Nodes) != 1 || res.Nodes[0].Description() != "new desc" ||
		len(res.Nodes[0].Tags()) != 1 || !res.Nodes[0].Tags()[0].Equal(tagNew) ||
		len(res.Nodes[0].Aliases()) != 1 || !res.Nodes[0].Aliases()[0].Equal(alNew) ||
		len(res.Nodes[0].Profiles()) != 1 || !res.Nodes[0].Profiles()[0].Equal(prof.ID()) {
		t.Fatalf("CSV 同步应更新原生元数据并保留 XOps 专属 Profiles: node=%+v rep=%+v", res.Nodes, res.Report)
	}
}

func TestTwoPhasePruneChainsGuardsAndVaultProtection(t *testing.T) {
	scopeKey := "/home/ops/.ssh/config"
	scope := mustScopeOpt(t, "openssh", scopeKey)
	ep, _ := netaddr.ParseEndpoint("10.40.0.1:22")
	u, _ := option.ParseUsername("ops")
	ag, _ := NewAuthAgent(algebraic.None[AgentSpec]())
	pwAuth, _ := NewAuthPassword(mustSecretRef(t, "offline", "id-pw"))

	// 1. 共同消失的跳板链 app -> bastion：两阶段裁剪必须先整链裁 Nodes，再裁孤儿 Hosts 与无 Vault 凭据 Identities。
	hKeep, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-keep"), Endpoint: ep, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "keep", "")})
	hDead1, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-dead-b"), Endpoint: ep, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "dead-b", "")})
	hDead2, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-dead-a"), Endpoint: ep, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "dead-a", "")})
	hGuard, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-guard"), Endpoint: ep, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "guard", "")})

	idKeep, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "id-keep"), User: u, Auth: ag, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "keep", "")})
	idDead, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "id-dead"), User: u, Auth: ag, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "dead", "")})
	idVault, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "id-vault"), User: u, Auth: pwAuth, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "vault", "")})
	idDef, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "id-def"), User: u, Auth: ag, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "def", "")})

	pjDeadB, _ := option.ParseProxyJump("dead-bastion")
	pjBlockB, _ := option.ParseProxyJump("blocked-bastion")
	nKeep, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "keep"), HostRef: hKeep.ID(), IdentityRef: algebraic.Some(idKeep.ID()), Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "keep", "")})
	nDeadB, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "dead-bastion"), HostRef: hDead1.ID(), IdentityRef: algebraic.Some(idDead.ID()), Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "dead-b", "")})
	nDeadA, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "dead-app"), HostRef: hDead2.ID(), IdentityRef: algebraic.Some(idDead.ID()), Proxy: pjDeadB, Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "dead-a", "")})
	// 2. 级联阻断链：blocked-app 携带 Vault 提权密码被阻断 -> 级联阻断其上游跳板 blocked-bastion！
	nBlockB, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "blocked-bastion"), HostRef: hGuard.ID(), IdentityRef: algebraic.Some(idKeep.ID()), Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "blk-b", "")})
	nBlockA, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "blocked-app"), HostRef: hGuard.ID(), IdentityRef: algebraic.Some(idKeep.ID()),
		Proxy: pjBlockB, PrivilegePasswordRef: algebraic.Some(mustSecretRef(t, "offline", "node-sudo")),
		Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "blk-a", ""),
	})
	// 3. 外部守卫：ActiveEnrollNodes + GlobalProxy 均阻断裁剪。
	nEnroll, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "enroll-node"), HostRef: hKeep.ID(), IdentityRef: algebraic.Some(idKeep.ID()), Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "enr", "")})
	nGlob, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "glob-gw"), HostRef: hKeep.ID(), IdentityRef: algebraic.Some(idKeep.ID()), Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "glob", "")})

	existing, err := NewGraph(GraphSpec{
		Hosts: []Host{hKeep, hDead1, hDead2, hGuard}, Identities: []Identity{idKeep, idDead, idVault, idDef},
		DefaultIdentity: algebraic.Some(idDef.ID()),
		Nodes:           []Node{nKeep, nDeadB, nDeadA, nBlockB, nBlockA, nEnroll, nGlob},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	// 新同步包仅保留 keep。
	bundle, _ := NewImportBundle(ImportBundleSpec{SourceFormat: "openssh", Hosts: []Host{hKeep}, Identities: []Identity{idKeep}, Nodes: []Node{nKeep}})
	gProxy, _ := option.ParseProxyJump("glob-gw")
	res, err := ComputeImportPlan(existing, bundle, ImportPlanOptions{
		SyncMode: ImportSyncPrune, SyncScope: scope, GlobalProxy: gProxy,
		ActiveEnrollNodes: map[NodeID]bool{nEnroll.ID(): true},
	})
	if err != nil {
		t.Fatalf("ComputeImportPlan(prune): %v", err)
	}
	assertTwoPhasePruneAssertions(t, existing, res)
}

func assertTwoPhasePruneAssertions(t *testing.T, existing Graph, res ImportPlanResult) {
	t.Helper()
	// 1. 应成功裁剪：dead-app, dead-bastion, h-dead-a, h-dead-b, id-dead 共 5 项。
	if res.Report.PruneCount != 5 {
		t.Fatalf("PruneCount 期望 5，实际=%d entries=%+v", res.Report.PruneCount, res.Report.Entries)
	}
	// 2. 各类阻断原因精确匹配。
	wantConflicts := [][3]string{
		{"node", "blocked-app", "entity_has_vault_secrets"},
		{"node", "blocked-bastion", "referenced_by_node_proxy"},
		{"node", "enroll-node", "active_enroll_lease"},
		{"node", "glob-gw", "referenced_by_global_proxy"},
		{"host", "h-guard", "referenced_by_node"},
		{"identity", "id-vault", "entity_has_vault_secrets"},
		{"identity", "id-def", "referenced_by_default_identity"},
	}
	for _, wc := range wantConflicts {
		if !hasImportConflict(res.Report, wc[0], wc[1], wc[2]) {
			t.Fatalf("期望冲突 (%s, %s, %s)，实际 entries=%+v", wc[0], wc[1], wc[2], res.Report.Entries)
		}
	}
	// 3. 裁剪后剩余资产可构建有效 Graph，且死链已物理移除。
	nextG, err := NewGraph(GraphSpec{
		Hosts: res.Hosts, Identities: res.Identities, DefaultIdentity: existing.DefaultIdentity(), Nodes: res.Nodes,
	})
	if err != nil || len(nextG.Nodes()) != 5 || len(nextG.Hosts()) != 2 || len(nextG.Identities()) != 3 {
		t.Fatalf("裁剪后重建 Graph 异常: err=%v nodes=%d hosts=%d idents=%d", err, len(nextG.Nodes()), len(nextG.Hosts()), len(nextG.Identities()))
	}
}

func hasImportConflict(rep ImportReport, kind, id, reason string) bool {
	for _, e := range rep.Entries {
		if e.AssetKind == kind && e.AssetID == id && e.Action == ImportActionConflict && e.Reason == reason {
			return true
		}
	}
	return false
}

func TestSyncConflictsIdempotencyAndProfilePruneGuards(t *testing.T) {
	scopeKey := "/home/ops/.ssh/config"
	scope := mustScopeOpt(t, "openssh", scopeKey)
	ep1, _ := netaddr.ParseEndpoint("10.50.0.1:22")
	ep2, _ := netaddr.ParseEndpoint("10.50.0.2:22")
	u, _ := option.ParseUsername("ops")
	ag, _ := NewAuthAgent(algebraic.None[AgentSpec]())

	hMan, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-man"), Endpoint: ep1})
	hForeign, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-for"), Endpoint: ep1, SyncSource: mustSyncSrc(t, "openssh", "/other/cfg", "for", "")})
	hKeep, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-ok"), Endpoint: ep1, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "ok", "")})
	idProf, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "id-prof"), User: u, Auth: ag, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "id-prof", "")})
	idKeep, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "id-ok"), User: u, Auth: ag, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "id-ok", "")})

	pjProf, _ := option.ParseProxyJump("prof-gw")
	prof, _ := NewProfile(ProfileSpec{ID: mustProfileIDTest(t, "p-guard"), IdentityRef: algebraic.Some(idProf.ID()), Proxy: pjProf})
	nProfGW, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "prof-gw"), HostRef: hKeep.ID(), IdentityRef: algebraic.Some(idKeep.ID()), Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "pgw", "")})
	nParent, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "parent-gw"), HostRef: hKeep.ID(), IdentityRef: algebraic.Some(idKeep.ID()), Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "par", "")})
	adHocOrig, _ := NewOriginAdHoc(algebraic.Some(nParent.ID()))
	nChild, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, "adhoc-child"), HostRef: hMan.ID(), IdentityRef: algebraic.Some(idKeep.ID()), Origin: adHocOrig})
	// nInherited 手工将 IdentityRef 清空为 None 并挂 Profile，OpenSSH 同步必须保留 None。
	nInherited, _ := NewNode(NodeSpec{
		ID: mustNodeIDTest(t, "n-inh"), HostRef: hKeep.ID(), Profiles: []ProfileID{prof.ID()},
		Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "inh", ""),
	})
	existing, err := NewGraph(GraphSpec{
		Hosts: []Host{hMan, hForeign, hKeep}, Identities: []Identity{idProf, idKeep},
		Profiles: []Profile{prof}, Nodes: []Node{nProfGW, nParent, nChild, nInherited},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	// 1. 冲突 + Profile.Proxy + OriginAdHoc.ParentNode + Profile.IdentityRef 阻断测试。
	hManInc, _ := NewHost(HostSpec{ID: hMan.ID(), Endpoint: ep2, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "man-inc", "")})
	hForInc, _ := NewHost(HostSpec{ID: hForeign.ID(), Endpoint: ep2, SyncSource: mustSyncSrc(t, "openssh", scopeKey, "for-inc", "")})
	nInhInc, _ := NewNode(NodeSpec{
		ID: nInherited.ID(), HostRef: hKeep.ID(), IdentityRef: algebraic.Some(idKeep.ID()),
		Origin: NewOriginManaged(), SyncSource: mustSyncSrc(t, "openssh", scopeKey, "inh", ""),
	})
	bundle, _ := NewImportBundle(ImportBundleSpec{
		SourceFormat: "openssh", Hosts: []Host{hManInc, hForInc, hKeep},
		Identities: []Identity{idKeep}, Nodes: []Node{nInhInc},
	})
	res, err := ComputeImportPlan(existing, bundle, ImportPlanOptions{SyncMode: ImportSyncPrune, SyncScope: scope})
	if err != nil {
		t.Fatalf("ComputeImportPlan: %v", err)
	}
	for _, wc := range [][3]string{
		{"host", "h-man", "manual_entity_conflict"},
		{"host", "h-for", "foreign_sync_source_conflict"},
		{"node", "prof-gw", "referenced_by_profile_proxy"},
		{"node", "parent-gw", "referenced_by_adhoc_parent"},
		{"identity", "id-prof", "referenced_by_profile"},
	} {
		if !hasImportConflict(res.Report, wc[0], wc[1], wc[2]) {
			t.Fatalf("期望冲突 (%s, %s, %s)，实际=%+v", wc[0], wc[1], wc[2], res.Report.Entries)
		}
	}
	// n-inh 手工清空的 IdentityRef(None) 必须被保留且判为 Unchanged。
	for _, n := range res.Nodes {
		if n.ID().Equal(nInherited.ID()) && n.IdentityRef().IsSome() {
			t.Fatalf("OpenSSH 同步不得覆盖用户清空以继承 Profile 的 IdentityRef: %+v", n.IdentityRef())
		}
	}
	// 2. 纯幂等二次同步：全部 Unchanged，HasChanges()==false。
	idemBundle, _ := NewImportBundle(ImportBundleSpec{
		SourceFormat: "openssh", Hosts: []Host{hKeep}, Identities: []Identity{idKeep}, Nodes: []Node{nInhInc},
	})
	idemRep, err := PlanImportWithOptions(existing, idemBundle, ImportPlanOptions{SyncMode: ImportSyncUpsert, SyncScope: scope})
	if err != nil || idemRep.HasChanges() || idemRep.HasConflicts() || idemRep.UnchangedCount != 3 {
		t.Fatalf("幂等 Upsert 期望 0 变更 0 冲突 3 Unchanged，实际 err=%v rep=%+v", err, idemRep)
	}
}

func assertAffectedIDs(t *testing.T, got []NodeID, want []string) {
	t.Helper()
	actual := make([]string, len(got))
	for i, id := range got {
		actual[i] = id.String()
	}
	if !slices.Equal(actual, want) {
		t.Fatalf("AffectedNodeIDs 期望 %v，实际 %v", want, actual)
	}
}

func TestComputeImportPlanAddOnlyAffectedNodeIDs(t *testing.T) {
	ep1, _ := netaddr.ParseEndpoint("10.80.0.1:22")
	ep2, _ := netaddr.ParseEndpoint("10.80.0.2:22")
	u, _ := option.ParseUsername("ops")
	ag, _ := NewAuthAgent(algebraic.None[AgentSpec]())
	alTaken, _ := ParseAlias("taken-alias")
	mkN := func(id string, h HostID, ident IdentityID, al ...Alias) Node {
		n, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, id), HostRef: h, IdentityRef: algebraic.Some(ident), Aliases: al, Origin: NewOriginManaged()})
		return n
	}
	hKeep, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-keep"), Endpoint: ep1})
	idKeep, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "id-keep"), User: u, Auth: ag})
	nKeep, nAnchor := mkN("n-keep", hKeep.ID(), idKeep.ID()), mkN("n-anchor", hKeep.ID(), idKeep.ID(), alTaken)
	existing, _ := NewGraph(GraphSpec{Hosts: []Host{hKeep}, Identities: []Identity{idKeep}, Nodes: []Node{nKeep, nAnchor}})

	sameBundle, _ := NewImportBundle(ImportBundleSpec{SourceFormat: "openssh", Hosts: []Host{hKeep}, Identities: []Identity{idKeep}, Nodes: []Node{nKeep}})
	if sameRes, err := ComputeImportPlan(existing, sameBundle, ImportPlanOptions{SyncMode: ImportSyncAddOnly}); err != nil {
		t.Fatalf("ComputeImportPlan(AddOnly same): %v", err)
	} else {
		assertAffectedIDs(t, sameRes.AffectedNodeIDs, []string{})
	}
	hNew, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-new"), Endpoint: ep2})
	bundle, err := NewImportBundle(ImportBundleSpec{
		SourceFormat: "openssh", Hosts: []Host{hKeep, hNew}, Identities: []Identity{idKeep},
		Nodes: []Node{mkN("z-add", hNew.ID(), idKeep.ID()), mkN("a-add", hNew.ID(), idKeep.ID()), nKeep, mkN("n-conflict", hNew.ID(), idKeep.ID(), alTaken)},
	})
	if err != nil {
		t.Fatalf("NewImportBundle(addonly): %v", err)
	}
	res, err := ComputeImportPlan(existing, bundle, ImportPlanOptions{SyncMode: ImportSyncAddOnly})
	if err != nil {
		t.Fatalf("ComputeImportPlan(AddOnly): %v", err)
	}
	assertAffectedIDs(t, res.AffectedNodeIDs, []string{"a-add", "z-add"})
}

func TestComputeImportPlanSyncAffectedNodeIDsClosureAndRollback(t *testing.T) {
	scopeKey := "/home/ops/.ssh/config"
	scope := mustScopeOpt(t, "openssh", scopeKey)
	ep1, _ := netaddr.ParseEndpoint("10.81.0.1:22")
	ep2, _ := netaddr.ParseEndpoint("10.81.0.2:22")
	uA, _ := option.ParseUsername("alice")
	uB, _ := option.ParseUsername("bob")
	ag, _ := NewAuthAgent(algebraic.None[AgentSpec]())
	alH, _ := ParseAlias("anchor-h")
	alN, _ := ParseAlias("anchor-n")
	ss := func(ext string) algebraic.Option[SyncSource] { return mustSyncSrc(t, "openssh", scopeKey, ext, "") }
	mkN := func(id string, h HostID, ident IdentityID, src algebraic.Option[SyncSource], al ...Alias) Node {
		n, _ := NewNode(NodeSpec{ID: mustNodeIDTest(t, id), HostRef: h, IdentityRef: algebraic.Some(ident), Aliases: al, Origin: NewOriginManaged(), SyncSource: src})
		return n
	}
	hAnchor, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-anchor"), Endpoint: ep1, Aliases: []Alias{alH}})
	hStatic, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-static"), Endpoint: ep1, SyncSource: ss("h-static")})
	hUpd, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-upd"), Endpoint: ep1, SyncSource: ss("h-upd")})
	idStatic, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "id-static"), User: uA, Auth: ag, SyncSource: ss("id-static")})
	idUpd, _ := NewIdentity(IdentitySpec{ID: mustIdentIDTest(t, "id-upd"), User: uA, Auth: ag, SyncSource: ss("id-upd")})
	nAnchor := mkN("n-anchor", hAnchor.ID(), idStatic.ID(), algebraic.None[SyncSource](), alN)
	nStay, nUpd := mkN("n-stay", hStatic.ID(), idStatic.ID(), ss("n-stay")), mkN("n-upd", hStatic.ID(), idStatic.ID(), ss("n-upd"))
	nIndHost, nIndIdent := mkN("n-ind-host", hUpd.ID(), idStatic.ID(), ss("n-ind-host")), mkN("n-ind-ident", hStatic.ID(), idUpd.ID(), ss("n-ind-ident"))
	existing, _ := NewGraph(GraphSpec{Hosts: []Host{hAnchor, hStatic, hUpd}, Identities: []Identity{idStatic, idUpd}, Nodes: []Node{nAnchor, nStay, nUpd, nIndHost, nIndIdent, mkN("n-prune", hStatic.ID(), idStatic.ID(), ss("n-prune"))}})

	hUpdInc, _ := NewHost(HostSpec{ID: hUpd.ID(), Endpoint: ep2, SyncSource: ss("h-upd")})
	hBadInc, _ := NewHost(HostSpec{ID: mustHostIDTest(t, "h-bad"), Endpoint: ep2, Aliases: []Alias{alH}, SyncSource: ss("h-bad")})
	idUpdInc, _ := NewIdentity(IdentitySpec{ID: idUpd.ID(), User: uB, Auth: ag, SyncSource: ss("id-upd")})
	nAdd := mkN("n-add", hStatic.ID(), idStatic.ID(), ss("n-add"))
	bundle, err := NewImportBundle(ImportBundleSpec{
		SourceFormat: "openssh", Hosts: []Host{hStatic, hUpdInc, hBadInc}, Identities: []Identity{idStatic, idUpdInc},
		Nodes: []Node{nStay, mkN("n-upd", hStatic.ID(), idUpd.ID(), ss("n-upd")), nIndHost, nIndIdent, nAdd, mkN("n-rolled-alias", hStatic.ID(), idStatic.ID(), ss("n-rolled-alias"), alN), mkN("n-rolled-host", hBadInc.ID(), idStatic.ID(), ss("n-rolled-host"))},
	})
	if err != nil {
		t.Fatalf("NewImportBundle(sync): %v", err)
	}
	res, err := ComputeImportPlan(existing, bundle, ImportPlanOptions{SyncMode: ImportSyncPrune, SyncScope: scope})
	if err != nil || !hasImportConflict(res.Report, "node", "n-rolled-alias", "alias_collision:n-anchor") || !hasImportConflict(res.Report, "node", "n-rolled-host", "dangling_host_or_identity_ref") {
		t.Fatalf("SyncPrune 回滚断言失败: err=%v entries=%+v", err, res.Report.Entries)
	}
	assertAffectedIDs(t, res.AffectedNodeIDs, []string{"n-add", "n-ind-host", "n-ind-ident", "n-prune", "n-upd"})
	upsertBundle, _ := NewImportBundle(ImportBundleSpec{SourceFormat: "openssh", Hosts: []Host{hStatic}, Identities: []Identity{idStatic}, Nodes: []Node{nAdd}})
	if upRes, err := ComputeImportPlan(existing, upsertBundle, ImportPlanOptions{SyncMode: ImportSyncUpsert, SyncScope: scope}); err != nil {
		t.Fatalf("ComputeImportPlan(SyncUpsert): %v", err)
	} else {
		assertAffectedIDs(t, upRes.AffectedNodeIDs, []string{"n-add"})
	}
}
