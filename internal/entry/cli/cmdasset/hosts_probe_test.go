package cmdasset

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
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type probeSaveFixture struct {
	graph       inventory.Graph
	hid         inventory.HostID
	defID       inventory.IdentityID
	profIdentID inventory.IdentityID
	profID      inventory.ProfileID
	ss          inventory.SyncSource
	privRef     secret.Ref
	nProf       inventory.Node
	nDef        inventory.Node
}

func buildProbeSaveFixture(t *testing.T) probeSaveFixture {
	t.Helper()
	hid, _ := inventory.ParseHostID("host-p1")
	ep, _ := netaddr.ParseEndpoint("10.0.2.10:22")
	h, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	defID, _ := inventory.ParseIdentityID("id-def")
	profIdentID, _ := inventory.ParseIdentityID("id-prof")
	userDef, _ := option.ParseUsername("defuser")
	userProf, _ := option.ParseUsername("profuser")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	defIdent, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: defID, User: userDef, Auth: auth})
	profIdent, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: profIdentID, User: userProf, Auth: auth})
	profID, _ := inventory.ParseProfileID("prof-linux")
	prof, _ := inventory.NewProfile(inventory.ProfileSpec{ID: profID, IdentityRef: algebraic.Some(profIdentID)})
	ss, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "openssh", SourceKey: "prod-cfg", ExternalID: "web-prof"})
	al, _ := inventory.ParseAlias("web-p")
	tg, _ := inventory.ParseTag("prod")
	privRef, _ := secret.ParseRef("offline/sudo-p1")
	nProfID, _ := inventory.ParseNodeID("web-prof")
	nProf, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nProfID, HostRef: hid, IdentityRef: algebraic.None[inventory.IdentityID](),
		Profiles: []inventory.ProfileID{profID}, Aliases: []inventory.Alias{al}, Tags: []inventory.Tag{tg},
		Options: option.UnsetOptionLayer().WithBatchMode(true), PrivilegePasswordRef: algebraic.Some(privRef),
		Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(ss), Description: "probed node",
	})
	nDefID, _ := inventory.ParseNodeID("web-def")
	nDef, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nDefID, HostRef: hid, IdentityRef: algebraic.None[inventory.IdentityID](), Origin: inventory.NewOriginManaged(),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h}, Identities: []inventory.Identity{defIdent, profIdent},
		Profiles: []inventory.Profile{prof}, DefaultIdentity: algebraic.Some(defID),
		Nodes: []inventory.Node{nProf, nDef}, KnownStores: []string{"offline"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return probeSaveFixture{graph: g, hid: hid, defID: defID, profIdentID: profIdentID, profID: profID, ss: ss, privRef: privRef, nProf: nProf, nDef: nDef}
}

// TestHostsProbeSave_AntiErasureAndEffectiveIdentityResolution 验证 ADR-021 R-B6 清单 #7：
//   - 对 IdentityRef=None 的受管节点，按 Graph.EffectiveNodeIdentity（Profile 优先于 DefaultIdentity）定位主机与有效身份；
//   - buildProbedUpdatedNode 完整保留节点既有 IdentityRef(None)、Profiles、SyncSource、Options、PrivilegePasswordRef，
//     仅更新探测到的 Execution 与可选 Privilege。
func TestHostsProbeSave_AntiErasureAndEffectiveIdentityResolution(t *testing.T) {
	defer goleak.VerifyNone(t)

	fx := buildProbeSaveFixture(t)
	if gotH, gotID, ok := resolveProbedNodeHostAndIdentityFromGraph(fx.graph, fx.nProf); !ok || !gotH.ID().Equal(fx.hid) || !gotID.ID().Equal(fx.profIdentID) {
		t.Fatalf("Profile 继承节点解析失败: ok=%v host=%s ident=%s", ok, gotH.ID(), gotID.ID())
	}
	if gotH, gotID, ok := resolveProbedNodeHostAndIdentityFromGraph(fx.graph, fx.nDef); !ok || !gotH.ID().Equal(fx.hid) || !gotID.ID().Equal(fx.defID) {
		t.Fatalf("DefaultIdentity 兜底节点解析失败: ok=%v host=%s ident=%s", ok, gotH.ID(), gotID.ID())
	}
	lp, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectPOSIX), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit,
	})
	updated, err := buildProbedUpdatedNode(fx.nProf, algebraic.Some(fx.graph), lp, engine.PrivilegeMethodSudo, true)
	if err != nil {
		t.Fatalf("buildProbedUpdatedNode: %v", err)
	}
	assertProbedNodePreserved(t, updated, fx)
}

func assertProbedNodePreserved(t *testing.T, updated inventory.Node, fx probeSaveFixture) {
	t.Helper()
	if updated.IdentityRef().IsSome() || len(updated.Profiles()) != 1 || !updated.Profiles()[0].Equal(fx.profID) {
		t.Fatalf("不得擦除 IdentityRef(None) 或 Profiles: ident=%v profiles=%v", updated.IdentityRef(), updated.Profiles())
	}
	if gotSS, hasSS := updated.SyncSource().Get(); !hasSS || !gotSS.Equal(fx.ss) {
		t.Fatalf("不得擦除 SyncSource: has=%v got=%v", hasSS, gotSS)
	}
	if bm, hasBM := updated.Options().BatchMode().Get(); !hasBM || !bm {
		t.Fatalf("不得擦除 Options.BatchMode: has=%v val=%v", hasBM, bm)
	}
	if gotRef, hasRef := updated.PrivilegePasswordRef().Get(); !hasRef || !gotRef.Equal(fx.privRef) {
		t.Fatalf("不得擦除 PrivilegePasswordRef: has=%v ref=%s", hasRef, gotRef)
	}
	if gotLP, hasLP := updated.Execution().Get(); !hasLP || gotLP.Dialect() != execution.DialectPOSIX {
		t.Fatalf("未写入探测得到的 LaunchProfile: has=%v lp=%v", hasLP, gotLP)
	}
	if gotPriv, hasPriv := updated.Privilege().Get(); !hasPriv || gotPriv.Method() != inventory.PrivilegePolicySudo {
		t.Fatalf("未写入探测得到的 Privilege: has=%v priv=%v", hasPriv, gotPriv)
	}
}

type probeContextStub struct {
	clikit.InventoryClient
	snapErr   error
	snapCalls int
}

func (s *probeContextStub) GetInventorySnapshot(_ context.Context, _ engine.InventoryQueryRequest) (snap engine.InventorySnapshot, err error) {
	s.snapCalls++
	return snap, s.snapErr
}

// TestHostsProbeSave_R_M7_AtomicPrivilegeTruthTable 验证 ADR-021 R-M7 全 4 分支真值表与 R-M1 原子成对提权对齐：
//   - Case 1：节点自有 Privilege（su+PromptPattern -> su 保留 PromptPattern；su -> sudo 清理 PromptPattern 零吞错；su -> doas 清理 PromptPattern）；
//   - Case 2：节点 Privilege==None 且 Profile 未声明 Privilege -> 写入 Node.Privilege；
//   - Case 3A：节点 Privilege==None 且继承模板与探测方法一致 -> 保持 Node.Privilege==None 不遮蔽模板密码引用，仍保存 Execution；
//   - Case 3B 冲突：节点 Privilege==None 且无自有 Ref，模板方法不一致（含 sudo->doas 与 auto->sudo）且模板持 Ref -> fail-closed 返 ErrInvalidRequest + KeyCLIHostsProbeSavePrivProfileConflict；
//   - Case 3B 安全覆写：模板无 Ref 或节点已自有 Ref -> 安全写入 Node.Privilege；
//   - 缺失图谱或快照加载失败 -> 严格 fail-closed。
func TestHostsProbeSave_R_M7_AtomicPrivilegeTruthTable(t *testing.T) {
	defer goleak.VerifyNone(t)

	lp, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectPOSIX), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit,
	})
	hid, _ := inventory.ParseHostID("host-rm7")
	ep, _ := netaddr.ParseEndpoint("10.0.9.10:22")
	h, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	iid, _ := inventory.ParseIdentityID("id-rm7")
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth})

	profRef, _ := secret.ParseRef("offline/prof-sudo")
	nodeRef, _ := secret.ParseRef("offline/node-doas")
	polSudo, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})
	polAuto, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto})
	polSuPat, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySu, NonInteractive: true, PromptPattern: algebraic.Some("Pass:"),
	})

	pSudoWithRefID, _ := inventory.ParseProfileID("p-sudo-ref")
	pSudoWithRef, _ := inventory.NewProfile(inventory.ProfileSpec{
		ID: pSudoWithRefID, Privilege: algebraic.Some(polSudo), PrivilegePasswordRef: algebraic.Some(profRef),
	})
	pAutoWithRefID, _ := inventory.ParseProfileID("p-auto-ref")
	pAutoWithRef, _ := inventory.NewProfile(inventory.ProfileSpec{
		ID: pAutoWithRefID, Privilege: algebraic.Some(polAuto), PrivilegePasswordRef: algebraic.Some(profRef),
	})
	pSudoNoRefID, _ := inventory.ParseProfileID("p-sudo-noref")
	pSudoNoRef, _ := inventory.NewProfile(inventory.ProfileSpec{
		ID: pSudoNoRefID, Privilege: algebraic.Some(polSudo),
	})
	pEmptyID, _ := inventory.ParseProfileID("p-empty")
	pEmpty, _ := inventory.NewProfile(inventory.ProfileSpec{ID: pEmptyID})

	nCase1ID, _ := inventory.ParseNodeID("n-case1")
	nCase1, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nCase1ID, HostRef: hid, IdentityRef: algebraic.Some(iid),
		Privilege: algebraic.Some(polSuPat), PrivilegePasswordRef: algebraic.Some(nodeRef),
		Origin: inventory.NewOriginManaged(),
	})
	nCase2ID, _ := inventory.ParseNodeID("n-case2")
	nCase2, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nCase2ID, HostRef: hid, IdentityRef: algebraic.Some(iid),
		Profiles: []inventory.ProfileID{pEmptyID}, Origin: inventory.NewOriginManaged(),
	})
	nCase3ID, _ := inventory.ParseNodeID("n-case3")
	nCase3, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nCase3ID, HostRef: hid, IdentityRef: algebraic.Some(iid),
		Profiles: []inventory.ProfileID{pEmptyID, pSudoWithRefID}, Origin: inventory.NewOriginManaged(),
	})
	nCase3AutoID, _ := inventory.ParseNodeID("n-case3-auto")
	nCase3Auto, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nCase3AutoID, HostRef: hid, IdentityRef: algebraic.Some(iid),
		Profiles: []inventory.ProfileID{pAutoWithRefID}, Origin: inventory.NewOriginManaged(),
	})
	nCase3NoRefID, _ := inventory.ParseNodeID("n-case3-noref")
	nCase3NoRef, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nCase3NoRefID, HostRef: hid, IdentityRef: algebraic.Some(iid),
		Profiles: []inventory.ProfileID{pSudoNoRefID}, Origin: inventory.NewOriginManaged(),
	})
	nCase3OwnRefID, _ := inventory.ParseNodeID("n-case3-ownref")
	nCase3OwnRef, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nCase3OwnRefID, HostRef: hid, IdentityRef: algebraic.Some(iid),
		Profiles: []inventory.ProfileID{pSudoWithRefID}, PrivilegePasswordRef: algebraic.Some(nodeRef),
		Origin: inventory.NewOriginManaged(),
	})

	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:       []inventory.Host{h},
		Identities:  []inventory.Identity{ident},
		Profiles:    []inventory.Profile{pSudoWithRef, pAutoWithRef, pSudoNoRef, pEmpty},
		Nodes:       []inventory.Node{nCase1, nCase2, nCase3, nCase3Auto, nCase3NoRef, nCase3OwnRef},
		KnownStores: []string{"offline"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	gOpt := algebraic.Some(g)

	// 校验 findInheritedPrivilegeProfile 按 Profiles 顺序跳过未声明 Privilege 的模板，命中首个声明模板。
	if gotProf, ok := findInheritedPrivilegeProfile(g, nCase3); !ok || !gotProf.ID().Equal(pSudoWithRefID) {
		t.Fatalf("findInheritedPrivilegeProfile 失配: ok=%v prof=%s", ok, gotProf.ID())
	}
	if _, ok := findInheritedPrivilegeProfile(g, nCase2); ok {
		t.Fatal("未声明 Privilege 的模板不应命中 findInheritedPrivilegeProfile")
	}

	assertProbeRM7Case1(t, nCase1, lp, nodeRef)
	assertProbeRM7Case2And3A(t, g, gOpt, nCase2, nCase3, lp, profRef)
	assertProbeRM7Case3B(t, gOpt, nCase3, nCase3Auto, nCase3NoRef, nCase3OwnRef, lp, nodeRef)

	// 缺失图谱快照或快照加载失败时严格 fail-closed。
	if _, err := buildProbedUpdatedNode(nCase3, algebraic.None[inventory.Graph](), lp, engine.PrivilegeMethodSudo, true); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("有 Profiles 且缺失图谱时必须 fail-closed 返回 ErrInvalidRequest，实际=%v", err)
	}
	stubSnapFail := &probeContextStub{snapErr: engine.ErrNotFound}
	if _, _, _, err := resolveProbedNodeContext(context.Background(), stubSnapFail, nCase3, true); !errors.Is(err, engine.ErrNotFound) || stubSnapFail.snapCalls != 1 {
		t.Fatalf("resolveProbedNodeContext(needGraph=true) 快照失败必须 fail-closed: calls=%d err=%v", stubSnapFail.snapCalls, err)
	}
}

func assertProbeRM7Case1(t *testing.T, nCase1 inventory.Node, lp execution.LaunchProfile, nodeRef secret.Ref) {
	t.Helper()
	// Case 1a: su -> su 保留 NonInteractive 与 PromptPattern。
	uSu, err := buildProbedUpdatedNode(nCase1, algebraic.None[inventory.Graph](), lp, engine.PrivilegeMethodSu, true)
	if err != nil {
		t.Fatalf("Case 1 (su -> su): %v", err)
	}
	pSu, _ := uSu.Privilege().Get()
	patSu, hasPatSu := pSu.PromptPattern().Get()
	if pSu.Method() != inventory.PrivilegePolicySu || !pSu.NonInteractive() || !hasPatSu || patSu != "Pass:" {
		t.Fatalf("su -> su 须保留 NonInteractive 与 PromptPattern: %+v", pSu)
	}

	// Case 1b: su -> sudo 更新为 sudo、保留 NonInteractive 与节点自身 Ref、清理 PromptPattern（零吞错回退）。
	uSudo, err := buildProbedUpdatedNode(nCase1, algebraic.None[inventory.Graph](), lp, engine.PrivilegeMethodSudo, true)
	if err != nil {
		t.Fatalf("Case 1 (su -> sudo): %v", err)
	}
	pSudo, _ := uSudo.Privilege().Get()
	gotRef, hasRef := uSudo.PrivilegePasswordRef().Get()
	if pSudo.Method() != inventory.PrivilegePolicySudo || !pSudo.NonInteractive() || pSudo.PromptPattern().IsSome() || !hasRef || !gotRef.Equal(nodeRef) {
		t.Fatalf("su -> sudo 须切换方法、清理 PromptPattern 并保留 NonInteractive/Ref: priv=%+v ref=%v", pSudo, gotRef)
	}

	// Case 1c: su -> doas 方法变更时清理旧 su 的 PromptPattern。
	uDoas, err := buildProbedUpdatedNode(nCase1, algebraic.None[inventory.Graph](), lp, engine.PrivilegeMethodDoas, true)
	if err != nil {
		t.Fatalf("Case 1 (su -> doas): %v", err)
	}
	pDoas, _ := uDoas.Privilege().Get()
	if pDoas.Method() != inventory.PrivilegePolicyDoas || !pDoas.NonInteractive() || pDoas.PromptPattern().IsSome() {
		t.Fatalf("su -> doas 须切换方法并清理原 su PromptPattern: %+v", pDoas)
	}
}

func assertProbeRM7Case2And3A(
	t *testing.T,
	g inventory.Graph,
	gOpt algebraic.Option[inventory.Graph],
	nCase2, nCase3 inventory.Node,
	lp execution.LaunchProfile,
	profRef secret.Ref,
) {
	t.Helper()
	// Case 2: 模板无提权声明 -> 写入 Node.Privilege = Some(sudo)。
	u2, err := buildProbedUpdatedNode(nCase2, gOpt, lp, engine.PrivilegeMethodSudo, true)
	if err != nil {
		t.Fatalf("Case 2: %v", err)
	}
	if p2, ok := u2.Privilege().Get(); !ok || p2.Method() != inventory.PrivilegePolicySudo {
		t.Fatalf("Case 2 须写入 Node.Privilege=sudo: ok=%v priv=%v", ok, p2)
	}

	// Case 3A: 模板声明 (sudo, offline/prof-sudo)，探测结果同为 sudo -> 保持 Node.Privilege == None，仍保存 Execution，不切断模板密码引用。
	u3a, err := buildProbedUpdatedNode(nCase3, gOpt, lp, engine.PrivilegeMethodSudo, true)
	if err != nil {
		t.Fatalf("Case 3A: %v", err)
	}
	if u3a.Privilege().IsSome() {
		t.Fatalf("Case 3A 必须保持 Node.Privilege == None 避免按 R-M1 遮蔽模板密码引用: got=%v", u3a.Privilege())
	}
	if gotLP, ok := u3a.Execution().Get(); !ok || gotLP.Dialect() != execution.DialectPOSIX {
		t.Fatalf("Case 3A 仍须保存探测到的 Execution: ok=%v lp=%v", ok, gotLP)
	}
	effPriv, effRef := g.EffectiveNodePrivilege(u3a)
	if p, ok := effPriv.Get(); !ok || p.Method() != inventory.PrivilegePolicySudo {
		t.Fatalf("Case 3A 有效提权失配: ok=%v p=%v", ok, p)
	}
	if r, ok := effRef.Get(); !ok || !r.Equal(profRef) {
		t.Fatalf("Case 3A 必须完整保留继承自模板的 PrivilegePasswordRef: ok=%v ref=%v", ok, r)
	}
}

func assertProbeRM7Case3B(
	t *testing.T,
	gOpt algebraic.Option[inventory.Graph],
	nCase3, nCase3Auto, nCase3NoRef, nCase3OwnRef inventory.Node,
	lp execution.LaunchProfile,
	nodeRef secret.Ref,
) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enLoc, zhLoc := cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)

	// Case 3B 冲突（sudo 模板 + Ref，探测为 doas）：必须 fail-closed 返 ErrInvalidRequest + 新双语键。
	if _, err := buildProbedUpdatedNode(nCase3, gOpt, lp, engine.PrivilegeMethodDoas, true); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("Case 3B 冲突须返回 ErrInvalidRequest，实际=%v", err)
	} else {
		enMsg, zhMsg := enLoc.RenderError(err), zhLoc.RenderError(err)
		if !strings.Contains(enMsg, "p-sudo-ref") || !strings.Contains(enMsg, "offline/prof-sudo") || !strings.Contains(enMsg, "doas") ||
			!strings.Contains(zhMsg, "p-sudo-ref") || !strings.Contains(zhMsg, "offline/prof-sudo") {
			t.Fatalf("Case 3B 双语错误文案缺失关键上下文: en=%q zh=%q", enMsg, zhMsg)
		}
	}

	// Case 3B 冲突（auto 模板 + Ref，探测为 sudo）：方法不同亦必须 fail-closed。
	if _, err := buildProbedUpdatedNode(nCase3Auto, gOpt, lp, engine.PrivilegeMethodSudo, true); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("Case 3B (auto -> sudo + prof ref) 须返回 ErrInvalidRequest，实际=%v", err)
	}

	// Case 3B 安全覆写 1：模板无 PrivilegePasswordRef -> 写入 Node.Privilege = Some(doas)。
	uNoRef, err := buildProbedUpdatedNode(nCase3NoRef, gOpt, lp, engine.PrivilegeMethodDoas, true)
	if err != nil {
		t.Fatalf("Case 3B (profile no ref): %v", err)
	}
	if p, ok := uNoRef.Privilege().Get(); !ok || p.Method() != inventory.PrivilegePolicyDoas {
		t.Fatalf("模板无密码引用时应安全覆写 Node.Privilege=doas: ok=%v p=%v", ok, p)
	}

	// Case 3B 安全覆写 2：节点已自有 PrivilegePasswordRef -> 写入 Node.Privilege = Some(doas) 且保留节点自有 Ref。
	uOwnRef, err := buildProbedUpdatedNode(nCase3OwnRef, gOpt, lp, engine.PrivilegeMethodDoas, true)
	if err != nil {
		t.Fatalf("Case 3B (node own ref): %v", err)
	}
	if p, ok := uOwnRef.Privilege().Get(); !ok || p.Method() != inventory.PrivilegePolicyDoas {
		t.Fatalf("节点自有密码引用时应安全覆写 Node.Privilege=doas: ok=%v p=%v", ok, p)
	}
	if r, ok := uOwnRef.PrivilegePasswordRef().Get(); !ok || !r.Equal(nodeRef) {
		t.Fatalf("安全覆写必须保留节点自有 PrivilegePasswordRef: ok=%v ref=%v", ok, r)
	}
}
