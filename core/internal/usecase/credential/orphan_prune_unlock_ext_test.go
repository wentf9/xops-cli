package credential_test

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/ports"
)

type askpassOnlyInteraction struct {
	base       *sim.SimInteractionPort
	promptHits atomic.Int32
}

var _ ports.SecretPromptCapable = (*askpassOnlyInteraction)(nil)

func (*askpassOnlyInteraction) CanInteract() bool     { return false }
func (*askpassOnlyInteraction) CanPromptSecret() bool { return true }
func (a *askpassOnlyInteraction) Confirm(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	return a.base.Confirm(ctx, req)
}
func (a *askpassOnlyInteraction) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	return a.base.PromptText(ctx, req)
}

//xops:syncclosure
//xops:borrowed
func (a *askpassOnlyInteraction) PromptSecret(ctx context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	a.promptHits.Add(1)
	return a.base.PromptSecret(ctx, req, func(box *secret.SecretBox) error {
		return fn(box)
	})
}

type orphanFixture struct {
	graph       inventory.Graph
	adHocRules  inventory.AdHocRuleSet
	hostKeep    inventory.HostID
	hostOrphan  inventory.HostID
	idNode      inventory.IdentityID
	idProfKeep  inventory.IdentityID
	idProfAdHoc inventory.IdentityID
	idDefault   inventory.IdentityID
	idOrphan    inventory.IdentityID
	idOrphProf  inventory.IdentityID
	profNode    inventory.ProfileID
	profAdHoc   inventory.ProfileID
	profOrphan  inventory.ProfileID
}

func buildOrphanPruneFixture(t *testing.T) orphanFixture {
	t.Helper()
	ep1, _ := netaddr.ParseEndpoint("10.20.1.1:22")
	ep2, _ := netaddr.ParseEndpoint("10.20.1.2:22")
	hKeepID, _ := inventory.ParseHostID("h-keep")
	hOrphID, _ := inventory.ParseHostID("h-orphan")
	hKeep, _ := inventory.NewHost(inventory.HostSpec{ID: hKeepID, Endpoint: ep1})
	hOrph, _ := inventory.NewHost(inventory.HostSpec{ID: hOrphID, Endpoint: ep2})

	user, _ := option.ParseUsername("ops")
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	mkIdent := func(raw string) (inventory.IdentityID, inventory.Identity) {
		id, err := inventory.ParseIdentityID(raw)
		if err != nil {
			t.Fatalf("ParseIdentityID(%s): %v", raw, err)
		}
		it, err := inventory.NewIdentity(inventory.IdentitySpec{ID: id, User: user, Auth: agentAuth})
		if err != nil {
			t.Fatalf("NewIdentity(%s): %v", raw, err)
		}
		return id, it
	}
	idNode, identNode := mkIdent("id-node")
	idProfKeep, identProfKeep := mkIdent("id-prof-keep")
	idProfAdHoc, identProfAdHoc := mkIdent("id-prof-adhoc")
	idDefault, identDefault := mkIdent("id-default")
	idOrphan, identOrphan := mkIdent("id-orphan")
	idOrphProf, identOrphProf := mkIdent("id-only-in-orphan-prof")

	pNodeID, _ := inventory.ParseProfileID("prof-node")
	pAdHocID, _ := inventory.ParseProfileID("prof-adhoc")
	pOrphID, _ := inventory.ParseProfileID("prof-orphan")
	pNode, _ := inventory.NewProfile(inventory.ProfileSpec{ID: pNodeID, IdentityRef: algebraic.Some(idProfKeep)})
	pAdHoc, _ := inventory.NewProfile(inventory.ProfileSpec{ID: pAdHocID, IdentityRef: algebraic.Some(idProfAdHoc)})
	pOrph, _ := inventory.NewProfile(inventory.ProfileSpec{ID: pOrphID, IdentityRef: algebraic.Some(idOrphProf)})

	nid, _ := inventory.ParseNodeID("n-main")
	nMain, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hKeepID, IdentityRef: algebraic.Some(idNode),
		Profiles: []inventory.ProfileID{pNodeID}, Origin: inventory.NewOriginManaged(),
	})

	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           []inventory.Host{hKeep, hOrph},
		Identities:      []inventory.Identity{identNode, identProfKeep, identProfAdHoc, identDefault, identOrphan, identOrphProf},
		Profiles:        []inventory.Profile{pNode, pAdHoc, pOrph},
		DefaultIdentity: algebraic.Some(idDefault),
		Nodes:           []inventory.Node{nMain},
		KnownStores:     []string{"alpha"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	rule, err := inventory.NewAdHocRule(inventory.AdHocRuleSpec{
		Name: "corp-adhoc", Domains: []string{"corp.internal"}, Profile: pAdHocID,
	})
	if err != nil {
		t.Fatalf("NewAdHocRule: %v", err)
	}
	rules, err := inventory.NewAdHocRuleSet([]inventory.AdHocRule{rule})
	if err != nil {
		t.Fatalf("NewAdHocRuleSet: %v", err)
	}
	return orphanFixture{
		graph: g, adHocRules: rules,
		hostKeep: hKeepID, hostOrphan: hOrphID,
		idNode: idNode, idProfKeep: idProfKeep, idProfAdHoc: idProfAdHoc,
		idDefault: idDefault, idOrphan: idOrphan, idOrphProf: idOrphProf,
		profNode: pNodeID, profAdHoc: pAdHocID, profOrphan: pOrphID,
	}
}

func TestDoctorFix_OrphanPrune_DryRunApplyAndAdHocProtection(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := buildOrphanPruneFixture(t)
	h := newMultiStoreHarness(t, fx.graph, true, false)

	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vAlpha, VaultControlRouter: h.router,
		Store: h.store, Clock: h.clk, Entropy: h.rng.Fork(),
		KnownStores: []string{"alpha"}, AdHocRules: fx.adHocRules,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	if cls, pErr := credential.ParseDoctorFixClass("orphan_prune"); pErr != nil || cls != credential.DoctorFixClassOrphanPrune {
		t.Fatalf("ParseDoctorFixClass(orphan_prune) 失败: cls=%v err=%v", cls, pErr)
	}
	snapBefore, _ := h.store.Load(ctx)
	if _, err := svc.DoctorFix(ctx, credential.DoctorFixRequest{}); err != nil {
		t.Fatalf("默认 DoctorFix 失败: %v", err)
	}
	if snapCheck, _ := h.store.Load(ctx); !snapCheck.Revision().Equal(snapBefore.Revision()) {
		t.Fatal("省略 --class 时默认 DoctorFix 不得隐式删除孤儿资产")
	}

	dryRep, err := svc.DoctorFix(ctx, credential.DoctorFixRequest{
		DryRun:  true,
		Classes: []credential.DoctorFixClass{credential.DoctorFixClassOrphanPrune},
	})
	if err != nil || !dryRep.DryRun || dryRep.AppliedCount != 0 || dryRep.PlannedCount != 4 {
		t.Fatalf("orphan_prune DryRun 异常: rep=%+v err=%v", dryRep, err)
	}
	if snapAfterDry, _ := h.store.Load(ctx); !snapAfterDry.Revision().Equal(snapBefore.Revision()) {
		t.Fatal("orphan_prune DryRun 不得提交 CAS")
	}

	applyRep, err := svc.DoctorFix(ctx, credential.DoctorFixRequest{
		Classes:          []credential.DoctorFixClass{credential.DoctorFixClassOrphanPrune},
		ExpectedRevision: algebraic.Some(snapBefore.Revision()),
	})
	if err != nil || applyRep.FailedCount != 0 || applyRep.AppliedCount != 4 || !applyRep.NewRevision.IsSome() {
		t.Fatalf("orphan_prune Apply 异常: rep=%+v err=%v", applyRep, err)
	}
	assertPrunedOrphanReport(t, applyRep, fx)
	snapAfter, _ := h.store.Load(ctx)
	assertPostOrphanPruneGraph(t, snapAfter.Graph(), fx)

	noopRep, err := svc.DoctorFix(ctx, credential.DoctorFixRequest{
		Classes: []credential.DoctorFixClass{credential.DoctorFixClassOrphanPrune},
	})
	if err != nil || noopRep.NoOpCount != 1 || noopRep.AppliedCount != 0 || noopRep.NewRevision.IsSome() {
		t.Fatalf("无孤儿时 orphan_prune 期望 NoOp: rep=%+v err=%v", noopRep, err)
	}
	if _, err := svc.DoctorFix(ctx, credential.DoctorFixRequest{
		Classes:          []credential.DoctorFixClass{credential.DoctorFixClassOrphanPrune},
		ExpectedRevision: algebraic.Some(snapBefore.Revision()),
	}); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("过期 ExpectedRevision 期望 ErrRevisionConflict，实际=%v", err)
	}
}

func assertPrunedOrphanReport(t *testing.T, rep credential.DoctorFixReport, fx orphanFixture) {
	t.Helper()
	if !slices.Equal(rep.PrunedHosts, []inventory.HostID{fx.hostOrphan}) {
		t.Fatalf("PrunedHosts 失配: got=%v want=[%s]", rep.PrunedHosts, fx.hostOrphan)
	}
	if !slices.Equal(rep.PrunedProfiles, []inventory.ProfileID{fx.profOrphan}) {
		t.Fatalf("PrunedProfiles 失配: got=%v want=[%s]", rep.PrunedProfiles, fx.profOrphan)
	}
	if len(rep.PrunedIdentities) != 2 || !slices.Contains(rep.PrunedIdentities, fx.idOrphan) || !slices.Contains(rep.PrunedIdentities, fx.idOrphProf) {
		t.Fatalf("PrunedIdentities 失配: got=%v", rep.PrunedIdentities)
	}
}

func assertPostOrphanPruneGraph(t *testing.T, g inventory.Graph, fx orphanFixture) {
	t.Helper()
	if len(g.Hosts()) != 1 || !g.Hosts()[0].ID().Equal(fx.hostKeep) {
		t.Fatalf("剩余 Host 失配: %+v", g.Hosts())
	}
	if len(g.Profiles()) != 2 ||
		!slices.ContainsFunc(g.Profiles(), func(p inventory.Profile) bool { return p.ID().Equal(fx.profNode) }) ||
		!slices.ContainsFunc(g.Profiles(), func(p inventory.Profile) bool { return p.ID().Equal(fx.profAdHoc) }) {
		t.Fatalf("被 Node 或 AdHocRule 引用的 Profile 不得被剪除: %+v", g.Profiles())
	}
	wantIdents := []inventory.IdentityID{fx.idNode, fx.idProfKeep, fx.idProfAdHoc, fx.idDefault}
	if len(g.Identities()) != len(wantIdents) {
		t.Fatalf("剩余 Identity 数量失配: got=%d want=%d", len(g.Identities()), len(wantIdents))
	}
	for _, want := range wantIdents {
		if !slices.ContainsFunc(g.Identities(), func(it inventory.Identity) bool { return it.ID().Equal(want) }) {
			t.Fatalf("受保护 Identity %s 不应被剪除", want)
		}
	}
}

func TestEnsureVaultUnlockedInteractive_UnlockedLockedNonTTYAndUninitialized(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	hUninit := newCredHarness(t, inventory.EmptyGraph(), true)
	cuiUninit := &countingInteractionPort{base: hUninit.ui}
	svcUninit := mustNewCredSvc(t, credential.ServiceConfig{
		Gate: hUninit.gate, Vault: hUninit.vault, VaultControl: hUninit.vault, Store: hUninit.store,
		Interaction: cuiUninit, Clock: hUninit.clock, Entropy: hUninit.rng.Fork(),
	})
	if err := svcUninit.EnsureVaultUnlockedInteractive(ctx, ""); !errors.Is(err, ports.ErrNotFound) || cuiUninit.promptHits.Load() != 0 {
		t.Fatalf("未初始化库期望 ports.ErrNotFound 且零弹窗: err=%v hits=%d", err, cuiUninit.promptHits.Load())
	}

	if err := svcUninit.InitFromBytes(ctx, credential.VaultControlRequest{}, []byte("master-pw-1")); err != nil {
		t.Fatalf("InitFromBytes: %v", err)
	}
	svcHeadless := mustNewCredSvc(t, credential.ServiceConfig{
		Gate: hUninit.gate, Vault: hUninit.vault, VaultControl: hUninit.vault, Store: hUninit.store,
		Interaction: nil, Clock: hUninit.clock, Entropy: hUninit.rng.Fork(),
	})
	if err := svcHeadless.EnsureVaultUnlockedInteractive(ctx, ""); err != nil {
		t.Fatalf("已解锁库应零副作用返回 nil，实际=%v", err)
	}

	assertLockedVaultRejectsNonTTY(t, ctx, hUninit, svcHeadless)

	hUninit.ui.SetReplies("", []byte("master-pw-1"))
	if err := svcUninit.EnsureVaultUnlockedInteractive(ctx, ""); err != nil {
		t.Fatalf("真 TTY 解锁默认库失败: %v", err)
	}
	if hUninit.ui.LastSecretAllowAskpass() {
		t.Fatal("EnsureVaultUnlockedInteractive 严禁开启 AllowAskpass")
	}
	if st, sErr := svcUninit.Status(ctx, credential.StatusRequest{}); sErr != nil || !st.IsUnlocked() {
		t.Fatalf("解锁后期望 VaultStateUnlocked: st=%+v err=%v", st, sErr)
	}
}

type capturingTTYInteraction struct {
	base    *sim.SimInteractionPort
	lastReq ports.SecretPromptRequest
}

func (c *capturingTTYInteraction) CanInteract() bool { return c.base.CanInteract() }
func (c *capturingTTYInteraction) Confirm(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	return c.base.Confirm(ctx, req)
}
func (c *capturingTTYInteraction) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	return c.base.PromptText(ctx, req)
}

//xops:syncclosure
//xops:borrowed
func (c *capturingTTYInteraction) PromptSecret(ctx context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	c.lastReq = req
	return c.base.PromptSecret(ctx, req, func(box *secret.SecretBox) error {
		return fn(box)
	})
}

func TestEnsureVaultUnlockedInteractive_MultiStoreRouter(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	mh := newMultiStoreHarness(t, inventory.EmptyGraph(), false, false)
	capUI := &capturingTTYInteraction{base: mh.ui}
	svcMulti := mustNewCredSvc(t, credential.ServiceConfig{
		Gate: mh.gate, Vault: mh.vAlpha, VaultControlRouter: mh.router, Store: mh.store,
		Interaction: capUI, Clock: mh.clk, Entropy: mh.rng.Fork(),
	})
	if err := svcMulti.InitFromBytes(ctx, credential.VaultControlRequest{Store: "alpha"}, []byte("alpha-pass")); err != nil {
		t.Fatalf("InitFromBytes(alpha): %v", err)
	}
	if err := svcMulti.Lock(ctx, credential.VaultControlRequest{Store: "alpha"}); err != nil {
		t.Fatalf("Lock(alpha): %v", err)
	}
	mh.ui.SetReplies("", []byte("alpha-pass"))
	if err := svcMulti.EnsureVaultUnlockedInteractive(ctx, "alpha"); err != nil {
		t.Fatalf("多库路由 EnsureVaultUnlockedInteractive(alpha) 失败: %v", err)
	}
	if st, sErr := svcMulti.Status(ctx, credential.StatusRequest{Store: "alpha"}); sErr != nil || !st.IsUnlocked() {
		t.Fatalf("alpha 解锁后期望 VaultStateUnlocked: st=%+v err=%v", st, sErr)
	}
	titleMsg, hasTitle := capUI.lastReq.TitleMessage().Get()
	bodyMsg, hasBody := capUI.lastReq.BodyMessage().Get()
	if !hasTitle || titleMsg.ID() != domi18n.KeyUCCredVaultUnlockTitle || !hasBody || bodyMsg.ID() != domi18n.KeyUCCredVaultUnlockPrompt {
		t.Fatalf("解锁提示应携带本地化 TitleMessage/BodyMessage: title=(%v,%v) body=(%v,%v)", hasTitle, titleMsg, hasBody, bodyMsg)
	}
	if capUI.lastReq.AllowAskpass() {
		t.Fatal("EnsureVaultUnlockedInteractive 严禁开启 AllowAskpass")
	}
}

func mustNewCredSvc(t *testing.T, cfg credential.ServiceConfig) *credential.Service {
	t.Helper()
	svc, err := credential.NewService(cfg)
	if err != nil {
		t.Fatalf("credential.NewService: %v", err)
	}
	return svc
}

func assertLockedVaultRejectsNonTTY(t *testing.T, ctx context.Context, h *credHarness, svcHeadless *credential.Service) {
	t.Helper()
	if err := svcHeadless.Lock(ctx, credential.VaultControlRequest{}); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if err := svcHeadless.EnsureVaultUnlockedInteractive(ctx, ""); !errors.Is(err, credential.ErrInteractionUnavailable) {
		t.Fatalf("Interaction=nil 锁库期望 ErrInteractionUnavailable，实际=%v", err)
	}
	askUI := &askpassOnlyInteraction{base: sim.NewSimInteractionPort(true)}
	svcAskOnly := mustNewCredSvc(t, credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, VaultControl: h.vault, Store: h.store,
		Interaction: askUI, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err := svcAskOnly.EnsureVaultUnlockedInteractive(ctx, ""); !errors.Is(err, credential.ErrInteractionUnavailable) || askUI.promptHits.Load() != 0 {
		t.Fatalf("仅 askpass 非 TTY 必须拒绝且零弹窗: err=%v hits=%d", err, askUI.promptHits.Load())
	}
}
