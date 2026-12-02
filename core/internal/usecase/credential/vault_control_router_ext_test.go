package credential_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/ports"
)

type multiStoreHarness struct {
	clk    *sim.SimClock
	rng    *sim.SeededRand
	vAlpha *sim.SimVault
	vBeta  *sim.SimVault
	router *sim.SimVaultControlRouter
	store  *sim.SimInventoryStore
	ui     *sim.SimInteractionPort
	gate   *gate.Gate
}

func newMultiStoreHarness(t *testing.T, initial inventory.Graph, alphaInit, betaInit bool) *multiStoreHarness {
	t.Helper()
	clk := sim.NewSimClock(time.Date(2026, 6, 2, 10, 0, 0, 0, time.UTC))
	rng := sim.NewSeededRand(20260602)
	vAlpha := newTestSimVault(rng.Fork(), alphaInit)
	vBeta := newTestSimVault(rng.Fork(), betaInit)
	router, err := sim.NewSimVaultControlRouter(map[string]ports.VaultControlPort{
		"beta":  vBeta,
		"alpha": vAlpha,
	})
	if err != nil {
		t.Fatalf("NewSimVaultControlRouter: %v", err)
	}
	invStore, err := sim.NewSimInventoryStore(initial)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	ui := sim.NewSimInteractionPort(true)
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackDeny,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileDirectOperator, Policy: pol, AuditSink: sink,
		Interaction: ui, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	return &multiStoreHarness{clk, rng, vAlpha, vBeta, router, invStore, ui, g}
}

func newTestSimVault(rng *sim.SeededRand, initialized bool) *sim.SimVault {
	if initialized {
		return sim.NewSimVault(rng)
	}
	return sim.NewUninitializedSimVault(rng)
}

func TestVaultControlRouter_MultiStoreRoutingAndCompat(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newMultiStoreHarness(t, inventory.EmptyGraph(), false, false)

	// 1. 仅配置 VaultControlRouter（含 2 个 store）且无默认 VaultControl：空 Store 须 fail-closed 拒猜。
	routerOnlySvc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vAlpha, VaultControlRouter: h.router,
		Store: h.store, Interaction: h.ui, Clock: h.clk, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService(routerOnly): %v", err)
	}
	if got := routerOnlySvc.ControlledStores(); !slices.Equal(got, []string{"alpha", "beta"}) {
		t.Fatalf("ControlledStores 期望 [alpha beta]，实际=%v", got)
	}
	if _, err := routerOnlySvc.Status(ctx, credential.StatusRequest{}); !errors.Is(err, credential.ErrInvalidRequest) {
		t.Fatalf("多库无默认控制器且未指定 Store 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := routerOnlySvc.Status(ctx, credential.StatusRequest{Store: "missing"}); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("未知 Store 期望 ports.ErrNotFound，实际=%v", err)
	}

	assertIsolatedStoreLifecycle(t, ctx, routerOnlySvc, h.ui)
	assertSingleStoreFallbackAndLegacyCompat(t, ctx, h)
}

func assertIsolatedStoreLifecycle(t *testing.T, ctx context.Context, svc *credential.Service, ui *sim.SimInteractionPort) {
	t.Helper()
	// 仅初始化 alpha，验证 beta 保持 Uninitialized 互不干扰。
	if err := svc.InitFromBytes(ctx, credential.VaultControlRequest{Store: "alpha"}, []byte("alpha-pass")); err != nil {
		t.Fatalf("InitFromBytes(alpha): %v", err)
	}
	stAlpha, err := svc.Status(ctx, credential.StatusRequest{Store: "alpha"})
	if err != nil || stAlpha.State() != ports.VaultStateUnlocked {
		t.Fatalf("alpha 期望 Unlocked，实际 state=%v err=%v", stAlpha.State(), err)
	}
	stBeta, err := svc.Status(ctx, credential.StatusRequest{Store: "beta"})
	if err != nil || stBeta.State() != ports.VaultStateUninitialized {
		t.Fatalf("beta 不应受 alpha 初始化影响，实际 state=%v err=%v", stBeta.State(), err)
	}
	// 锁定 alpha 后交互式初始化 beta，验证两库状态独立切换。
	if err := svc.Lock(ctx, credential.VaultControlRequest{Store: "alpha"}); err != nil {
		t.Fatalf("Lock(alpha): %v", err)
	}
	ui.SetReplies("", []byte("beta-pass"))
	p := mustPrompt(t, "Beta passphrase")
	if err := svc.InitInteractive(ctx, credential.InteractiveVaultControlRequest{Store: "beta", Prompt: p}); err != nil {
		t.Fatalf("InitInteractive(beta): %v", err)
	}
	if st, err := svc.Status(ctx, credential.StatusRequest{Store: "alpha"}); err != nil || st.State() != ports.VaultStateLocked {
		t.Fatalf("alpha 应保持 Locked，实际 state=%v err=%v", st.State(), err)
	}
	if st, err := svc.Status(ctx, credential.StatusRequest{Store: "beta"}); err != nil || st.State() != ports.VaultStateUnlocked {
		t.Fatalf("beta 应处于 Unlocked，实际 state=%v err=%v", st.State(), err)
	}
	// 用正确口令解锁 alpha。
	if err := svc.UnlockFromBytes(ctx, credential.VaultControlRequest{Store: "alpha"}, []byte("alpha-pass")); err != nil {
		t.Fatalf("UnlockFromBytes(alpha): %v", err)
	}
	if st, err := svc.Status(ctx, credential.StatusRequest{Store: "alpha"}); err != nil || st.State() != ports.VaultStateUnlocked {
		t.Fatalf("解锁后 alpha 期望 Unlocked，实际 state=%v err=%v", st.State(), err)
	}
}

func assertSingleStoreFallbackAndLegacyCompat(t *testing.T, ctx context.Context, h *multiStoreHarness) {
	t.Helper()
	// 仅路由器且唯一受管存储时，空 Store 自动路由至该唯一存储。
	singleRouter, err := sim.NewSimVaultControlRouter(map[string]ports.VaultControlPort{"only": h.vAlpha})
	if err != nil {
		t.Fatalf("NewSimVaultControlRouter(only): %v", err)
	}
	singleSvc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vAlpha, VaultControlRouter: singleRouter,
		Clock: h.clk, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService(singleRouter): %v", err)
	}
	if st, err := singleSvc.Status(ctx, credential.StatusRequest{}); err != nil || st.State() != ports.VaultStateUnlocked {
		t.Fatalf("唯一受管存储空 Store 应自动路由成功，实际 state=%v err=%v", st.State(), err)
	}

	// 同时注入默认 VaultControl 与 VaultControlRouter：空 Store 走默认，显式未知 Store 严禁静默回退。
	dualSvc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vAlpha, VaultControl: h.vAlpha, VaultControlRouter: h.router,
		Clock: h.clk, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService(dual): %v", err)
	}
	if st, err := dualSvc.Status(ctx, credential.StatusRequest{}); err != nil || st.State() != ports.VaultStateUnlocked {
		t.Fatalf("默认 VaultControl 空 Store 兼容失败: state=%v err=%v", st.State(), err)
	}
	if _, err := dualSvc.Status(ctx, credential.StatusRequest{Store: "ghost"}); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("显式未知 Store 不得静默回退默认控制器，实际=%v", err)
	}

	// 仅注入单库 VaultControl（无路由器）时，显式指定 Store 必须失败关闭返回 ErrVaultControlUnavailable。
	legacySvc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vAlpha, VaultControl: h.vAlpha,
		Clock: h.clk, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService(legacy): %v", err)
	}
	if _, err := legacySvc.Status(ctx, credential.StatusRequest{Store: "alpha"}); !errors.Is(err, credential.ErrVaultControlUnavailable) {
		t.Fatalf("无路由器时显式指定 Store 期望 ErrVaultControlUnavailable，实际=%v", err)
	}
}

func TestVaultControlRouter_DoctorMultiStoreStatusAndSelectiveProbe(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rAlphaOK := mustRef(t, "alpha", "ok-item")
	rAlphaMiss := mustRef(t, "alpha", "missing-item")
	rBetaLocked := mustRef(t, "beta", "locked-item")

	ep, _ := netaddr.ParseEndpoint("198.51.100.20:22")
	hid, _ := inventory.ParseHostID("h-doc")
	host, err := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	user, _ := option.ParseUsername("ops")
	authOK, _ := inventory.NewAuthPassword(rAlphaOK)
	authMiss, _ := inventory.NewAuthPassword(rAlphaMiss)
	authLocked, _ := inventory.NewAuthPassword(rBetaLocked)
	id1, _ := inventory.ParseIdentityID("id-1")
	id2, _ := inventory.ParseIdentityID("id-2")
	id3, _ := inventory.ParseIdentityID("id-3")
	ident1, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: id1, User: user, Auth: authOK})
	ident2, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: id2, User: user, Auth: authMiss})
	ident3, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: id3, User: user, Auth: authLocked})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:       []inventory.Host{host},
		Identities:  []inventory.Identity{ident1, ident2, ident3},
		KnownStores: []string{"alpha", "beta"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}

	h := newMultiStoreHarness(t, g, true, true)
	mustPutSecret(t, h.vAlpha, rAlphaOK, "alpha-top-secret")
	if err := h.vBeta.Lock(ctx); err != nil {
		t.Fatalf("vBeta.Lock: %v", err)
	}

	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vAlpha, VaultControlRouter: h.router,
		Store: h.store, Interaction: h.ui, Clock: h.clk, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	rep, err := svc.Doctor(ctx, credential.DoctorRequest{})
	if err != nil {
		t.Fatalf("Doctor: %v", err)
	}
	if rep.Healthy || len(rep.StoreStatuses) != 2 ||
		rep.StoreStatuses["alpha"].State() != ports.VaultStateUnlocked ||
		rep.StoreStatuses["beta"].State() != ports.VaultStateLocked {
		t.Fatalf("多库 Doctor StoreStatuses 失配: healthy=%v statuses=%+v", rep.Healthy, rep.StoreStatuses)
	}
	if !hasCredFinding(rep.Findings, credential.DoctorSeverityWarn, "vault_locked") ||
		!hasCredFinding(rep.Findings, credential.DoctorSeverityError, "secret_not_found") ||
		hasCredFinding(rep.Findings, credential.DoctorSeverityError, "unknown_secret_store") {
		t.Fatalf("多库 Doctor Findings 失配: %+v", rep.Findings)
	}
	for _, f := range rep.Findings {
		if f.Code == "secret_not_found" && f.Subject == rBetaLocked.String() {
			t.Fatalf("已锁定存储 beta 的凭据不应被误报为 secret_not_found: %+v", f)
		}
	}
	raw, err := jsonv2.Marshal(rep, jsonv2.Deterministic(true))
	if err != nil || strings.Contains(string(raw), "alpha-top-secret") {
		t.Fatalf("DoctorReport JSON 序列化失败或泄露明文: err=%v json=%s", err, string(raw))
	}
}

func TestReplaceSecretRefInGraph_OptionalPasswordHostAliasesAndNodePrivilege(t *testing.T) {
	defer goleak.VerifyNone(t)
	rOld := mustRef(t, "sim-aes256gcm", "pw-old")
	rNew := mustRef(t, "sim-aes256gcm", "pw-new")
	rPrivOld := mustRef(t, "sim-aes256gcm", "priv-old")
	rPrivNew := mustRef(t, "sim-aes256gcm", "priv-new")

	g, privPol, nid, idPromptID := buildOptionalPasswordPrivilegeGraph(t, rOld, rPrivOld)
	g1, n1, err := credential.ReplaceSecretRefInGraph(g, rOld, rNew)
	if err != nil || n1 != 1 {
		t.Fatalf("ReplaceSecretRefInGraph(pw) 失败: n=%d err=%v", n1, err)
	}
	g2, n2, err := credential.ReplaceSecretRefInGraph(g1, rPrivOld, rPrivNew)
	if err != nil || n2 != 1 {
		t.Fatalf("ReplaceSecretRefInGraph(priv) 失败: n=%d err=%v", n2, err)
	}
	assertReplacedGraphPreservesFields(t, g2, privPol, nid, idPromptID)
}

func buildOptionalPasswordPrivilegeGraph(t *testing.T, rOld, rPrivOld secret.Ref) (inventory.Graph, inventory.PrivilegePolicy, inventory.NodeID, inventory.IdentityID) {
	t.Helper()
	ep, _ := netaddr.ParseEndpoint("198.51.100.30:22")
	hid, _ := inventory.ParseHostID("h-multi")
	a1, _ := inventory.ParseAlias("web-a")
	a2, _ := inventory.ParseAlias("web-b")
	host, err := inventory.NewHost(inventory.HostSpec{
		ID: hid, Endpoint: ep, Aliases: []inventory.Alias{a2, a1},
	})
	if err != nil {
		t.Fatalf("NewHost(Aliases): %v", err)
	}
	user, _ := option.ParseUsername("ops")
	idPromptID, _ := inventory.ParseIdentityID("id-prompt")
	idPrompt, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID: idPromptID, User: user, Auth: inventory.NewAuthPasswordPrompt(),
	})
	if err != nil {
		t.Fatalf("NewIdentity(prompt): %v", err)
	}
	idStoredID, _ := inventory.ParseIdentityID("id-stored")
	authStored, _ := inventory.NewAuthPassword(rOld)
	idStored, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID: idStoredID, User: user, Auth: authStored,
	})
	if err != nil {
		t.Fatalf("NewIdentity(stored): %v", err)
	}
	privPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method:        inventory.PrivilegePolicySu,
		PromptPattern: algebraic.Some("Password:"),
	})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy: %v", err)
	}
	nid, _ := inventory.ParseNodeID("n-priv")
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(idStoredID),
		Privilege:            algebraic.Some(privPol),
		PrivilegePasswordRef: algebraic.Some(rPrivOld),
		Origin:               inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:       []inventory.Host{host},
		Identities:  []inventory.Identity{idPrompt, idStored},
		Nodes:       []inventory.Node{node},
		KnownStores: []string{"sim-aes256gcm"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g, privPol, nid, idPromptID
}

func assertReplacedGraphPreservesFields(t *testing.T, g2 inventory.Graph, privPol inventory.PrivilegePolicy, nid inventory.NodeID, idPromptID inventory.IdentityID) {
	t.Helper()
	if gotHosts := g2.Hosts(); len(gotHosts) != 1 || len(gotHosts[0].Aliases()) != 2 {
		t.Fatalf("Host 多别名应在替换后无损保留: %+v", gotHosts)
	}
	if _, ok := g2.LookupHost("web-a"); !ok {
		t.Fatalf("Host 别名索引 web-a 应在替换后保持可查")
	}
	gotNodes := g2.Nodes()
	if len(gotNodes) != 1 || gotNodes[0].ID() != nid {
		t.Fatalf("替换后节点失配: %+v", gotNodes)
	}
	gotPriv, hasPriv := gotNodes[0].Privilege().Get()
	if !hasPriv || !gotPriv.Equal(privPol) {
		t.Fatalf("替换 PrivilegePasswordRef 后必须保留 Node.Privilege 策略: has=%v got=%+v", hasPriv, gotPriv)
	}
	var gotPromptIdent inventory.Identity
	for _, ident := range g2.Identities() {
		if ident.ID() == idPromptID {
			gotPromptIdent = ident
			break
		}
	}
	if !gotPromptIdent.IsValid() {
		t.Fatalf("无引用交互密码身份丢失")
	}
	if ap, ok := gotPromptIdent.Auth().(*inventory.AuthPassword); !ok || ap.PasswordRef().IsSome() {
		t.Fatalf("无引用交互密码身份应保持 PasswordRef=None: %+v", gotPromptIdent.Auth())
	}
}
