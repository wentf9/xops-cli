package inventory_test

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubVaultControl struct {
	status ports.VaultStatus
	err    error
}

func (c *stubVaultControl) Init(context.Context, *secret.SecretBox) error {
	return ports.ErrUnsupported
}
func (c *stubVaultControl) Unlock(context.Context, *secret.SecretBox) error {
	return ports.ErrUnsupported
}
func (c *stubVaultControl) Lock(context.Context) error { return nil }
func (c *stubVaultControl) Status(context.Context) (ports.VaultStatus, error) {
	return c.status, c.err
}

type stubVaultRouter struct {
	stores     []string
	ctrls      map[string]ports.VaultControlPort
	controlErr map[string]error
}

func (r *stubVaultRouter) ControlledStores() []string { return slices.Clone(r.stores) }
func (r *stubVaultRouter) ControlFor(store string) (ports.VaultControlPort, error) {
	if err := r.controlErr[store]; err != nil {
		return nil, err
	}
	ctrl, ok := r.ctrls[store]
	if !ok {
		return nil, ports.ErrNotFound
	}
	return ctrl, nil
}

func mustVaultStatus(t *testing.T, state ports.VaultState, stores ...string) ports.VaultStatus {
	t.Helper()
	st, err := ports.NewVaultStatus(ports.VaultStatusSpec{State: state, KnownStores: stores})
	if err != nil {
		t.Fatalf("NewVaultStatus: %v", err)
	}
	return st
}

// TestInventory_VaultControlRouterAggregationFailClosedAndDoctor 验证：
//   - 多仓 VaultControlRouter 在写路径聚合全部受管存储（无需重复配置 KnownStores 或单一 VaultControl）；
//   - 写路径任一路由存储 ControlFor 报错、返回 nil 控制器或 Status 报错均立即 fail-closed 拒绝写入；
//   - Doctor 透传 VaultControlRouter 并正确回填 DoctorReport.StoreStatuses。
func TestInventory_VaultControlRouterAggregationFailClosedAndDoctor(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	ctrlA := &stubVaultControl{status: mustVaultStatus(t, ports.VaultStateUnlocked, "offline-a", "extra-a")}
	ctrlB := &stubVaultControl{status: mustVaultStatus(t, ports.VaultStateLocked, "offline-b")}
	router := &stubVaultRouter{
		stores: []string{"offline-b", "offline-a"},
		ctrls: map[string]ports.VaultControlPort{
			"offline-a": ctrlA,
			"offline-b": ctrlB,
		},
	}

	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Env: mustLocalEnv(t, nil), Store: h.store, Gate: h.gate, Vault: h.vault,
		VaultControlRouter: router, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService(router): %v", err)
	}

	// 1. 写入引用 offline-a 与 extra-a 凭据的身份均经路由器权威聚合放行，未注册存储拒绝。
	refA := mustParseSecretRef(t, "offline-a/login")
	refExtra := mustParseSecretRef(t, "extra-a/login")
	putTestSecret(t, h.vault, refA, "pw-a")
	putTestSecret(t, h.vault, refExtra, "pw-extra")
	authA, _ := inventory.NewAuthPassword(refA)
	authExtra, _ := inventory.NewAuthPassword(refExtra)
	mustCreateIdentity(t, svc, mustParseIdentity(t, "id-a", "ops", authA))
	mustCreateIdentity(t, svc, mustParseIdentity(t, "id-extra", "ops", authExtra))

	unknownRef := mustParseSecretRef(t, "unregistered-store/k1")
	authUnk, _ := inventory.NewAuthPassword(unknownRef)
	if _, err := svc.CreateIdentity(ctx, ucinv.IdentityMutationRequest{
		Identity: mustParseIdentity(t, "id-unk", "ops", authUnk),
	}); !errors.Is(err, inventory.ErrUnknownSecretStore) {
		t.Fatalf("未注册存储期望 ErrUnknownSecretStore，实际=%v", err)
	}

	// 2. Doctor 透传 VaultControlRouter 并回填 StoreStatuses（offline-a 解锁，offline-b 锁定）。
	rep, err := svc.Doctor(ctx, ucinv.DoctorRequest{CheckVaultSecrets: true})
	if err != nil {
		t.Fatalf("Doctor(router): %v", err)
	}
	if len(rep.StoreStatuses) != 2 || !rep.StoreStatuses["offline-a"].IsUnlocked() || rep.StoreStatuses["offline-b"].State() != ports.VaultStateLocked {
		t.Fatalf("DoctorReport.StoreStatuses 失配: %+v", maps.Clone(rep.StoreStatuses))
	}
	if !rep.Healthy {
		t.Fatalf("仅锁定未引用库时 Doctor 应保持 Healthy，实际 findings=%+v", rep.Findings)
	}

	// 3. 写路径 fail-closed：Status 报错 / ControlFor 报错 / ControlFor 返回 (nil, nil) 均必立即拒绝写入。
	assertRouterWriteFailClosed(t, h, router, ctrlB)
}

func assertRouterWriteFailClosed(t *testing.T, h *invTestHarness, router *stubVaultRouter, ctrlB *stubVaultControl) {
	t.Helper()
	ctx := context.Background()
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Env: mustLocalEnv(t, nil), Store: h.store, Gate: h.gate, Vault: h.vault,
		VaultControlRouter: router, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService(failclosed): %v", err)
	}
	host := mustHostWithAliases(t, "h-fc", "10.31.0.1", 22)

	// 3a. 任一存储 Status 返回错误。
	statusErr := errors.New("vault-b io timeout")
	ctrlB.err = statusErr
	if _, err := svc.CreateHost(ctx, ucinv.HostMutationRequest{Host: host}); !errors.Is(err, statusErr) {
		t.Fatalf("路由存储 Status 失败期望 fail-closed 传播 %v，实际=%v", statusErr, err)
	}
	ctrlB.err = nil

	// 3b. 任一存储 ControlFor 返回错误。
	router.controlErr = map[string]error{"offline-b": ports.ErrNotFound}
	if _, err := svc.CreateHost(ctx, ucinv.HostMutationRequest{Host: host}); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("路由存储 ControlFor 失败期望 fail-closed 传播 ErrNotFound，实际=%v", err)
	}
	router.controlErr = nil

	// 3c. 任一存储 ControlFor 返回 (nil, nil)。
	origB := router.ctrls["offline-b"]
	router.ctrls["offline-b"] = nil
	if _, err := svc.CreateHost(ctx, ucinv.HostMutationRequest{Host: host}); !errors.Is(err, credential.ErrVaultControlUnavailable) {
		t.Fatalf("路由存储返回 nil 控制器期望 fail-closed ErrVaultControlUnavailable，实际=%v", err)
	}
	router.ctrls["offline-b"] = origB
}

// TestInventory_OpenSSHVirtualNodeExecutionIsNone 验证 OpenSSH 虚拟主机解析时 NodeExecution 恒为 None，
// 而 DefaultProfile/EffectiveDefaultProfile 仍按 Global > server 正确回退。
func TestInventory_OpenSSHVirtualNodeExecutionIsNone(t *testing.T) {
	defer goleak.VerifyNone(t)
	fishProf := mustLaunchProfile(t, execution.DialectFish, execution.InterpreterFish)
	vh := mustVirtualHost(t, "ssh-virt", "198.51.100.77", 22, "virtops", option.UnsetOptionLayer())
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		OpenSSH:          sim.NewSimOpenSSHConfigSource(vh),
		Env:              mustLocalEnv(t, nil),
		DefaultExecution: algebraic.Some(fishProf),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	rt, err := svc.ResolveTarget(context.Background(), ucinv.ResolveTargetRequest{Target: "ssh-virt"})
	if err != nil {
		t.Fatalf("ResolveTarget(ssh-virt): %v", err)
	}
	if rt.OriginKind() != option.OriginOpenSSHVirtual {
		t.Fatalf("期望 OriginOpenSSHVirtual，实际=%v", rt.OriginKind())
	}
	if rt.NodeExecution().IsSome() {
		t.Fatalf("OpenSSHVirtual 的 NodeExecution() 必须为 None，实际=%+v", rt.NodeExecution())
	}
	if p, ok := rt.DefaultProfile().Get(); !ok || !p.Equal(fishProf) || !rt.EffectiveDefaultProfile().Equal(fishProf) {
		t.Fatalf("OpenSSHVirtual DefaultProfile/EffectiveDefaultProfile 应回退 Global(fish): got=%+v ok=%v", p, ok)
	}
	// 确认 KeyUCDoctorLegacyConfigDetected 规范英文与预期文案一致。
	msg := domi18n.NewMessage(domi18n.KeyUCDoctorLegacyConfigDetected)
	if !msg.IsValid() || msg.Canonical() != "legacy configuration file detected; run xops-migrate to migrate to v2" {
		t.Fatalf("KeyUCDoctorLegacyConfigDetected 规范文本异常: %q", msg.Canonical())
	}
}

// TestInventory_EmptyAuthoritativeVaultSourceRejectsUnknownSecretStores 验证空权威凭据源（空 VaultControlRouter
// 或返回空存储表的 VaultControl）下强制执行 ValidateSecretStores(nil)：
//   - 无凭据引用的普通 Host / Agent Identity / Node 仍可正常写入；
//   - 携带任意未登记凭据仓引用（如 SecretRef("missing/pw")）的节点或身份均严格 fail-closed 拒绝并返回 ErrUnknownSecretStore。
func TestInventory_EmptyAuthoritativeVaultSourceRejectsUnknownSecretStores(t *testing.T) {
	defer goleak.VerifyNone(t)
	cases := []struct {
		name      string
		buildConf func(h *invTestHarness) ucinv.ServiceConfig
	}{
		{
			name: "empty_vault_control_router",
			buildConf: func(h *invTestHarness) ucinv.ServiceConfig {
				return ucinv.ServiceConfig{
					Env: mustLocalEnv(t, nil), Store: h.store, Gate: h.gate, Vault: h.vault,
					VaultControlRouter: &stubVaultRouter{}, Clock: h.clock, Entropy: h.rng.Fork(),
				}
			},
		},
		{
			name: "empty_vault_control_known_stores",
			buildConf: func(h *invTestHarness) ucinv.ServiceConfig {
				emptyCtrl := &stubVaultControl{status: mustVaultStatus(t, ports.VaultStateUnlocked)}
				return ucinv.ServiceConfig{
					Env: mustLocalEnv(t, nil), Store: h.store, Gate: h.gate, Vault: h.vault,
					VaultControl: emptyCtrl, Clock: h.clock, Entropy: h.rng.Fork(),
				}
			},
		},
		{
			name: "explicit_empty_known_stores",
			buildConf: func(h *invTestHarness) ucinv.ServiceConfig {
				return ucinv.ServiceConfig{
					Env: mustLocalEnv(t, nil), Store: h.store, Gate: h.gate, Vault: h.vault,
					KnownStores: []string{}, Clock: h.clock, Entropy: h.rng.Fork(),
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newInvHarness(t, nil)
			svc, err := ucinv.NewService(tc.buildConf(h))
			if err != nil {
				t.Fatalf("NewService(%s): %v", tc.name, err)
			}
			assertEmptyAuthoritativeStoreBehavior(t, svc)
			assertEmptyAuthoritativeInventoryDoctorBehavior(t, tc.buildConf)
		})
	}
}

func assertEmptyAuthoritativeInventoryDoctorBehavior(t *testing.T, buildConf func(*invTestHarness) ucinv.ServiceConfig) {
	t.Helper()
	ctx := context.Background()

	// 1. 磁盘图带陈旧 GraphKnownStores=["legacy_store"] 且含 legacy_store/pw 时，InventoryDoctor 在 CheckVaultSecrets=false/true 均须 fail-closed 报 unknown_secret_store。
	legacyRef := mustParseSecretRef(t, "legacy_store/pw")
	pwAuth, _ := inventory.NewAuthPassword(legacyRef)
	gWithSecret, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:       []inventory.Host{mustHostWithAliases(t, "h-doc-sec", "10.33.0.1", 22)},
		Identities:  []inventory.Identity{mustParseIdentity(t, "id-doc-sec", "ops", pwAuth)},
		KnownStores: []string{"legacy_store"},
	})
	if err != nil {
		t.Fatalf("NewGraph(legacy_store): %v", err)
	}
	hSec := newInvHarness(t, nil)
	snap0, err := hSec.store.Load(ctx)
	if err != nil {
		t.Fatalf("store.Load: %v", err)
	}
	if _, err := hSec.store.CommitCAS(ctx, snap0.Revision(), gWithSecret); err != nil {
		t.Fatalf("CommitCAS(legacy_store): %v", err)
	}
	putTestSecret(t, hSec.vault, legacyRef, "legacy-pw")
	svcSec, err := ucinv.NewService(buildConf(hSec))
	if err != nil {
		t.Fatalf("NewService(doc_sec): %v", err)
	}
	for _, checkSecrets := range []bool{false, true} {
		rep, dErr := svcSec.Doctor(ctx, ucinv.DoctorRequest{CheckVaultSecrets: checkSecrets})
		if dErr != nil || rep.Healthy || !hasInvFinding(rep.Findings, ucinv.DoctorSeverityError, "unknown_secret_store") {
			t.Fatalf("空权威源 InventoryDoctor(checkSecrets=%v) 期望 Healthy=false 且报 unknown_secret_store: rep=%+v err=%v", checkSecrets, rep, dErr)
		}
	}

	// 2. 空权威源下无凭据引用的普通图（即便带陈旧 GraphKnownStores）InventoryDoctor 应返回 Healthy=true。
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	gPlain, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:       []inventory.Host{mustHostWithAliases(t, "h-doc-plain", "10.33.0.2", 22)},
		Identities:  []inventory.Identity{mustParseIdentity(t, "id-doc-plain", "ops", agentAuth)},
		KnownStores: []string{"legacy_store"},
	})
	if err != nil {
		t.Fatalf("NewGraph(plain): %v", err)
	}
	hPlain := newInvHarness(t, nil)
	snapP, _ := hPlain.store.Load(ctx)
	if _, err := hPlain.store.CommitCAS(ctx, snapP.Revision(), gPlain); err != nil {
		t.Fatalf("CommitCAS(plain): %v", err)
	}
	svcPlain, err := ucinv.NewService(buildConf(hPlain))
	if err != nil {
		t.Fatalf("NewService(doc_plain): %v", err)
	}
	repPlain, err := svcPlain.Doctor(ctx, ucinv.DoctorRequest{CheckVaultSecrets: true})
	if err != nil || !repPlain.Healthy || hasInvFinding(repPlain.Findings, ucinv.DoctorSeverityError, "unknown_secret_store") {
		t.Fatalf("空权威源普通图 InventoryDoctor 期望 Healthy=true: rep=%+v err=%v", repPlain, err)
	}
}

func assertEmptyAuthoritativeStoreBehavior(t *testing.T, svc *ucinv.Service) {
	t.Helper()
	ctx := context.Background()

	// 1. 无凭据引用的普通 Host / Identity(Agent) / Node 仍可正常写入。
	host := mustHostWithAliases(t, "h-plain", "10.32.0.1", 22)
	if _, err := svc.CreateHost(ctx, ucinv.HostMutationRequest{Host: host}); err != nil {
		t.Fatalf("CreateHost(plain): %v", err)
	}
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	agentID := mustParseIdentity(t, "id-plain", "ops", agentAuth)
	mustCreateIdentity(t, svc, agentID)

	nidPlain, _ := inventory.ParseNodeID("node-plain")
	plainNode, err := inventory.NewNode(inventory.NodeSpec{
		ID: nidPlain, HostRef: host.ID(), IdentityRef: agentID.ID(), Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode(plain): %v", err)
	}
	if _, err := svc.CreateNode(ctx, ucinv.NodeMutationRequest{Node: plainNode}); err != nil {
		t.Fatalf("无凭据引用节点写入应成功，实际=%v", err)
	}

	// 2. 携带未登记凭据仓引用 missing/pw 的节点必须 fail-closed 拒绝。
	missingRef := mustParseSecretRef(t, "missing/pw")
	nidSecret, _ := inventory.ParseNodeID("node-missing-secret")
	secretNode, err := inventory.NewNode(inventory.NodeSpec{
		ID: nidSecret, HostRef: host.ID(), IdentityRef: agentID.ID(),
		PrivilegePasswordRef: algebraic.Some(missingRef), Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode(secret): %v", err)
	}
	if _, err := svc.CreateNode(ctx, ucinv.NodeMutationRequest{Node: secretNode}); !errors.Is(err, inventory.ErrUnknownSecretStore) {
		t.Fatalf("空权威源下写入带 missing/pw 的节点期望 ErrUnknownSecretStore，实际=%v", err)
	}

	// 3. 携带未登记凭据仓引用 missing/pw 的身份同样必须 fail-closed 拒绝。
	pwAuth, _ := inventory.NewAuthPassword(missingRef)
	if _, err := svc.CreateIdentity(ctx, ucinv.IdentityMutationRequest{
		Identity: mustParseIdentity(t, "id-missing-secret", "ops", pwAuth),
	}); !errors.Is(err, inventory.ErrUnknownSecretStore) {
		t.Fatalf("空权威源下写入带 missing/pw 的身份期望 ErrUnknownSecretStore，实际=%v", err)
	}
}

// TestInventory_NewServiceValidatesKnownStoresFailClosed 验证 inventory.NewService 与 credential.NewService
// 共享同一套 KnownStores 存储名校验规则：空串、纯空白及非法段名均 fail-closed 返回 ErrInvalidConfig。
func TestInventory_NewServiceValidatesKnownStoresFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	h := newInvHarness(t, nil)
	for _, bad := range [][]string{{""}, {"   "}, {"bad/store"}, {"bad store"}, {"CON"}} {
		_, err := ucinv.NewService(ucinv.ServiceConfig{
			Env: mustLocalEnv(t, nil), Store: h.store, Gate: h.gate, Vault: h.vault,
			Clock: h.clock, Entropy: h.rng.Fork(), KnownStores: bad,
		})
		if !errors.Is(err, ucinv.ErrInvalidConfig) {
			t.Fatalf("KnownStores=%v 期望 ErrInvalidConfig，实际=%v", bad, err)
		}
	}
}
