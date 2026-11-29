package credential_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/ports"
)

// scopedVaultControl 为单个受管离线库声明精确的 KnownStores，用于验证混合多库场景下
// 非可控存储（external_helper / os_keychain）不依赖 VaultControl.Status 上报。
type scopedVaultControl struct {
	mu          sync.Mutex
	storeName   string
	state       ports.VaultState
	knownStores []string
}

func (c *scopedVaultControl) Init(context.Context, *secret.SecretBox) error {
	return ports.ErrUnsupported
}
func (c *scopedVaultControl) Unlock(context.Context, *secret.SecretBox) error {
	return ports.ErrUnsupported
}
func (c *scopedVaultControl) Lock(context.Context) error {
	c.mu.Lock()
	c.state = ports.VaultStateLocked
	c.mu.Unlock()
	return nil
}
func (c *scopedVaultControl) Status(context.Context) (ports.VaultStatus, error) {
	c.mu.Lock()
	st, stores := c.state, slices.Clone(c.knownStores)
	c.mu.Unlock()
	return ports.NewVaultStatus(ports.VaultStatusSpec{State: st, KnownStores: stores})
}

type staticVaultControlRouter struct {
	stores []string
	ctrls  map[string]ports.VaultControlPort
}

func (r *staticVaultControlRouter) ControlledStores() []string { return slices.Clone(r.stores) }
func (r *staticVaultControlRouter) ControlFor(store string) (ports.VaultControlPort, error) {
	ctrl, ok := r.ctrls[store]
	if !ok {
		return nil, ports.ErrNotFound
	}
	return ctrl, nil
}

func buildMixedStoreGraph(t *testing.T, refs []secret.Ref, graphStores []string) inventory.Graph {
	t.Helper()
	ep, err := netaddr.ParseEndpoint("198.51.100.40:22")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	hid, err := inventory.ParseHostID("h-mixed")
	if err != nil {
		t.Fatalf("ParseHostID: %v", err)
	}
	host, err := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	user, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	idents := make([]inventory.Identity, 0, len(refs))
	for i, ref := range refs {
		iid, err := inventory.ParseIdentityID("id-" + ref.Store() + "-" + ref.Item())
		if err != nil {
			t.Fatalf("ParseIdentityID[%d]: %v", i, err)
		}
		auth, err := inventory.NewAuthPassword(ref)
		if err != nil {
			t.Fatalf("NewAuthPassword[%d]: %v", i, err)
		}
		ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth})
		if err != nil {
			t.Fatalf("NewIdentity[%d]: %v", i, err)
		}
		idents = append(idents, ident)
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:       []inventory.Host{host},
		Identities:  idents,
		KnownStores: graphStores,
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}

func TestNewService_KnownStoresValidationAndNormalization(t *testing.T) {
	defer goleak.VerifyNone(t)
	h := newCredHarness(t, inventory.EmptyGraph(), false)

	invalidCases := []struct {
		name      string
		stores    []string
		wantRefEr bool
	}{
		{name: "empty_entry", stores: []string{"main_vault", ""}},
		{name: "whitespace_only", stores: []string{"   "}},
		{name: "slash_in_store", stores: []string{"bad/store"}, wantRefEr: true},
		{name: "space_in_store", stores: []string{"bad store"}, wantRefEr: true},
		{name: "path_traversal", stores: []string{"../etc"}, wantRefEr: true},
		{name: "leading_dot", stores: []string{".hidden"}, wantRefEr: true},
		{name: "trailing_dot", stores: []string{"vault."}, wantRefEr: true},
		{name: "windows_reserved_device", stores: []string{"CON"}, wantRefEr: true},
	}
	for _, tc := range invalidCases {
		_, err := credential.NewService(credential.ServiceConfig{
			Gate: h.gate, Vault: h.vault, Clock: h.clock, Entropy: h.rng.Fork(),
			KnownStores: tc.stores,
		})
		if !errors.Is(err, credential.ErrInvalidConfig) {
			t.Fatalf("%s: 非法 KnownStores 期望返回 ErrInvalidConfig，实际=%v", tc.name, err)
		}
		if tc.wantRefEr && !errors.Is(err, secret.ErrInvalidRef) {
			t.Fatalf("%s: 非法存储名期望同时包装 secret.ErrInvalidRef，实际=%v", tc.name, err)
		}
	}

	got, err := credential.NormalizeKnownStores([]string{" main_vault ", "os_keychain", "legacy_helper", "main_vault"}, credential.ErrInvalidConfig)
	if err != nil || !slices.Equal(got, []string{"legacy_helper", "main_vault", "os_keychain"}) {
		t.Fatalf("NormalizeKnownStores 归一化结果失配: got=%v err=%v", got, err)
	}
}

func TestDoctor_MixedMultiStoreWithKnownStoresAndUnknownStoreDetection(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rMain := mustRef(t, "main_vault", "pw")
	rHelper := mustRef(t, "legacy_helper", "totp")
	rKeychain := mustRef(t, "os_keychain", "key")
	g := buildMixedStoreGraph(t, []secret.Ref{rMain, rHelper, rKeychain}, []string{"main_vault", "legacy_helper", "os_keychain"})
	h := newCredHarness(t, g, false)
	mustPutSecret(t, h.vault, rMain, "main-pw")
	mustPutSecret(t, h.vault, rHelper, "helper-totp")
	mustPutSecret(t, h.vault, rKeychain, "keychain-key")

	mainCtrl := &scopedVaultControl{storeName: "main_vault", state: ports.VaultStateUnlocked, knownStores: []string{"main_vault"}}
	router := &staticVaultControlRouter{
		stores: []string{"main_vault"},
		ctrls:  map[string]ports.VaultControlPort{"main_vault": mainCtrl},
	}

	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, VaultControlRouter: router,
		Store: h.store, Clock: h.clock, Entropy: h.rng.Fork(),
		KnownStores: []string{"main_vault", "legacy_helper", "os_keychain"},
	})
	if err != nil {
		t.Fatalf("NewService(mixed): %v", err)
	}

	// 1. 混合多库（VaultControlRouter 仅控 main_vault，KnownStores 含 legacy_helper/os_keychain）须 100% 健康且零 unknown_secret_store。
	rep, err := svc.Doctor(ctx, credential.DoctorRequest{})
	if err != nil || !rep.Healthy || len(rep.Findings) != 0 {
		t.Fatalf("混合多库 Doctor 期望 Healthy=true 且 0 findings，实际 rep=%+v err=%v", rep, err)
	}
	if st, ok := rep.StoreStatuses["main_vault"]; !ok || st.State() != ports.VaultStateUnlocked {
		t.Fatalf("StoreStatuses[main_vault] 期望 Unlocked，实际=%+v", rep.StoreStatuses)
	}

	// 2. main_vault 锁定后仅产生 vault_locked 告警，非可控仓仍不误报 unknown_secret_store 且正常探活。
	if err := mainCtrl.Lock(ctx); err != nil {
		t.Fatalf("mainCtrl.Lock: %v", err)
	}
	repLocked, err := svc.Doctor(ctx, credential.DoctorRequest{})
	if err != nil || !repLocked.Healthy ||
		!hasCredFinding(repLocked.Findings, credential.DoctorSeverityWarn, "vault_locked") ||
		hasCredFinding(repLocked.Findings, credential.DoctorSeverityError, "unknown_secret_store") {
		t.Fatalf("锁定态混合多库 Doctor 失配: rep=%+v err=%v", repLocked, err)
	}

	// 3. 引用未登记存储 ghost_store/pw 时仍确定性报告 unknown_secret_store Error 且 Healthy=false。
	assertUnknownStoreDetectedInMixedDoctor(t, ctx, router)
}

func assertUnknownStoreDetectedInMixedDoctor(t *testing.T, ctx context.Context, router ports.VaultControlRouter) {
	t.Helper()
	rMain := mustRef(t, "main_vault", "pw")
	rHelper := mustRef(t, "legacy_helper", "totp")
	rGhost := mustRef(t, "ghost_store", "pw")
	g := buildMixedStoreGraph(t, []secret.Ref{rMain, rHelper, rGhost}, nil)
	h := newCredHarness(t, g, false)
	mustPutSecret(t, h.vault, rMain, "main-pw")
	mustPutSecret(t, h.vault, rHelper, "helper-totp")
	mustPutSecret(t, h.vault, rGhost, "ghost-pw")

	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, VaultControlRouter: router,
		Store: h.store, Clock: h.clock, Entropy: h.rng.Fork(),
		KnownStores: []string{"main_vault", "legacy_helper", "os_keychain"},
	})
	if err != nil {
		t.Fatalf("NewService(ghost): %v", err)
	}
	rep, err := svc.Doctor(ctx, credential.DoctorRequest{})
	if err != nil || rep.Healthy {
		t.Fatalf("未登记存储 ghost_store 必须触发 Healthy=false: rep=%+v err=%v", rep, err)
	}
	var sawGhost bool
	for _, f := range rep.Findings {
		if f.Code == "unknown_secret_store" {
			if f.Subject != rGhost.String() || f.Severity != credential.DoctorSeverityError {
				t.Fatalf("unknown_secret_store 仅允许命中 ghost_store/pw，实际=%+v", f)
			}
			sawGhost = true
		}
	}
	if !sawGhost {
		t.Fatalf("期望命中 ghost_store/pw 的 unknown_secret_store Error，实际 findings=%+v", rep.Findings)
	}
}

func TestRotateSecret_AuthoritativeKnownStoresMixedAndRejectUnknown(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rOld := mustRef(t, "main_vault", "pw")
	rHelperNew := mustRef(t, "legacy_helper", "pw-v2")
	rGhostNew := mustRef(t, "ghost_store", "pw-v3")
	g := buildMixedStoreGraph(t, []secret.Ref{rOld}, []string{"main_vault"})
	h := newCredHarness(t, g, false)
	mustPutSecret(t, h.vault, rOld, "old-secret")

	mainCtrl := &scopedVaultControl{storeName: "main_vault", state: ports.VaultStateUnlocked, knownStores: []string{"main_vault"}}
	router := &staticVaultControlRouter{
		stores: []string{"main_vault"},
		ctrls:  map[string]ports.VaultControlPort{"main_vault": mainCtrl},
	}
	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, VaultControlRouter: router,
		Store: h.store, Clock: h.clock, Entropy: h.rng.Fork(),
		KnownStores: []string{"main_vault", "legacy_helper"},
	})
	if err != nil {
		t.Fatalf("NewService(rotate): %v", err)
	}

	// 1. 跨仓轮换到 KnownStores 已登记的非可控仓 legacy_helper 应成功并回收旧凭据。
	var res credential.SagaResult
	err = secret.WithBytes([]byte("helper-secret-v2"), func(box *secret.SecretBox) error {
		var rErr error
		res, rErr = svc.RotateSecret(ctx, credential.RotateSecretRequest{OldRef: rOld, NewRef: rHelperNew}, box)
		return rErr
	})
	if err != nil || res.StateKind() != fsm.VaultSagaKindCompleted || !res.OldDeleted() {
		t.Fatalf("跨仓轮换至 KnownStores 中的 legacy_helper 应成功: kind=%v oldDel=%v err=%v", res.StateKind(), res.OldDeleted(), err)
	}

	// 2. 轮换到未登记存储 ghost_store 必须失败关闭返回 ErrUnknownSecretStore 并补偿删除新凭据。
	err = secret.WithBytes([]byte("ghost-secret-v3"), func(box *secret.SecretBox) error {
		var rErr error
		res, rErr = svc.RotateSecret(ctx, credential.RotateSecretRequest{OldRef: rHelperNew, NewRef: rGhostNew}, box)
		return rErr
	})
	if !errors.Is(err, inventory.ErrUnknownSecretStore) || !res.Compensated() {
		t.Fatalf("轮换至未登记存储期望 ErrUnknownSecretStore 且已补偿: comp=%v err=%v", res.Compensated(), err)
	}
	assertSecretAbsent(t, h.vault, rGhostNew)
}
