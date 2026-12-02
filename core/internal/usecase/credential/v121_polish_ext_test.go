package credential_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/ports"
)

type rawStatusVaultControl struct {
	status ports.VaultStatus
	err    error
}

func (c *rawStatusVaultControl) Init(context.Context, *secret.SecretBox) error {
	return ports.ErrUnsupported
}
func (c *rawStatusVaultControl) Unlock(context.Context, *secret.SecretBox) error {
	return ports.ErrUnsupported
}
func (c *rawStatusVaultControl) Lock(context.Context) error { return nil }
func (c *rawStatusVaultControl) Status(context.Context) (ports.VaultStatus, error) {
	return c.status, c.err
}

func TestNormalizeKnownStores_NilVsExplicitEmptyAndCollectLiveValidation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// 1. nil 与显式非 nil 空切片 []string{} 必须严格区分。
	gotNil, err := credential.NormalizeKnownStores(nil, credential.ErrInvalidConfig)
	if err != nil || gotNil != nil {
		t.Fatalf("NormalizeKnownStores(nil) 期望 (nil, nil)，实际 got=%#v err=%v", gotNil, err)
	}
	gotEmpty, err := credential.NormalizeKnownStores([]string{}, credential.ErrInvalidConfig)
	if err != nil || gotEmpty == nil || len(gotEmpty) != 0 {
		t.Fatalf("NormalizeKnownStores([]string{}) 期望非 nil 空切片，实际 got=%#v err=%v", gotEmpty, err)
	}

	// 2. CollectLiveVaultKnownStores 对无效零值 VaultStatus 必须失败关闭返回 ErrCorruptData。
	invalidCtrl := &rawStatusVaultControl{}
	if _, err := credential.CollectLiveVaultKnownStores(ctx, invalidCtrl, nil); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("单库零值 VaultStatus 期望 ErrCorruptData，实际=%v", err)
	}
	badRouter := &staticVaultControlRouter{
		stores: []string{"broken_store"},
		ctrls:  map[string]ports.VaultControlPort{"broken_store": invalidCtrl},
	}
	if got, err := credential.CollectLiveVaultKnownStores(ctx, nil, badRouter); !errors.Is(err, ports.ErrCorruptData) || got != nil {
		t.Fatalf("路由零值 VaultStatus 期望 (nil, ErrCorruptData)，实际 got=%v err=%v", got, err)
	}

	// 3. CollectLiveVaultKnownStores 返回值必须排序去重。
	ctrlDefault := &scopedVaultControl{state: ports.VaultStateUnlocked, knownStores: []string{"zeta", "alpha"}}
	ctrlBeta := &scopedVaultControl{state: ports.VaultStateUnlocked, knownStores: []string{"alpha", "beta"}}
	okRouter := &staticVaultControlRouter{
		stores: []string{"beta"},
		ctrls:  map[string]ports.VaultControlPort{"beta": ctrlBeta},
	}
	merged, err := credential.CollectLiveVaultKnownStores(ctx, ctrlDefault, okRouter)
	if err != nil || !slices.Equal(merged, []string{"alpha", "beta", "zeta"}) {
		t.Fatalf("CollectLiveVaultKnownStores 排序去重失配: got=%v err=%v", merged, err)
	}
}

func TestDoctor_EmptyAuthoritativeSourcesAndStatusFailuresFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertEmptyAuthDoctorRejectsLegacyGraph(t, ctx, "empty_router", func(h *credHarness) credential.ServiceConfig {
		return credential.ServiceConfig{
			Gate: h.gate, Vault: h.vault, VaultControlRouter: &staticVaultControlRouter{},
			Store: h.store, Clock: h.clock, Entropy: h.rng.Fork(),
		}
	})
	assertEmptyAuthDoctorRejectsLegacyGraph(t, ctx, "empty_vault_control", func(h *credHarness) credential.ServiceConfig {
		emptyCtrl := &scopedVaultControl{state: ports.VaultStateUnlocked}
		return credential.ServiceConfig{
			Gate: h.gate, Vault: h.vault, VaultControl: emptyCtrl,
			Store: h.store, Clock: h.clock, Entropy: h.rng.Fork(),
		}
	})
	assertEmptyAuthDoctorRejectsLegacyGraph(t, ctx, "explicit_empty_known_stores", func(h *credHarness) credential.ServiceConfig {
		return credential.ServiceConfig{
			Gate: h.gate, Vault: h.vault, KnownStores: []string{},
			Store: h.store, Clock: h.clock, Entropy: h.rng.Fork(),
		}
	})
	assertStatusFailureDoesNotFallbackAndDualDefaultErrorReported(t, ctx)
	assertDirectInspectSpecEmptyExtraSliceFailClosed(t, ctx)
}

func assertEmptyAuthDoctorRejectsLegacyGraph(t *testing.T, ctx context.Context, name string, cfgFn func(*credHarness) credential.ServiceConfig) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		rLegacy := mustRef(t, "legacy_store", "pw")
		gWithRef := buildMixedStoreGraph(t, []secret.Ref{rLegacy}, []string{"legacy_store"})
		h := newCredHarness(t, gWithRef, false)
		mustPutSecret(t, h.vault, rLegacy, "legacy-pw")

		svc, err := credential.NewService(cfgFn(h))
		if err != nil {
			t.Fatalf("NewService(%s): %v", name, err)
		}
		for _, skipProbe := range []bool{true, false} {
			rep, dErr := svc.Doctor(ctx, credential.DoctorRequest{SkipSecretProbe: skipProbe})
			if dErr != nil || rep.Healthy || !hasCredFinding(rep.Findings, credential.DoctorSeverityError, "unknown_secret_store") {
				t.Fatalf("%s(skipProbe=%v) 必须拒绝陈旧 GraphKnownStores 并报 unknown_secret_store: rep=%+v err=%v", name, skipProbe, rep, dErr)
			}
		}

		// 空权威源下无凭据引用的普通图应保持 Healthy=true。
		gPlain := buildMixedStoreGraph(t, nil, []string{"legacy_store"})
		hPlain := newCredHarness(t, gPlain, false)
		svcPlain, err := credential.NewService(cfgFn(hPlain))
		if err != nil {
			t.Fatalf("NewService(%s/plain): %v", name, err)
		}
		repPlain, err := svcPlain.Doctor(ctx, credential.DoctorRequest{})
		if err != nil || !repPlain.Healthy || hasCredFinding(repPlain.Findings, credential.DoctorSeverityError, "unknown_secret_store") {
			t.Fatalf("%s 空权威源普通图期望 Healthy=true: rep=%+v err=%v", name, repPlain, err)
		}
	})
}

func assertStatusFailureDoesNotFallbackAndDualDefaultErrorReported(t *testing.T, ctx context.Context) {
	t.Helper()
	rOther := mustRef(t, "other_store", "pw")
	g := buildMixedStoreGraph(t, []secret.Ref{rOther}, nil)

	// 1. 单库 Status 失败或返回无效零值时，记 vault_status_failed/vault_state_invalid 且绝不回退陈旧 GraphKnownStores。
	for _, tc := range []struct {
		name     string
		ctrl     ports.VaultControlPort
		wantCode string
	}{
		{name: "status_err", ctrl: &rawStatusVaultControl{err: errors.New("status io fail")}, wantCode: "vault_status_failed"},
		{name: "invalid_state", ctrl: &rawStatusVaultControl{}, wantCode: "vault_state_invalid"},
	} {
		vRes := credential.InspectVaultAndSecrets(ctx, credential.VaultSecretCheckSpec{
			VaultControl:     tc.ctrl,
			AllRefs:          g.AllSecretReferences(),
			GraphKnownStores: []string{"stale_graph_store"},
			ProbeSecrets:     false,
		})
		if !hasCredFinding(vRes.Findings, credential.DoctorSeverityError, tc.wantCode) {
			t.Fatalf("%s 期望报告 %s Error: findings=%+v", tc.name, tc.wantCode, vRes.Findings)
		}
		if hasCredFinding(vRes.Findings, credential.DoctorSeverityError, "unknown_secret_store") {
			t.Fatalf("%s 状态查询失败时不得回退陈旧 GraphKnownStores 产生误报 unknown_secret_store: findings=%+v", tc.name, vRes.Findings)
		}
	}

	// 2. 双源并存（VaultControlRouter + 独立 defaultCtrl）时，defaultCtrl.Status 错误或无效态不得被静默吞掉。
	mainCtrl := &scopedVaultControl{storeName: "main_vault", state: ports.VaultStateUnlocked, knownStores: []string{"main_vault"}}
	router := &staticVaultControlRouter{
		stores: []string{"main_vault"},
		ctrls:  map[string]ports.VaultControlPort{"main_vault": mainCtrl},
	}
	for _, tc := range []struct {
		name        string
		defaultCtrl ports.VaultControlPort
		wantCode    string
	}{
		{name: "dual_default_err", defaultCtrl: &rawStatusVaultControl{err: errors.New("default status boom")}, wantCode: "vault_status_failed"},
		{name: "dual_default_invalid", defaultCtrl: &rawStatusVaultControl{}, wantCode: "vault_state_invalid"},
	} {
		vRes := credential.InspectVaultAndSecrets(ctx, credential.VaultSecretCheckSpec{
			VaultControl:       tc.defaultCtrl,
			VaultControlRouter: router,
			ProbeSecrets:       false,
		})
		if !hasCredFinding(vRes.Findings, credential.DoctorSeverityError, tc.wantCode) {
			t.Fatalf("%s 独立 defaultCtrl 异常不得静默吞错，期望 %s: findings=%+v", tc.name, tc.wantCode, vRes.Findings)
		}
	}
}

func assertDirectInspectSpecEmptyExtraSliceFailClosed(t *testing.T, ctx context.Context) {
	t.Helper()
	rLegacy := mustRef(t, "legacy_store", "pw")
	g := buildMixedStoreGraph(t, []secret.Ref{rLegacy}, []string{"legacy_store"})
	vRes := credential.InspectVaultAndSecrets(ctx, credential.VaultSecretCheckSpec{
		AllRefs:          g.AllSecretReferences(),
		GraphKnownStores: []string{"legacy_store"},
		ExtraKnownStores: []string{},
		ProbeSecrets:     false,
	})
	if !hasCredFinding(vRes.Findings, credential.DoctorSeverityError, "unknown_secret_store") {
		t.Fatalf("直接传入非 nil 空 ExtraKnownStores 时必须 fail-closed 报 unknown_secret_store: findings=%+v", vRes.Findings)
	}
}

func TestExecuteVaultSaga_AuthoritativeKnownStoresValidationAndNormalization(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertSagaRejectsGhostStoreAndCompensates(t, ctx)
	assertSagaMixedMultiStoreUpdatesAuthoritativeKnownStores(t, ctx)
	assertSagaPreservesCustomMaxJumpDepthWhenNormalizingStores(t, ctx)
	assertSagaAndRotateExplicitEmptyKnownStoresFailClosed(t, ctx)
}

func assertSagaRejectsGhostStoreAndCompensates(t *testing.T, ctx context.Context) {
	t.Helper()
	mainCtrl := &scopedVaultControl{storeName: "main_vault", state: ports.VaultStateUnlocked, knownStores: []string{"main_vault"}}
	router := &staticVaultControlRouter{
		stores: []string{"main_vault"},
		ctrls:  map[string]ports.VaultControlPort{"main_vault": mainCtrl},
	}

	// 1. EmptyGraph + MutateGraph 未传 KnownStores 时写入 ghost_store/pw 必须拒绝并补偿删除。
	h := newCredHarness(t, inventory.EmptyGraph(), false)
	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, VaultControlRouter: router,
		Store: h.store, Clock: h.clock, Entropy: h.rng.Fork(),
		KnownStores: []string{"main_vault", "legacy_helper"},
	})
	if err != nil {
		t.Fatalf("NewService(ghost_saga): %v", err)
	}
	rGhost := mustRef(t, "ghost_store", "pw-1")
	res, err := svc.ExecuteVaultSagaFromBytes(ctx, credential.VaultSagaRequest{
		NewRef: rGhost,
		MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
			return addPasswordIdentityToGraph(t, snap.Graph(), "id-ghost", newRef, nil)
		},
	}, []byte("ghost-secret"))
	if !errors.Is(err, credential.ErrSagaRolledBack) || !errors.Is(err, inventory.ErrUnknownSecretStore) || !res.Compensated() {
		t.Fatalf("ExecuteVaultSaga 写入 ghost_store 期望 ErrUnknownSecretStore 且补偿: comp=%v err=%v", res.Compensated(), err)
	}
	assertSecretAbsent(t, h.vault, rGhost)

	// 2. VaultControl 返回无效零值状态时 ExecuteVaultSaga 必须失败关闭并补偿删除新凭据。
	hBad := newCredHarness(t, inventory.EmptyGraph(), false)
	svcBad, err := credential.NewService(credential.ServiceConfig{
		Gate: hBad.gate, Vault: hBad.vault, VaultControl: &rawStatusVaultControl{},
		Store: hBad.store, Clock: hBad.clock, Entropy: hBad.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService(bad_ctrl_saga): %v", err)
	}
	rBad := mustRef(t, "main_vault", "pw-bad-ctrl")
	resBad, err := svcBad.ExecuteVaultSagaFromBytes(ctx, credential.VaultSagaRequest{
		NewRef: rBad,
		MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
			return addPasswordIdentityToGraph(t, snap.Graph(), "id-main", newRef, nil)
		},
	}, []byte("secret-bad-ctrl"))
	if !errors.Is(err, credential.ErrSagaRolledBack) || !errors.Is(err, ports.ErrCorruptData) || !resBad.Compensated() {
		t.Fatalf("无效 VaultStatus 下 ExecuteVaultSaga 期望 ErrCorruptData 且补偿: comp=%v err=%v", resBad.Compensated(), err)
	}
	assertSecretAbsent(t, hBad.vault, rBad)
}

func assertSagaMixedMultiStoreUpdatesAuthoritativeKnownStores(t *testing.T, ctx context.Context) {
	t.Helper()
	rMain := mustRef(t, "main_vault", "pw-main")
	g0 := buildMixedStoreGraph(t, []secret.Ref{rMain}, []string{"main_vault"})
	h := newCredHarness(t, g0, false)
	mustPutSecret(t, h.vault, rMain, "main-secret")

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
		t.Fatalf("NewService(mixed_saga): %v", err)
	}

	// (a) CLI 风格 MutateGraph（透传 snap.Graph().KnownStores()）写入非受控仓 legacy_helper/item1 须成功且落盘权威集合。
	rHelper1 := mustRef(t, "legacy_helper", "item-1")
	res1, err := svc.ExecuteVaultSagaFromBytes(ctx, credential.VaultSagaRequest{
		NewRef: rHelper1,
		MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
			return addPasswordIdentityToGraph(t, snap.Graph(), "id-helper-1", newRef, snap.Graph().KnownStores())
		},
	}, []byte("helper-secret-1"))
	if err != nil || res1.StateKind() != fsm.VaultSagaKindCompleted {
		t.Fatalf("混合多库 CLI 风格 ExecuteVaultSaga 期望成功: kind=%v err=%v", res1.StateKind(), err)
	}
	snap1, err := h.store.Load(ctx)
	if err != nil || !slices.Equal(snap1.Graph().KnownStores(), []string{"legacy_helper", "main_vault"}) {
		t.Fatalf("落盘图 KnownStores 期望更新为权威集合 [legacy_helper main_vault]，实际=%v err=%v", snap1.Graph().KnownStores(), err)
	}

	// (b) MutateGraph 省略 KnownStores（nil）时仍须自动补齐落盘为权威集合，严禁抹空。
	rHelper2 := mustRef(t, "legacy_helper", "item-2")
	res2, err := svc.ExecuteVaultSagaFromBytes(ctx, credential.VaultSagaRequest{
		NewRef: rHelper2,
		MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
			return addPasswordIdentityToGraph(t, snap.Graph(), "id-helper-2", newRef, nil)
		},
	}, []byte("helper-secret-2"))
	if err != nil || res2.StateKind() != fsm.VaultSagaKindCompleted {
		t.Fatalf("省略 KnownStores 的 ExecuteVaultSaga 期望成功: kind=%v err=%v", res2.StateKind(), err)
	}
	snap2, err := h.store.Load(ctx)
	if err != nil || !slices.Equal(snap2.Graph().KnownStores(), []string{"legacy_helper", "main_vault"}) {
		t.Fatalf("省略 KnownStores 提交后落盘图不得抹空白名单，实际=%v err=%v", snap2.Graph().KnownStores(), err)
	}
}

func assertSagaPreservesCustomMaxJumpDepthWhenNormalizingStores(t *testing.T, ctx context.Context) {
	t.Helper()
	h := newCredHarness(t, inventory.EmptyGraph(), false)
	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, KnownStores: []string{"main_vault"},
		Store: h.store, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService(deep_dag): %v", err)
	}
	rMain := mustRef(t, "main_vault", "deep-pw")
	res, err := svc.ExecuteVaultSagaFromBytes(ctx, credential.VaultSagaRequest{
		NewRef: rMain,
		MutateGraph: func(_ context.Context, _ ports.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
			return buildDeepChainGraph(t, 18, newRef), nil
		},
	}, []byte("deep-secret"))
	if err != nil || res.StateKind() != fsm.VaultSagaKindCompleted {
		t.Fatalf("自定义 MaxJumpDepth>16 资产图经权威 KnownStores 重建期望成功: kind=%v err=%v", res.StateKind(), err)
	}
	snap, err := h.store.Load(ctx)
	if err != nil || !slices.Equal(snap.Graph().KnownStores(), []string{"main_vault"}) || len(snap.Graph().Nodes()) != 19 {
		t.Fatalf("深跳板图落盘失配: stores=%v nodes=%d err=%v", snap.Graph().KnownStores(), len(snap.Graph().Nodes()), err)
	}
}

func assertSagaAndRotateExplicitEmptyKnownStoresFailClosed(t *testing.T, ctx context.Context) {
	t.Helper()
	rOld := mustRef(t, "main_vault", "old-pw")
	g0 := buildMixedStoreGraph(t, []secret.Ref{rOld}, []string{"main_vault"})
	h := newCredHarness(t, g0, false)
	mustPutSecret(t, h.vault, rOld, "old-pw-val")

	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, KnownStores: []string{},
		Store: h.store, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService(empty_known): %v", err)
	}

	// 1. 显式 KnownStores: []string{} 下 RotateSecret 必须 fail-closed 拒绝并补偿删除新凭据。
	rRotNew := mustRef(t, "main_vault", "rot-new")
	var rotRes credential.SagaResult
	err = secret.WithBytes([]byte("rot-new-val"), func(box *secret.SecretBox) error {
		var rErr error
		rotRes, rErr = svc.RotateSecret(ctx, credential.RotateSecretRequest{OldRef: rOld, NewRef: rRotNew}, box)
		return rErr
	})
	if !errors.Is(err, inventory.ErrUnknownSecretStore) || !rotRes.Compensated() {
		t.Fatalf("显式空 KnownStores 下 RotateSecret 期望 ErrUnknownSecretStore 且补偿: comp=%v err=%v", rotRes.Compensated(), err)
	}
	assertSecretAbsent(t, h.vault, rRotNew)

	// 2. 显式 KnownStores: []string{} 下 ExecuteVaultSaga 写入含凭据图必须拒绝并补偿删除新凭据。
	rSagaNew := mustRef(t, "main_vault", "saga-new")
	sagaRes, err := svc.ExecuteVaultSagaFromBytes(ctx, credential.VaultSagaRequest{
		NewRef: rSagaNew,
		MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
			return addPasswordIdentityToGraph(t, snap.Graph(), "id-empty-fail", newRef, nil)
		},
	}, []byte("saga-new-val"))
	if !errors.Is(err, inventory.ErrUnknownSecretStore) || !sagaRes.Compensated() {
		t.Fatalf("显式空 KnownStores 下 ExecuteVaultSaga 期望 ErrUnknownSecretStore 且补偿: comp=%v err=%v", sagaRes.Compensated(), err)
	}
	assertSecretAbsent(t, h.vault, rSagaNew)
}

func addPasswordIdentityToGraph(t *testing.T, base inventory.Graph, identID string, ref secret.Ref, knownStores []string) (inventory.Graph, error) {
	t.Helper()
	user, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	iid, err := inventory.ParseIdentityID(identID)
	if err != nil {
		t.Fatalf("ParseIdentityID: %v", err)
	}
	auth, err := inventory.NewAuthPassword(ref)
	if err != nil {
		t.Fatalf("NewAuthPassword: %v", err)
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	nodes := base.Nodes()
	profiles := base.Profiles()
	return inventory.NewGraph(inventory.GraphSpec{
		Hosts:           base.Hosts(),
		Identities:      append(base.Identities(), ident),
		Profiles:        profiles,
		DefaultIdentity: base.DefaultIdentity(),
		Nodes:           nodes,
		KnownStores:     knownStores,
		MaxJumpDepth:    max(inventory.DefaultMaxJumpDepth, len(nodes)+len(profiles)),
	})
}

func buildDeepChainGraph(t *testing.T, depth int, ref secret.Ref) inventory.Graph {
	t.Helper()
	ep, _ := netaddr.ParseEndpoint("198.51.100.88:22")
	hid, _ := inventory.ParseHostID("h-deep")
	host, err := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	user, _ := option.ParseUsername("ops")
	iid, _ := inventory.ParseIdentityID("id-deep")
	auth, _ := inventory.NewAuthPassword(ref)
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	nodes := make([]inventory.Node, 0, depth+1)
	for i := range depth + 1 {
		nid, _ := inventory.ParseNodeID(fmt.Sprintf("n-deep-%02d", i))
		var proxy option.ProxyRoute
		if i > 0 {
			var pErr error
			proxy, pErr = option.ParseProxyJump(fmt.Sprintf("n-deep-%02d", i-1))
			if pErr != nil {
				t.Fatalf("ParseProxyJump(%d): %v", i, pErr)
			}
		}
		n, nErr := inventory.NewNode(inventory.NodeSpec{
			ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Proxy: proxy, Origin: inventory.NewOriginManaged(),
		})
		if nErr != nil {
			t.Fatalf("NewNode(%d): %v", i, nErr)
		}
		nodes = append(nodes, n)
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident}, Nodes: nodes, MaxJumpDepth: depth + 2,
	})
	if err != nil {
		t.Fatalf("NewGraph(deep): %v", err)
	}
	return g
}
