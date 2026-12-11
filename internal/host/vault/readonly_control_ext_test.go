package vault_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/vault"
	"github.com/wentf9/xops-cli/internal/host/vault/keychain"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/host/vault/wincred"
	"go.uber.org/goleak"
)

var (
	_ ports.SecretVault        = (*vault.ReadOnlyVault)(nil)
	_ ports.VaultControlRouter = (*vault.ControlRouter)(nil)
)

func TestTCKVaultControlRouter_ControlRouter(t *testing.T) {
	defer goleak.VerifyNone(t)
	tck.RunVaultControlRouterSuite(t, tck.VaultControlRouterFixture{
		NewRouter: func(t *testing.T) ports.VaultControlRouter {
			vBeta := newUnlockedOffline(t, "beta")
			vAlpha := newUnlockedOffline(t, "alpha")
			cr, err := vault.NewControlRouter(vault.ControlRouterSpec{
				Controls: map[string]ports.VaultControlPort{
					"beta":  vBeta,
					"alpha": vAlpha,
				},
			})
			if err != nil {
				t.Fatalf("NewControlRouter 失败: %v", err)
			}
			return cr
		},
		ExpectedStores: []string{"beta", "alpha"},
		MissingStore:   "unregistered-store",
	})
}

func TestControlRouter_ValidationIsolationAndZeroValue(t *testing.T) {
	defer goleak.VerifyNone(t)
	vA := newUnlockedOffline(t, "alpha")
	vB := newUnlockedOffline(t, "beta")

	if _, err := vault.NewControlRouter(vault.ControlRouterSpec{}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("空 Controls = %v, 期望 ErrInvalidArgument", err)
	}
	if _, err := vault.NewControlRouter(vault.ControlRouterSpec{Controls: map[string]ports.VaultControlPort{"": vA}}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("空 store 名 = %v, 期望 ErrInvalidArgument", err)
	}
	if _, err := vault.NewControlRouter(vault.ControlRouterSpec{Controls: map[string]ports.VaultControlPort{"bad store": vA}}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("含空格 store 名 = %v, 期望 ErrInvalidArgument", err)
	}
	if _, err := vault.NewControlRouter(vault.ControlRouterSpec{Controls: map[string]ports.VaultControlPort{"alpha": nil}}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("nil 控制器 = %v, 期望 ErrInvalidArgument", err)
	}

	input := map[string]ports.VaultControlPort{"beta": vB, "alpha": vA}
	cr, err := vault.NewControlRouter(vault.ControlRouterSpec{Controls: input})
	if err != nil {
		t.Fatalf("NewControlRouter: %v", err)
	}
	delete(input, "alpha")
	if !slices.Equal(cr.ControlledStores(), []string{"alpha", "beta"}) {
		t.Fatalf("ControlledStores = %v, 期望 [alpha beta]", cr.ControlledStores())
	}
	if ctrl, err := cr.ControlFor("alpha"); err != nil || ctrl != vA {
		t.Fatalf("ControlFor(alpha) = (%v, %v)", ctrl, err)
	}
	if _, err := cr.ControlFor("missing"); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("ControlFor(missing) = %v, 期望 ErrNotFound", err)
	}
	if _, err := cr.ControlFor("has space"); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("ControlFor(has space) = %v, 期望 ErrInvalidArgument", err)
	}

	var zero vault.ControlRouter
	if zero.ControlledStores() != nil {
		t.Fatalf("零值 ControlledStores 应为 nil")
	}
	if _, err := zero.ControlFor("alpha"); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 ControlFor = %v, 期望 ErrInvalidArgument", err)
	}
}

func TestReadOnlyVault_AllBackendsAndRouterClose(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	if _, err := vault.NewReadOnlyVault(nil); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("NewReadOnlyVault(nil) = %v, 期望 ErrInvalidArgument", err)
	}
	var zeroRO vault.ReadOnlyVault
	refOff := tck.MustRef(t, "off-ro", "k1")
	if err := zeroRO.WithSecret(ctx, refOff, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 ReadOnlyVault.WithSecret = %v, 期望 ErrInvalidArgument", err)
	}
	if _, err := vault.NewReadOnlyVault(&zeroRO); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("NewReadOnlyVault(zeroRO) = %v, 期望 ErrInvalidArgument", err)
	}

	offRO := newUnlockedOffline(t, "off-ro")
	if err := secret.WithBytes([]byte("ro-secret"), func(box *secret.SecretBox) error {
		return offRO.PutAndVerify(ctx, refOff, box)
	}); err != nil {
		t.Fatalf("预写入失败: %v", err)
	}
	wrapped, err := vault.NewReadOnlyVault(offRO)
	if err != nil {
		t.Fatalf("NewReadOnlyVault: %v", err)
	}
	wrappedAgain, err := vault.NewReadOnlyVault(wrapped)
	if err != nil || wrappedAgain != wrapped {
		t.Fatalf("NewReadOnlyVault 幂等性失败: (%v, %v)", wrappedAgain, err)
	}
	assertReadOnlyBlocksWritesAllowsReads(t, wrapped, refOff, "ro-secret")

	assertNonOfflineReadOnlyBackends(t)

	assertRouterReadOnlyAndCloseUnwrap(t, offRO, refOff)
}

func assertNonOfflineReadOnlyBackends(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for name, b := range map[string]ports.SecretVault{
		"wincred":  wincred.NewStore(),
		"keychain": keychain.NewStore(),
	} {
		roB, err := vault.NewReadOnlyVault(b)
		if err != nil {
			t.Fatalf("NewReadOnlyVault(%s): %v", name, err)
		}
		ref := tck.MustRef(t, name, "item1")
		if err := roB.Delete(ctx, ref); !errors.Is(err, ports.ErrPermissionDenied) {
			t.Fatalf("%s 只读 Delete = %v, 期望 ErrPermissionDenied", name, err)
		}
		if err := secret.WithBytes([]byte("x"), func(box *secret.SecretBox) error {
			if pErr := roB.PutAndVerify(ctx, ref, box); !errors.Is(pErr, ports.ErrPermissionDenied) {
				t.Fatalf("%s 只读 PutAndVerify = %v, 期望 ErrPermissionDenied", name, pErr)
			}
			return nil
		}); err != nil {
			t.Fatalf("WithBytes: %v", err)
		}
	}
}

func assertReadOnlyBlocksWritesAllowsReads(t *testing.T, v ports.SecretVault, ref secret.Ref, want string) {
	t.Helper()
	ctx := context.Background()
	if err := secret.WithBytes([]byte(want), func(wantBox *secret.SecretBox) error {
		return v.WithSecret(ctx, ref, func(got *secret.SecretBox) error {
			if !got.Equal(wantBox) {
				t.Fatal("只读 WithSecret 内容不匹配")
			}
			return nil
		})
	}); err != nil {
		t.Fatalf("只读 WithSecret 失败: %v", err)
	}
	if err := v.Delete(ctx, ref); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("只读 Delete = %v, 期望 ErrPermissionDenied", err)
	}
	if err := secret.WithBytes([]byte("new-val"), func(box *secret.SecretBox) error {
		if pErr := v.PutAndVerify(ctx, ref, box); !errors.Is(pErr, ports.ErrPermissionDenied) {
			t.Fatalf("只读 PutAndVerify = %v, 期望 ErrPermissionDenied", pErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithBytes: %v", err)
	}
}

func assertRouterReadOnlyAndCloseUnwrap(t *testing.T, offRO *offline.Vault, refOff secret.Ref) {
	t.Helper()
	ctx := context.Background()
	offRW := newUnlockedOffline(t, "off-rw")
	refRW := tck.MustRef(t, "off-rw", "k1")

	rPartial, err := vault.NewRouterVault(vault.RouterSpec{
		Stores: map[string]vault.RouterStoreEntry{
			"off-ro": {Vault: offRO, ReadOnly: true},
			"off-rw": {Vault: offRW},
		},
	})
	if err != nil {
		t.Fatalf("NewRouterVault(partial RO): %v", err)
	}
	assertReadOnlyBlocksWritesAllowsReads(t, rPartial, refOff, "ro-secret")
	if err := secret.WithBytes([]byte("rw-secret"), func(box *secret.SecretBox) error {
		return rPartial.PutAndVerify(ctx, refRW, box)
	}); err != nil {
		t.Fatalf("可写 store PutAndVerify 失败: %v", err)
	}

	rAllRO, err := vault.NewRouterVault(vault.RouterSpec{
		Stores: map[string]vault.RouterStoreEntry{
			"off-ro": {Vault: offRO},
			"off-rw": {Vault: offRW},
		},
		Default:  &vault.DefaultStoreDirect{Vault: offRW},
		ReadOnly: true,
	})
	if err != nil {
		t.Fatalf("NewRouterVault(all RO): %v", err)
	}
	assertReadOnlyBlocksWritesAllowsReads(t, rAllRO, refRW, "rw-secret")
	refFallback := tck.MustRef(t, "unlisted", "k1")
	if err := rAllRO.Delete(ctx, refFallback); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("全局只读 DefaultStore Delete = %v, 期望 ErrPermissionDenied", err)
	}
	if err := rAllRO.Close(); err != nil {
		t.Fatalf("RouterVault.Close 失败: %v", err)
	}
	if st, err := offRO.Status(ctx); err != nil || st.State() != ports.VaultStateLocked {
		t.Fatalf("Close 后被 ReadOnlyVault 包装的 offRO 须锁定: st=%+v err=%v", st, err)
	}
	if st, err := offRW.Status(ctx); err != nil || st.State() != ports.VaultStateLocked {
		t.Fatalf("Close 后被 ReadOnlyVault 包装的 offRW 须锁定: st=%+v err=%v", st, err)
	}
}

func TestRouterVault_DefaultStoreReadOnlyDefenseAndMutualExclusion(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	refFallback := tck.MustRef(t, "unlisted", "k1")

	roHelper := newWritableMemVault()
	if _, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:  map[string]vault.RouterStoreEntry{"ro": {Vault: roHelper}},
		Default: &vault.DefaultStoreByName{Name: "missing"},
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("未知 DefaultStoreByName = %v, 期望 ErrInvalidArgument", err)
	}
	if _, err := vault.NewRouterVault(vault.RouterSpec{
		Default: &vault.DefaultStoreByName{Name: "only-name-no-stores"},
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("空 Stores 搭配 DefaultStoreByName = %v, 期望 ErrInvalidArgument", err)
	}

	assertDefaultStoreInheritsReadOnly(t, ctx, refFallback)
	assertReadOnlyDefaultFlag(t, ctx, refFallback)
}

func assertDefaultStoreInheritsReadOnly(t *testing.T, ctx context.Context, refFallback secret.Ref) {
	t.Helper()
	memByName := newWritableMemVault()
	seedMemVault(t, memByName, refFallback, "seed-by-name")
	rByName, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:  map[string]vault.RouterStoreEntry{"kc": {Vault: memByName, ReadOnly: true}},
		Default: &vault.DefaultStoreByName{Name: "kc"},
	})
	if err != nil {
		t.Fatalf("NewRouterVault(DefaultStoreByName): %v", err)
	}
	assertReadOnlyBlocksWritesAllowsReads(t, rByName, refFallback, "seed-by-name")

	memByPtr := newWritableMemVault()
	seedMemVault(t, memByPtr, refFallback, "seed-by-ptr")
	rByPtr, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:  map[string]vault.RouterStoreEntry{"kc": {Vault: memByPtr, ReadOnly: true}},
		Default: &vault.DefaultStoreDirect{Vault: memByPtr},
	})
	if err != nil {
		t.Fatalf("NewRouterVault(DefaultStoreDirect same ptr): %v", err)
	}
	assertReadOnlyBlocksWritesAllowsReads(t, rByPtr, refFallback, "seed-by-ptr")

	memWrapped := newWritableMemVault()
	seedMemVault(t, memWrapped, refFallback, "seed-unwrapped")
	wrappedRO, err := vault.NewReadOnlyVault(memWrapped)
	if err != nil {
		t.Fatalf("NewReadOnlyVault: %v", err)
	}
	rMixed, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:  map[string]vault.RouterStoreEntry{"kc": {Vault: wrappedRO, ReadOnly: true}},
		Default: &vault.DefaultStoreDirect{Vault: memWrapped},
	})
	if err != nil {
		t.Fatalf("NewRouterVault(mixed wrapped): %v", err)
	}
	assertReadOnlyBlocksWritesAllowsReads(t, rMixed, refFallback, "seed-unwrapped")
}

func assertReadOnlyDefaultFlag(t *testing.T, ctx context.Context, refFallback secret.Ref) {
	t.Helper()
	memRW := newWritableMemVault()
	seedMemVault(t, memRW, refFallback, "seed-ro-def")
	rDefRO, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:          map[string]vault.RouterStoreEntry{"rw": {Vault: memRW}},
		Default:         &vault.DefaultStoreDirect{Vault: memRW},
		ReadOnlyDefault: true,
	})
	if err != nil {
		t.Fatalf("NewRouterVault(ReadOnlyDefault): %v", err)
	}
	assertReadOnlyBlocksWritesAllowsReads(t, rDefRO, refFallback, "seed-ro-def")
	refNamed := tck.MustRef(t, "rw", "k2")
	if err := secret.WithBytes([]byte("named-ok"), func(box *secret.SecretBox) error {
		return rDefRO.PutAndVerify(ctx, refNamed, box)
	}); err != nil {
		t.Fatalf("ReadOnlyDefault 不应阻断未标只读的具名 store: %v", err)
	}

	rNameDefRO, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:          map[string]vault.RouterStoreEntry{"rw": {Vault: memRW}},
		Default:         &vault.DefaultStoreByName{Name: "rw"},
		ReadOnlyDefault: true,
	})
	if err != nil {
		t.Fatalf("NewRouterVault(DefaultStoreName+ReadOnlyDefault): %v", err)
	}
	assertReadOnlyBlocksWritesAllowsReads(t, rNameDefRO, refFallback, "seed-ro-def")
	if err := rNameDefRO.Delete(ctx, refNamed); err != nil {
		t.Fatalf("具名 rw store Delete 不应受 ReadOnlyDefault 阻断: %v", err)
	}
}

func TestDisabledVault_FailClosedSemantics(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	v := vault.NewDisabledVault()
	validRef := tck.MustRef(t, "none-store", "item1")
	var zeroRef secret.Ref
	var nilCtx context.Context
	noop := func(*secret.SecretBox) error { return nil }

	cases := []struct {
		name string
		err  error
		want error
	}{
		{"with_nil_ctx", v.WithSecret(nilCtx, validRef, noop), ports.ErrNilContext},
		{"with_nil_fn", v.WithSecret(ctx, validRef, nil), ports.ErrNilCallback},
		{"with_canceled", v.WithSecret(canceledCtx, validRef, noop), context.Canceled},
		{"with_zero_ref", v.WithSecret(ctx, zeroRef, noop), ports.ErrInvalidArgument},
		{"with_valid", v.WithSecret(ctx, validRef, noop), ports.ErrUnsupported},
		{"del_nil_ctx", v.Delete(nilCtx, validRef), ports.ErrNilContext},
		{"del_canceled", v.Delete(canceledCtx, validRef), context.Canceled},
		{"del_zero_ref", v.Delete(ctx, zeroRef), ports.ErrInvalidArgument},
		{"del_valid", v.Delete(ctx, validRef), ports.ErrUnsupported},
	}
	for _, tc := range cases {
		if !errors.Is(tc.err, tc.want) {
			t.Fatalf("%s = %v, 期望 %v", tc.name, tc.err, tc.want)
		}
	}
	assertDisabledVaultPutAndVerify(t, ctx, canceledCtx, v, validRef, zeroRef)
}

func assertDisabledVaultPutAndVerify(
	t *testing.T,
	ctx, canceledCtx context.Context,
	v ports.SecretVault,
	validRef, zeroRef secret.Ref,
) {
	t.Helper()
	var nilCtx context.Context
	if err := secret.WithBytes([]byte("val"), func(box *secret.SecretBox) error {
		cases := []struct {
			name string
			err  error
			want error
		}{
			{"put_nil_ctx", v.PutAndVerify(nilCtx, validRef, box), ports.ErrNilContext},
			{"put_canceled", v.PutAndVerify(canceledCtx, validRef, box), context.Canceled},
			{"put_zero_ref", v.PutAndVerify(ctx, zeroRef, box), ports.ErrInvalidArgument},
			{"put_nil_box", v.PutAndVerify(ctx, validRef, nil), ports.ErrInvalidArgument},
			{"put_valid", v.PutAndVerify(ctx, validRef, box), ports.ErrUnsupported},
		}
		for _, tc := range cases {
			if !errors.Is(tc.err, tc.want) {
				t.Fatalf("%s = %v, 期望 %v", tc.name, tc.err, tc.want)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("WithBytes: %v", err)
	}
}

type writableMemVault struct {
	items map[string]string
}

func newWritableMemVault() *writableMemVault {
	return &writableMemVault{items: make(map[string]string)}
}

func seedMemVault(t *testing.T, v *writableMemVault, ref secret.Ref, val string) {
	t.Helper()
	v.items[ref.Item()] = val
}

//xops:syncclosure
//xops:borrowed
func (m *writableMemVault) WithSecret(_ context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	val, ok := m.items[ref.Item()]
	if !ok {
		return ports.ErrSecretNotFound
	}
	return secret.WithBytes([]byte(val), func(box *secret.SecretBox) error { return fn(box) })
}

func (m *writableMemVault) PutAndVerify(_ context.Context, ref secret.Ref, _ *secret.SecretBox) error {
	m.items[ref.Item()] = "overwritten"
	return nil
}

func (m *writableMemVault) Delete(_ context.Context, ref secret.Ref) error {
	delete(m.items, ref.Item())
	return nil
}
