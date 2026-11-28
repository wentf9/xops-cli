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

// 编译期接口契约断言。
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

	// 构造失败关闭：空 map、非法 store 名、nil 控制器。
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
	// 修改调用方 map 不得影响路由器。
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

	// 1. 构造与零值边界校验。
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

	// 2. offline 后端包装为只读：可读取、阻断 PutAndVerify/Delete，且支持幂等二次包装。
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

	// 3. 覆盖非 offline 后端（wincred / keychain 占位后端同样被 ReadOnlyVault 无条件拦截写删）。
	assertNonOfflineReadOnlyBackends(t)

	// 4. RouterSpec.ReadOnlyStores、RouterSpec.ReadOnly 与 RouterVault.Close 解包锁定底层 offline.Vault。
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

	// ReadOnlyStores 含未声明存储名必须失败关闭。
	if _, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:         map[string]ports.SecretVault{"off-rw": offRW},
		ReadOnlyStores: map[string]bool{"ghost": true},
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("未知 ReadOnlyStores 键 = %v, 期望 ErrInvalidArgument", err)
	}

	// 按存储粒度控制只读。
	rPartial, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:         map[string]ports.SecretVault{"off-ro": offRO, "off-rw": offRW},
		ReadOnlyStores: map[string]bool{"off-ro": true},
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

	// 全局 RouterSpec.ReadOnly=true 阻断全部 store 与 DefaultStore 写删，且 Close() 穿透只读装饰器锁定底层 offline.Vault。
	rAllRO, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:       map[string]ports.SecretVault{"off-ro": offRO, "off-rw": offRW},
		DefaultStore: offRW,
		ReadOnly:     true,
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

// TestRouterVault_DefaultStoreReadOnlyDefenseAndMutualExclusion 验证默认后端只读纵深防线：
//   - DefaultStoreName 直接复用已完成 ReadOnlyStores 包装的实例（阻断默认回退绕过单库 read_only）；
//   - 未知 DefaultStoreName 及 DefaultStoreName 与 DefaultStore 共存均严格返回 ports.ErrInvalidArgument；
//   - 历史 DefaultStore 若与任一 ReadOnlyStores 指向同一后端实例，自动补包 ReadOnlyVault；
//   - ReadOnlyDefault=true 显式强制默认回退后端只读，且不影响非只读具名存储写删。
func TestRouterVault_DefaultStoreReadOnlyDefenseAndMutualExclusion(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	refFallback := tck.MustRef(t, "unlisted", "k1")

	// 1. 互斥与未知名称 fail-closed 边界。
	roHelper := newWritableMemVault()
	if _, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:           map[string]ports.SecretVault{"ro": roHelper},
		DefaultStoreName: "ro",
		DefaultStore:     roHelper,
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("DefaultStoreName 与 DefaultStore 互斥 = %v, 期望 ErrInvalidArgument", err)
	}
	if _, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:           map[string]ports.SecretVault{"ro": roHelper},
		DefaultStoreName: "missing",
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("未知 DefaultStoreName = %v, 期望 ErrInvalidArgument", err)
	}
	if _, err := vault.NewRouterVault(vault.RouterSpec{
		DefaultStoreName: "only-name-no-stores",
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("空 Stores 搭配 DefaultStoreName = %v, 期望 ErrInvalidArgument", err)
	}

	// 2. DefaultStoreName 自动继承 ReadOnlyStores 包装（使用无内建只读态的普通可写后端验证）。
	assertDefaultStoreInheritsReadOnly(t, ctx, refFallback)
	// 3. ReadOnlyDefault=true 显式标记默认回退只读（具名存储仍可写）。
	assertReadOnlyDefaultFlag(t, ctx, refFallback)
}

func assertDefaultStoreInheritsReadOnly(t *testing.T, ctx context.Context, refFallback secret.Ref) {
	t.Helper()
	// 2a. 通过 DefaultStoreName 继承 ReadOnlyStores[k]=true。
	memByName := newWritableMemVault()
	seedMemVault(t, memByName, refFallback, "seed-by-name")
	rByName, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:           map[string]ports.SecretVault{"kc": memByName},
		DefaultStoreName: "kc",
		ReadOnlyStores:   map[string]bool{"kc": true},
	})
	if err != nil {
		t.Fatalf("NewRouterVault(DefaultStoreName): %v", err)
	}
	assertReadOnlyBlocksWritesAllowsReads(t, rByName, refFallback, "seed-by-name")

	// 2b. 历史 DefaultStore 指向与 ReadOnlyStores 同实例指针时，纵深防御自动补包 ReadOnlyVault。
	memByPtr := newWritableMemVault()
	seedMemVault(t, memByPtr, refFallback, "seed-by-ptr")
	rByPtr, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:         map[string]ports.SecretVault{"kc": memByPtr},
		DefaultStore:   memByPtr,
		ReadOnlyStores: map[string]bool{"kc": true},
	})
	if err != nil {
		t.Fatalf("NewRouterVault(DefaultStore same ptr): %v", err)
	}
	assertReadOnlyBlocksWritesAllowsReads(t, rByPtr, refFallback, "seed-by-ptr")

	// 2c. 同实例已被手动包装于 Stores 中而 DefaultStore 传裸指针，unwrapVaultBackend 仍可识别并补包。
	memWrapped := newWritableMemVault()
	seedMemVault(t, memWrapped, refFallback, "seed-unwrapped")
	wrappedRO, err := vault.NewReadOnlyVault(memWrapped)
	if err != nil {
		t.Fatalf("NewReadOnlyVault: %v", err)
	}
	rMixed, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:         map[string]ports.SecretVault{"kc": wrappedRO},
		DefaultStore:   memWrapped,
		ReadOnlyStores: map[string]bool{"kc": true},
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
		Stores:          map[string]ports.SecretVault{"rw": memRW},
		DefaultStore:    memRW,
		ReadOnlyDefault: true,
	})
	if err != nil {
		t.Fatalf("NewRouterVault(ReadOnlyDefault): %v", err)
	}
	assertReadOnlyBlocksWritesAllowsReads(t, rDefRO, refFallback, "seed-ro-def")
	// 显式具名路由 "rw" 未标记只读，仍允许写入。
	refNamed := tck.MustRef(t, "rw", "k2")
	if err := secret.WithBytes([]byte("named-ok"), func(box *secret.SecretBox) error {
		return rDefRO.PutAndVerify(ctx, refNamed, box)
	}); err != nil {
		t.Fatalf("ReadOnlyDefault 不应阻断未标只读的具名 store: %v", err)
	}

	// DefaultStoreName 搭配 ReadOnlyDefault=true 同样使回退只读而具名可写。
	rNameDefRO, err := vault.NewRouterVault(vault.RouterSpec{
		Stores:           map[string]ports.SecretVault{"rw": memRW},
		DefaultStoreName: "rw",
		ReadOnlyDefault:  true,
	})
	if err != nil {
		t.Fatalf("NewRouterVault(DefaultStoreName+ReadOnlyDefault): %v", err)
	}
	assertReadOnlyBlocksWritesAllowsReads(t, rNameDefRO, refFallback, "seed-ro-def")
	if err := rNameDefRO.Delete(ctx, refNamed); err != nil {
		t.Fatalf("具名 rw store Delete 不应受 ReadOnlyDefault 阻断: %v", err)
	}
}

// TestDisabledVault_FailClosedSemantics 验证下沉后的 NewDisabledVault 在所有参数边界与读写删操作上严格失败关闭。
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

// writableMemVault 是测试专用的最小无内建只读态内存后端，用于证明 RouterVault 在不依赖后端自身只读标志时
// 仍可通过 ReadOnlyVault 装饰器完全封堵默认回退写删路径。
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
