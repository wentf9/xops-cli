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
