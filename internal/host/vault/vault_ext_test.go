package vault_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"go.uber.org/goleak"
)

var _ ports.SecretVault = (*vault.RouterVault)(nil)

func newUnlockedOffline(t *testing.T, storeName string) *offline.Vault {
	t.Helper()
	dir, err := pathalg.ParseLocalDir(filepath.Join(t.TempDir(), "vault"))
	if err != nil {
		t.Fatalf("ParseLocalDir 失败: %v", err)
	}
	params, err := helper.NewArgon2idParams(1, 1024, 1)
	if err != nil {
		t.Fatalf("NewArgon2idParams 失败: %v", err)
	}
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:   osfs.NewScopedRootFS(),
		RootDir:    dir,
		Entropy:    sys.NewCryptoEntropy(),
		KDFParams:  params,
		StoreNames: []string{storeName},
	})
	if err != nil {
		t.Fatalf("NewVault 失败: %v", err)
	}
	if err := secret.WithBytes([]byte("router-master-pass"), func(pass *secret.SecretBox) error {
		return v.Init(context.Background(), pass)
	}); err != nil {
		t.Fatalf("Init 失败: %v", err)
	}
	return v
}

func TestTCKSecretVault_RouterVault(t *testing.T) {
	defer goleak.VerifyNone(t)
	tck.RunSecretVaultSuite(t, tck.SecretVaultFixture{
		NewVault: func(t *testing.T) ports.SecretVault {
			primary := newUnlockedOffline(t, "tck-store")
			r, err := vault.NewRouterVault(vault.RouterSpec{
				Stores: map[string]vault.RouterStoreEntry{"tck-store": {Vault: primary}},
			})
			if err != nil {
				t.Fatalf("NewRouterVault 失败: %v", err)
			}
			return r
		},
		NewLockedVault: func(t *testing.T) ports.SecretVault {
			locked := newUnlockedOffline(t, "tck-store")
			if err := locked.Lock(context.Background()); err != nil {
				t.Fatalf("Lock 失败: %v", err)
			}
			r, err := vault.NewRouterVault(vault.RouterSpec{
				Stores: map[string]vault.RouterStoreEntry{"tck-store": {Vault: locked}},
			})
			if err != nil {
				t.Fatalf("NewRouterVault(locked) 失败: %v", err)
			}
			return r
		},
	})
}

func TestRouterVault_DispatchIsolationAndPlatformKeychain(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	storeA := newUnlockedOffline(t, "store-a")
	storeB := newUnlockedOffline(t, "store-b")
	r, err := vault.NewRouterVault(vault.RouterSpec{
		Stores: map[string]vault.RouterStoreEntry{"store-b": {Vault: storeB}, "store-a": {Vault: storeA}},
	})
	if err != nil {
		t.Fatalf("NewRouterVault 失败: %v", err)
	}
	if !slices.Equal(r.KnownStores(), []string{"store-a", "store-b"}) {
		t.Fatalf("KnownStores = %v, 期望 [store-a store-b]", r.KnownStores())
	}
	refA := tck.MustRef(t, "store-a", "k1")
	refB := tck.MustRef(t, "store-b", "k1")
	refUnknown := tck.MustRef(t, "unregistered", "k1")
	if err := secret.WithBytes([]byte("val-A"), func(box *secret.SecretBox) error {
		return r.PutAndVerify(ctx, refA, box)
	}); err != nil {
		t.Fatalf("PutAndVerify(A) 失败: %v", err)
	}
	if err := r.WithSecret(ctx, refB, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("不同存储间必须严格隔离: got=%v", err)
	}
	if err := r.WithSecret(ctx, refUnknown, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("未注册存储须失败关闭: got=%v", err)
	}
	var zero vault.RouterVault
	if err := zero.WithSecret(ctx, refA, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 RouterVault = %v, 期望 ErrInvalidArgument", err)
	}
	if kc, err := vault.NewPlatformOSKeychain(sys.NewSystemEnv(), sys.NewCryptoEntropy()); err != nil || kc == nil {
		t.Fatalf("NewPlatformOSKeychain = (%v, %v)", kc, err)
	}
}

type spyLockCloseVault struct {
	lockCalls  atomic.Int32
	closeCalls atomic.Int32
	closeErr   error
}

func (*spyLockCloseVault) WithSecret(context.Context, secret.Ref, func(*secret.SecretBox) error) error {
	return ports.ErrSecretNotFound
}
func (*spyLockCloseVault) PutAndVerify(context.Context, secret.Ref, *secret.SecretBox) error {
	return nil
}
func (*spyLockCloseVault) Delete(context.Context, secret.Ref) error { return nil }
func (s *spyLockCloseVault) Lock(context.Context) error {
	s.lockCalls.Add(1)
	return nil
}
func (s *spyLockCloseVault) Close() error {
	s.closeCalls.Add(1)
	return s.closeErr
}

type spyLockOnlyVault struct {
	lockCalls atomic.Int32
}

func (*spyLockOnlyVault) WithSecret(context.Context, secret.Ref, func(*secret.SecretBox) error) error {
	return ports.ErrSecretNotFound
}
func (*spyLockOnlyVault) PutAndVerify(context.Context, secret.Ref, *secret.SecretBox) error {
	return nil
}
func (*spyLockOnlyVault) Delete(context.Context, secret.Ref) error { return nil }
func (s *spyLockOnlyVault) Lock(context.Context) error {
	s.lockCalls.Add(1)
	return nil
}

func TestRouterVault_CloseDeduplicatesLocksClosesAndFailsClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var nilRouter *vault.RouterVault
	var zeroRouter vault.RouterVault
	if err := nilRouter.Close(); err != nil {
		t.Fatalf("nil RouterVault.Close: %v", err)
	}
	if err := zeroRouter.Close(); err != nil {
		t.Fatalf("zero RouterVault.Close: %v", err)
	}

	sharedSpy := &spyLockCloseVault{}
	lockOnlySpy := &spyLockOnlyVault{}
	offUnlocked := newUnlockedOffline(t, "off-a")
	uninitDir, err := pathalg.ParseLocalDir(filepath.Join(t.TempDir(), "uninit-vault"))
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	params, _ := helper.NewArgon2idParams(1, 1024, 1)
	offUninit, err := offline.NewVault(offline.Spec{
		ScopedFS: osfs.NewScopedRootFS(), RootDir: uninitDir, Entropy: sys.NewCryptoEntropy(), KDFParams: params, StoreNames: []string{"off-uninit"},
	})
	if err != nil {
		t.Fatalf("NewVault(uninit): %v", err)
	}

	r, err := vault.NewRouterVault(vault.RouterSpec{
		Stores: map[string]vault.RouterStoreEntry{
			"alias1":     {Vault: sharedSpy},
			"alias2":     {Vault: sharedSpy},
			"lockonly1":  {Vault: lockOnlySpy},
			"lockonly2":  {Vault: lockOnlySpy},
			"off-a":      {Vault: offUnlocked},
			"off-uninit": {Vault: offUninit},
		},
		Default: &vault.DefaultStoreDirect{Vault: sharedSpy},
	})
	if err != nil {
		t.Fatalf("NewRouterVault: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("RouterVault.Close 首次调用失败: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("RouterVault.Close 二次幂等调用失败: %v", err)
	}
	if sharedSpy.closeCalls.Load() != 1 || sharedSpy.lockCalls.Load() != 0 {
		t.Fatalf("实现 io.Closer 的后端应优先且仅调用一次 Close 而非 Lock: lockCalls=%d closeCalls=%d", sharedSpy.lockCalls.Load(), sharedSpy.closeCalls.Load())
	}
	if lockOnlySpy.lockCalls.Load() != 1 {
		t.Fatalf("仅实现 Lock 的后端应回退调用一次 Lock: lockCalls=%d", lockOnlySpy.lockCalls.Load())
	}
	if st, err := offUnlocked.Status(ctx); err != nil || st.State() != ports.VaultStateLocked {
		t.Fatalf("Close 后 offline.Vault 必须锁定: st=%+v err=%v", st, err)
	}
	ref := tck.MustRef(t, "off-a", "k1")
	if err := r.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("Close 后 WithSecret 期望 ErrClosed，实际=%v", err)
	}

	assertRouterVaultClosePropagatesError(t)
}

func assertRouterVaultClosePropagatesError(t *testing.T) {
	t.Helper()
	wantErr := errors.New("backend close failed")
	failSpy := &spyLockCloseVault{closeErr: wantErr}
	rFail, err := vault.NewRouterVault(vault.RouterSpec{Default: &vault.DefaultStoreDirect{Vault: failSpy}})
	if err != nil {
		t.Fatalf("NewRouterVault(fail): %v", err)
	}
	if err := rFail.Close(); !errors.Is(err, wantErr) {
		t.Fatalf("期望传播底层 Close 错误，实际=%v", err)
	}
	if err := rFail.Close(); !errors.Is(err, wantErr) || failSpy.closeCalls.Load() != 1 {
		t.Fatalf("重复 Close 须幂等保留错误且仅调用一次: err=%v calls=%d", err, failSpy.closeCalls.Load())
	}
}

type spyProberVault struct {
	probeErr error
	secret   error
	probed   atomic.Int32
}

func (s *spyProberVault) ProbeAvailable(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	s.probed.Add(1)
	return s.probeErr
}

//xops:syncclosure
//xops:borrowed
func (s *spyProberVault) WithSecret(ctx context.Context, _ secret.Ref, fn func(*secret.SecretBox) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	return s.secret
}

func (s *spyProberVault) PutAndVerify(_ context.Context, _ secret.Ref, _ *secret.SecretBox) error {
	return s.secret
}

func (s *spyProberVault) Delete(_ context.Context, _ secret.Ref) error { return s.secret }

func TestProbeOSKeychainAvailable(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	okSpy := &spyProberVault{}
	roOK, err := vault.NewReadOnlyVault(okSpy)
	if err != nil {
		t.Fatalf("NewReadOnlyVault: %v", err)
	}
	if err := vault.ProbeOSKeychainAvailable(ctx, roOK); err != nil || okSpy.probed.Load() != 1 {
		t.Fatalf("可用 KeychainProber 探测失败: err=%v probed=%d", err, okSpy.probed.Load())
	}

	lockedSpy := &spyProberVault{probeErr: ports.ErrVaultLocked}
	if err := vault.ProbeOSKeychainAvailable(ctx, lockedSpy); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("锁定态 KeychainProber 期望 ErrVaultLocked, 实际=%v", err)
	}

	if err := vault.ProbeOSKeychainAvailable(ctx, vault.NewDisabledVault()); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("DisabledVault 期望 ErrUnsupported, 实际=%v", err)
	}
	if err := vault.ProbeOSKeychainAvailable(ctx, nil); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("nil Vault 期望 ErrUnsupported, 实际=%v", err)
	}
}
