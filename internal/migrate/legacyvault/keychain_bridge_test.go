package legacyvault_test

import (
	"context"
	"errors"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/keychain"
	"github.com/wentf9/xops-cli/internal/host/vault/wincred"
	"github.com/wentf9/xops-cli/internal/migrate/legacyvault"
)

type fakeKeychainBackend struct {
	items       map[string][]byte
	errs        map[string]error
	writeCalls  atomic.Int32
	deleteCalls atomic.Int32
}

func (b *fakeKeychainBackend) Read(service, account string) ([]byte, error) {
	key := service + "\x00" + account
	if err, ok := b.errs[key]; ok {
		return nil, err
	}
	raw, ok := b.items[key]
	if !ok {
		return nil, ports.ErrSecretNotFound
	}
	return append([]byte(nil), raw...), nil
}

func (b *fakeKeychainBackend) ProbeReadOnly(service, account string) error {
	key := service + "\x00" + account
	if err, ok := b.errs[key]; ok {
		return err
	}
	if _, ok := b.items[key]; !ok {
		return ports.ErrSecretNotFound
	}
	return nil
}

func (b *fakeKeychainBackend) Write(string, string, *secret.SecretBox) error {
	b.writeCalls.Add(1)
	return ports.ErrPermissionDenied
}

func (b *fakeKeychainBackend) Delete(string, string) error {
	b.deleteCalls.Add(1)
	return ports.ErrPermissionDenied
}

type fakeWinCredBackend struct {
	items       map[string][]byte
	writeCalls  atomic.Int32
	deleteCalls atomic.Int32
}

func (b *fakeWinCredBackend) Read(target string) ([]byte, error) {
	raw, ok := b.items[target]
	if !ok {
		return nil, ports.ErrSecretNotFound
	}
	return append([]byte(nil), raw...), nil
}

func (b *fakeWinCredBackend) Write(string, string, *secret.SecretBox) error {
	b.writeCalls.Add(1)
	return ports.ErrPermissionDenied
}

func (b *fakeWinCredBackend) Delete(string) error {
	b.deleteCalls.Add(1)
	return ports.ErrPermissionDenied
}

func assertLegacyKeychainSecretMatches(t *testing.T, reader legacyvault.LegacyKeychainReader, store, item, wantStr string) {
	t.Helper()
	err := secret.WithBytes([]byte(wantStr), func(want *secret.SecretBox) error {
		return legacyvault.ReadLegacyKeychainSecret(context.Background(), reader, store, item, func(box *secret.SecretBox) error {
			if !box.Equal(want) {
				t.Fatalf("旧钥匙串(%s/%s) 读取内容不匹配", store, item)
			}
			return nil
		})
	})
	if err != nil {
		t.Fatalf("ReadLegacyKeychainSecret(%s/%s) 失败: %v", store, item, err)
	}
}

func TestReadLegacyKeychainSecret_WinCredAndKeychainReadOnly(t *testing.T) {
	winBackend := &fakeWinCredBackend{items: map[string][]byte{"xops:sys-legacy/db-pass": []byte("win-secret-val")}}
	winStore, err := wincred.NewStoreWithBackend(winBackend)
	if err != nil {
		t.Fatalf("wincred.NewStoreWithBackend: %v", err)
	}
	assertLegacyKeychainSecretMatches(t, winStore, "sys-legacy", "db-pass", "win-secret-val")
	if winBackend.writeCalls.Load() != 0 || winBackend.deleteCalls.Load() != 0 {
		t.Fatal("WinCred 只读桥接严禁触发任何写删调用")
	}
	if err := legacyvault.ReadLegacyKeychainSecret(context.Background(), winStore, "sys-legacy", "missing", func(*secret.SecretBox) error {
		return nil
	}); !errors.Is(err, ports.ErrNotFound) || !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("缺失旧条目 = %v, 期望 ErrNotFound/ErrSecretNotFound", err)
	}

	macBackend := &fakeKeychainBackend{items: map[string][]byte{"xops:sys\x00token-1": []byte("mac-secret-val")}}
	macStore, err := keychain.NewStoreWithBackend(macBackend)
	if err != nil {
		t.Fatalf("keychain.NewStoreWithBackend: %v", err)
	}
	assertLegacyKeychainSecretMatches(t, macStore, "sys", "token-1", "mac-secret-val")
	if macBackend.writeCalls.Load() != 0 || macBackend.deleteCalls.Load() != 0 {
		t.Fatal("macOS 只读桥接严禁触发写删")
	}
}

func TestVerifyMacOSLegacySlot_AllDiagnosticStatesAndNonDarwin(t *testing.T) {
	ctx := context.Background()
	backend := &fakeKeychainBackend{
		items: map[string][]byte{
			"xops:sys\x00found-item": []byte("ok"),
		},
		errs: map[string]error{
			"xops:sys\x00auth-fail":   keychain.MapOSStatus(keychain.ErrSecAuthFailed),
			"xops:sys\x00no-interact": keychain.MapOSStatus(keychain.ErrSecInteractionNotAllowed),
			"xops:sys\x00other-err":   keychain.MapOSStatus(-99999),
		},
	}
	prober, err := keychain.NewStoreWithBackend(backend)
	if err != nil {
		t.Fatalf("NewStoreWithBackend: %v", err)
	}

	cases := []struct {
		item       string
		wantStatus legacyvault.MacOSLegacySlotStatus
		wantCode   int32
	}{
		{item: "found-item", wantStatus: legacyvault.MacOSLegacySlotFound, wantCode: keychain.ErrSecSuccess},
		{item: "missing-item", wantStatus: legacyvault.MacOSLegacySlotNotFound, wantCode: keychain.ErrSecItemNotFound},
		{item: "auth-fail", wantStatus: legacyvault.MacOSLegacySlotAuthFailed, wantCode: keychain.ErrSecAuthFailed},
		{item: "no-interact", wantStatus: legacyvault.MacOSLegacySlotInteractionNotAllowed, wantCode: keychain.ErrSecInteractionNotAllowed},
	}
	for _, tc := range cases {
		res, vErr := legacyvault.VerifyMacOSLegacySlotWithProber(ctx, prober, "sys", tc.item)
		if vErr != nil {
			t.Fatalf("VerifyMacOSLegacySlotWithProber(%s) 失败: %v", tc.item, vErr)
		}
		if res.Status != tc.wantStatus || res.OSStatus != tc.wantCode || res.Service != "xops:sys" || res.Account != tc.item {
			t.Fatalf("VerifyMacOSLegacySlotWithProber(%s) = %+v, 期望 status=%v code=%d", tc.item, res, tc.wantStatus, tc.wantCode)
		}
	}
	if _, err := legacyvault.VerifyMacOSLegacySlotWithProber(ctx, prober, "sys", "other-err"); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("未分类 OSStatus = %v, 期望 ErrUnsupported", err)
	}
	if backend.writeCalls.Load() != 0 || backend.deleteCalls.Load() != 0 {
		t.Fatal("VerifyMacOSLegacySlotWithProber 严禁写删")
	}

	if runtime.GOOS != "darwin" {
		if _, err := legacyvault.VerifyMacOSLegacySlot(ctx, "sys", "found-item"); !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("非 Darwin VerifyMacOSLegacySlot = %v, 期望 ErrUnsupported", err)
		}
	}
}

func TestKeychainBridge_ValidationGuards(t *testing.T) {
	ctx := context.Background()
	var nilCtx context.Context
	if err := legacyvault.ReadLegacyKeychainSecret(nilCtx, nil, "s", "i", func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx = %v, 期望 ErrNilContext", err)
	}
	if err := legacyvault.ReadLegacyKeychainSecret(ctx, nil, "s", "i", func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("nil reader = %v, 期望 ErrInvalidArgument", err)
	}
	if err := legacyvault.ReadLegacyKeychainSecret(ctx, keychain.NewStore(), "", "i", func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("空 store = %v, 期望 ErrInvalidArgument", err)
	}
	if err := legacyvault.ReadLegacyKeychainSecret(ctx, keychain.NewStore(), "s", "i", nil); !errors.Is(err, ports.ErrNilCallback) {
		t.Fatalf("nil fn = %v, 期望 ErrNilCallback", err)
	}
	if _, err := legacyvault.VerifyMacOSLegacySlotWithProber(ctx, nil, "s", "i"); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("nil prober = %v, 期望 ErrInvalidArgument", err)
	}
	if runtime.GOOS == "linux" {
		if _, err := legacyvault.NewPlatformLegacyKeychainReader(legacyvault.KeychainBridgeSpec{}); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("Linux 缺省 Entropy/Env = %v, 期望 ErrInvalidArgument", err)
		}
	}
}
