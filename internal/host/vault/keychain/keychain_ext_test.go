package keychain_test

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/vault/keychain"
	"go.uber.org/goleak"
)

var _ ports.SecretVault = (*keychain.Store)(nil)

type memKeychainBackend struct {
	mu     sync.Mutex
	locked bool
	items  map[string][]byte
}

func newMemKeychainBackend(locked bool) *memKeychainBackend {
	return &memKeychainBackend{locked: locked, items: make(map[string][]byte)}
}

func (m *memKeychainBackend) Read(service, account string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.locked {
		return nil, ports.ErrVaultLocked
	}
	v, ok := m.items[service+"\x00"+account]
	if !ok {
		return nil, ports.ErrSecretNotFound
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

func (m *memKeychainBackend) Write(service, account string, box *secret.SecretBox) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.locked {
		return ports.ErrVaultLocked
	}
	for _, tok := range []string{tck.TestSecretTokenA, tck.TestSecretTokenB} {
		var matched bool
		_ = secret.WithBytes([]byte(tok), func(cand *secret.SecretBox) error {
			matched = box.Equal(cand)
			return nil
		})
		if matched {
			m.items[service+"\x00"+account] = []byte(tok)
			return nil
		}
	}
	return ports.ErrInvalidArgument
}

func (m *memKeychainBackend) Delete(service, account string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.locked {
		return ports.ErrVaultLocked
	}
	k := service + "\x00" + account
	if _, ok := m.items[k]; !ok {
		return ports.ErrSecretNotFound
	}
	delete(m.items, k)
	return nil
}

func TestTCKSecretVault_Keychain(t *testing.T) {
	defer goleak.VerifyNone(t)
	tck.RunSecretVaultSuite(t, tck.SecretVaultFixture{
		NewVault: func(t *testing.T) ports.SecretVault {
			st, err := keychain.NewStoreWithBackend(newMemKeychainBackend(false))
			if err != nil {
				t.Fatalf("NewStoreWithBackend 失败: %v", err)
			}
			return st
		},
		NewLockedVault: func(t *testing.T) ports.SecretVault {
			st, err := keychain.NewStoreWithBackend(newMemKeychainBackend(true))
			if err != nil {
				t.Fatalf("NewStoreWithBackend(locked) 失败: %v", err)
			}
			return st
		},
	})
}

func TestKeychain_ZeroValueAndServiceAccount(t *testing.T) {
	defer goleak.VerifyNone(t)
	var zero keychain.Store
	ref := tck.MustRef(t, "mac", "token1")
	svc, acct := keychain.ServiceAccount(ref)
	if svc != "xops:mac" || acct != "token1" {
		t.Fatalf("ServiceAccount = (%q, %q), 期望 (xops:mac, token1)", svc, acct)
	}
	if err := zero.WithSecret(context.Background(), ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 WithSecret = %v, 期望 ErrInvalidArgument", err)
	}
}

type dropWriteKeychainBackend struct{}

func (dropWriteKeychainBackend) Read(string, string) ([]byte, error) {
	return nil, ports.ErrSecretNotFound
}
func (dropWriteKeychainBackend) Write(string, string, *secret.SecretBox) error { return nil }
func (dropWriteKeychainBackend) Delete(string, string) error                   { return ports.ErrSecretNotFound }

func TestKeychain_PutAndVerifyWrapsReadbackError(t *testing.T) {
	defer goleak.VerifyNone(t)
	st, err := keychain.NewStoreWithBackend(dropWriteKeychainBackend{})
	if err != nil {
		t.Fatalf("NewStoreWithBackend 失败: %v", err)
	}
	ref := tck.MustRef(t, "mac", "drop")
	err = secret.WithBytes([]byte("tok"), func(box *secret.SecretBox) error {
		return st.PutAndVerify(context.Background(), ref, box)
	})
	if !errors.Is(err, ports.ErrSecretVerifyFailed) {
		t.Fatalf("回读失败 PutAndVerify = %v, 期望 ErrSecretVerifyFailed", err)
	}
}

type statusKeychainBackend struct {
	statuses    map[string]int32
	values      map[string][]byte
	probeCalls  atomic.Int32
	writeCalls  atomic.Int32
	deleteCalls atomic.Int32
}

func (b *statusKeychainBackend) key(service, account string) string {
	return service + "\x00" + account
}

func (b *statusKeychainBackend) ProbeReadOnly(service, account string) error {
	b.probeCalls.Add(1)
	if st, ok := b.statuses[b.key(service, account)]; ok {
		return keychain.MapOSStatus(st)
	}
	if _, ok := b.values[b.key(service, account)]; ok {
		return nil
	}
	return keychain.MapOSStatus(keychain.ErrSecItemNotFound)
}

func (b *statusKeychainBackend) Read(service, account string) ([]byte, error) {
	if st, ok := b.statuses[b.key(service, account)]; ok {
		return nil, keychain.MapOSStatus(st)
	}
	v, ok := b.values[b.key(service, account)]
	if !ok {
		return nil, keychain.MapOSStatus(keychain.ErrSecItemNotFound)
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

func (b *statusKeychainBackend) Write(string, string, *secret.SecretBox) error {
	b.writeCalls.Add(1)
	return nil
}

func (b *statusKeychainBackend) Delete(string, string) error {
	b.deleteCalls.Add(1)
	return nil
}

func TestKeychain_MapOSStatusAndLegacyServiceAccount(t *testing.T) {
	defer goleak.VerifyNone(t)
	if svc, acct := keychain.LegacyServiceAccount("old store", "my/item"); svc != "xops:old store" || acct != "my/item" {
		t.Fatalf("LegacyServiceAccount = (%q, %q)", svc, acct)
	}
	if svc, acct := keychain.LegacyServiceAccount("", "item"); svc != "" || acct != "" {
		t.Fatalf("空 store LegacyServiceAccount 应返回空串")
	}
	if keychain.MapOSStatus(keychain.ErrSecSuccess) != nil {
		t.Fatal("MapOSStatus(0) 须返回 nil")
	}
	if err := keychain.MapOSStatus(keychain.ErrSecItemNotFound); !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("MapOSStatus(-25300) = %v, 期望 ErrSecretNotFound", err)
	}
	authErr := keychain.MapOSStatus(keychain.ErrSecAuthFailed)
	if !errors.Is(authErr, ports.ErrVaultLocked) || !errors.Is(authErr, ports.ErrAuthFailed) || !strings.Contains(authErr.Error(), "-25293") {
		t.Fatalf("MapOSStatus(-25293) = %v, 期望同时匹配 ErrVaultLocked+ErrAuthFailed 并含 -25293", authErr)
	}
	interErr := keychain.MapOSStatus(keychain.ErrSecInteractionNotAllowed)
	if !errors.Is(interErr, ports.ErrVaultLocked) || !errors.Is(interErr, ports.ErrInteractionUnavailable) || !strings.Contains(interErr.Error(), "-25308") {
		t.Fatalf("MapOSStatus(-25308) = %v, 期望同时匹配 ErrVaultLocked+ErrInteractionUnavailable 并含 -25308", interErr)
	}
	cancelErr := keychain.MapOSStatus(keychain.ErrSecUserCanceled)
	if !errors.Is(cancelErr, ports.ErrVaultLocked) || !errors.Is(cancelErr, ports.ErrInteractionUnavailable) || !strings.Contains(cancelErr.Error(), "-128") {
		t.Fatalf("MapOSStatus(-128) = %v, 期望同时匹配 ErrVaultLocked+ErrInteractionUnavailable 并含 -128", cancelErr)
	}
	entErr := keychain.MapOSStatus(keychain.ErrSecMissingEntitlement)
	if !errors.Is(entErr, ports.ErrPermissionDenied) || !strings.Contains(entErr.Error(), "-34018") {
		t.Fatalf("MapOSStatus(-34018) = %v, 期望匹配 ErrPermissionDenied 并含 -34018", entErr)
	}
	if otherErr := keychain.MapOSStatus(-50); !errors.Is(otherErr, ports.ErrUnsupported) {
		t.Fatalf("MapOSStatus(-50) = %v, 期望 ErrUnsupported", otherErr)
	}
}

func newLegacyStatusTestStore(t *testing.T) (*keychain.Store, *statusKeychainBackend) {
	t.Helper()
	backend := &statusKeychainBackend{
		values: map[string][]byte{
			"xops:sys\x00ok-item": []byte("mac-legacy-secret"),
		},
		statuses: map[string]int32{
			"xops:sys\x00auth-fail":   keychain.ErrSecAuthFailed,
			"xops:sys\x00no-interact": keychain.ErrSecInteractionNotAllowed,
			"xops:sys\x00user-cancel": keychain.ErrSecUserCanceled,
			"xops:sys\x00no-entitle":  keychain.ErrSecMissingEntitlement,
			"xops:sys\x00weird-err":   -50,
		},
	}
	st, err := keychain.NewStoreWithBackend(backend)
	if err != nil {
		t.Fatalf("NewStoreWithBackend: %v", err)
	}
	return st, backend
}

func TestKeychain_VerifyLegacySlot(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	st, backend := newLegacyStatusTestStore(t)

	cases := []struct {
		item       string
		wantStatus keychain.LegacySlotStatus
		wantStr    string
		wantErr    error
	}{
		{"ok-item", keychain.LegacySlotStatusFound, "found", nil},
		{"missing", keychain.LegacySlotStatusNotFound, "not_found", nil},
		{"auth-fail", keychain.LegacySlotStatusAuthFailed, "auth_failed", nil},
		{"no-interact", keychain.LegacySlotStatusInteractionNotAllowed, "interaction_not_allowed", nil},
		{"user-cancel", keychain.LegacySlotStatusInteractionNotAllowed, "interaction_not_allowed", nil},
		{"no-entitle", keychain.LegacySlotStatusInvalid, "invalid", ports.ErrPermissionDenied},
		{"weird-err", keychain.LegacySlotStatusInvalid, "invalid", ports.ErrUnsupported},
	}
	for _, tc := range cases {
		got, vErr := st.VerifyLegacySlot(ctx, "sys", tc.item)
		assertVerifySlotCase(t, tc.item, got, vErr, tc.wantStatus, tc.wantStr, tc.wantErr)
	}
	if backend.probeCalls.Load() != int32(len(cases)) {
		t.Fatalf("VerifyLegacySlot 应优先走零明文拷贝 ProbeReadOnly: calls=%d", backend.probeCalls.Load())
	}
	if backend.writeCalls.Load() != 0 || backend.deleteCalls.Load() != 0 {
		t.Fatalf("VerifyLegacySlot 严禁写删旧槽位: writes=%d deletes=%d", backend.writeCalls.Load(), backend.deleteCalls.Load())
	}
}

func assertVerifySlotCase(t *testing.T, item string, got keychain.LegacySlotStatus, vErr error, wantStatus keychain.LegacySlotStatus, wantStr string, wantErr error) {
	t.Helper()
	if wantErr != nil {
		if !errors.Is(vErr, wantErr) || got != wantStatus || got.IsValid() {
			t.Fatalf("VerifyLegacySlot(%s) = (%v, %v), 期望 (%v, %v)", item, got, vErr, wantStatus, wantErr)
		}
		return
	}
	if vErr != nil || got != wantStatus || !got.IsValid() || got.String() != wantStr {
		t.Fatalf("VerifyLegacySlot(%s) = (%v/%q, %v), 期望 (%v/%q, nil)", item, got, got.String(), vErr, wantStatus, wantStr)
	}
}

func TestKeychain_WithLegacySecretAndNonDarwinStub(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	st, backend := newLegacyStatusTestStore(t)

	if err := secret.WithBytes([]byte("mac-legacy-secret"), func(want *secret.SecretBox) error {
		return st.WithLegacySecret(ctx, "sys", "ok-item", func(got *secret.SecretBox) error {
			if !got.Equal(want) {
				t.Fatal("WithLegacySecret 读取内容不匹配")
			}
			return nil
		})
	}); err != nil {
		t.Fatalf("WithLegacySecret(ok-item) 失败: %v", err)
	}
	if err := st.WithLegacySecret(ctx, "sys", "missing", func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrNotFound) || !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("WithLegacySecret(missing) = %v, 期望 ErrNotFound/ErrSecretNotFound", err)
	}
	if err := st.WithLegacySecret(ctx, "sys", "auth-fail", func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrAuthFailed) || !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("WithLegacySecret(auth-fail) = %v, 期望 ErrAuthFailed+ErrVaultLocked", err)
	}
	if err := st.WithLegacySecret(ctx, "sys", "no-interact", func(*secret.SecretBox) error {
		return nil
	}); !errors.Is(err, ports.ErrInteractionUnavailable) || !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("WithLegacySecret(no-interact) = %v, 期望 ErrInteractionUnavailable+ErrVaultLocked", err)
	}
	if err := st.WithLegacySecret(ctx, "sys", "user-cancel", func(*secret.SecretBox) error {
		return nil
	}); !errors.Is(err, ports.ErrInteractionUnavailable) || !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("WithLegacySecret(user-cancel) = %v, 期望 ErrInteractionUnavailable+ErrVaultLocked", err)
	}
	if err := st.WithLegacySecret(ctx, "sys", "no-entitle", func(*secret.SecretBox) error {
		return nil
	}); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("WithLegacySecret(no-entitle) = %v, 期望 ErrPermissionDenied", err)
	}
	if backend.writeCalls.Load() != 0 || backend.deleteCalls.Load() != 0 {
		t.Fatalf("WithLegacySecret 严禁写删旧槽位: writes=%d deletes=%d", backend.writeCalls.Load(), backend.deleteCalls.Load())
	}
	assertKeychainZeroAndPlatformStub(t)
}

func assertKeychainZeroAndPlatformStub(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	var zero keychain.Store
	if got, err := zero.VerifyLegacySlot(ctx, "sys", "ok"); got != keychain.LegacySlotStatusInvalid || !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 VerifyLegacySlot = (%v, %v)", got, err)
	}
	if runtime.GOOS != "darwin" {
		if got, err := keychain.NewStore().VerifyLegacySlot(ctx, "sys", "ok"); got != keychain.LegacySlotStatusInvalid || !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("非 Darwin VerifyLegacySlot = (%v, %v), 期望 (Invalid, ErrUnsupported)", got, err)
		}
		if err := keychain.NewStore().WithLegacySecret(ctx, "sys", "ok", func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("非 Darwin WithLegacySecret = %v, 期望 ErrUnsupported", err)
		}
		if err := keychain.NewStore().ProbeAvailable(ctx); !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("非 Darwin ProbeAvailable = %v, 期望 ErrUnsupported", err)
		}
	}
}

func TestKeychain_ProbeAvailable(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	okSt, err := keychain.NewStoreWithBackend(newMemKeychainBackend(false))
	if err != nil {
		t.Fatalf("NewStoreWithBackend(ok): %v", err)
	}
	if err := okSt.ProbeAvailable(ctx); err != nil {
		t.Fatalf("已解锁 Keychain ProbeAvailable = %v, 期望 nil", err)
	}

	lockedSt, err := keychain.NewStoreWithBackend(newMemKeychainBackend(true))
	if err != nil {
		t.Fatalf("NewStoreWithBackend(locked): %v", err)
	}
	if err := lockedSt.ProbeAvailable(ctx); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("锁定态 Keychain ProbeAvailable = %v, 期望 ErrVaultLocked", err)
	}

	var nilCtx context.Context
	if err := okSt.ProbeAvailable(nilCtx); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx ProbeAvailable = %v, 期望 ErrNilContext", err)
	}
	var zero keychain.Store
	if err := zero.ProbeAvailable(ctx); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 Store ProbeAvailable = %v, 期望 ErrInvalidArgument", err)
	}
}
