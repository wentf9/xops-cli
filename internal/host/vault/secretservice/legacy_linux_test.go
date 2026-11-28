//go:build linux

package secretservice_test

import (
	"context"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/vault/secretservice"
	"go.uber.org/goleak"
)

// TestSecretService_WithLegacySecretReadOnly 验证 Linux 旧属性（xops-store/xops-item）窄只读入口：
// 复用 osfs.DialUnixVerified D-Bus 通道（DH 与 plain）、不改不删旧条目、与 v2 属性隔离及错误语义。
func TestSecretService_WithLegacySecretReadOnly(t *testing.T) {
	defer goleak.VerifyNone(t)
	for _, tc := range []struct {
		name       string
		supportDH  bool
		allowPlain bool
	}{
		{name: "DH", supportDH: true, allowPlain: false},
		{name: "PlainFallback", supportDH: false, allowPlain: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertLegacyReadViaTransport(t, tc.supportDH, tc.allowPlain)
		})
	}
	t.Run("IsolationLockedAndValidation", assertLegacyIsolationAndGuards)
}

func assertLegacyReadViaTransport(t *testing.T, supportDH, allowPlain bool) {
	t.Helper()
	ctx := context.Background()
	addr := startMockDBusSecretServer(t, supportDH, false, helperLegacySeedEnv+"=old store|db/pass|legacy-secret-123")
	st := mustNewSecretServiceStore(t, addr, allowPlain)

	// 连续两次只读检索均须命中且不修改/删除旧条目。
	for range 2 {
		assertLegacySecretEquals(t, st, "old store", "db/pass", "legacy-secret-123")
	}
	missErr := st.WithLegacySecret(ctx, "old store", "missing", func(*secret.SecretBox) error { return nil })
	if !errors.Is(missErr, ports.ErrNotFound) || !errors.Is(missErr, ports.ErrSecretNotFound) {
		t.Fatalf("缺失旧条目 WithLegacySecret = %v, 期望匹配 ErrNotFound/ErrSecretNotFound", missErr)
	}
}

func assertLegacyIsolationAndGuards(t *testing.T) {
	ctx := context.Background()
	addr := startMockDBusSecretServer(t, true, false, helperLegacySeedEnv+"=system|token1|old-val")
	st := mustNewSecretServiceStore(t, addr, false)
	ref := tck.MustRef(t, "system", "token1")

	if err := st.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("v2 WithSecret 不得命中旧属性条目: got=%v", err)
	}
	if err := secret.WithBytes([]byte("new-val"), func(box *secret.SecretBox) error {
		return st.PutAndVerify(ctx, ref, box)
	}); err != nil {
		t.Fatalf("PutAndVerify(v2) 失败: %v", err)
	}
	assertLegacySecretEquals(t, st, "system", "token1", "old-val")

	lockedSt := mustNewSecretServiceStore(t, startMockDBusSecretServer(t, true, true, helperLegacySeedEnv+"=system|token1|old-val"), false)
	if err := lockedSt.WithLegacySecret(ctx, "system", "token1", func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("锁定态 WithLegacySecret = %v, 期望 ErrVaultLocked", err)
	}
	assertLegacyValidationGuards(t, st)
}

func assertLegacyValidationGuards(t *testing.T, st *secretservice.Store) {
	t.Helper()
	ctx := context.Background()
	var nilCtx context.Context
	var zero secretservice.Store
	if err := st.WithLegacySecret(nilCtx, "s", "i", func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx = %v, 期望 ErrNilContext", err)
	}
	if err := st.WithLegacySecret(ctx, "s", "i", nil); !errors.Is(err, ports.ErrNilCallback) {
		t.Fatalf("nil fn = %v, 期望 ErrNilCallback", err)
	}
	if err := st.WithLegacySecret(ctx, "", "i", func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("空 store = %v, 期望 ErrInvalidArgument", err)
	}
	if err := zero.WithLegacySecret(ctx, "s", "i", func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 Store = %v, 期望 ErrInvalidArgument", err)
	}
}

func assertLegacySecretEquals(t *testing.T, st *secretservice.Store, store, item, wantStr string) {
	t.Helper()
	err := secret.WithBytes([]byte(wantStr), func(want *secret.SecretBox) error {
		return st.WithLegacySecret(context.Background(), store, item, func(got *secret.SecretBox) error {
			if !got.IsValid() || !got.Equal(want) {
				t.Fatal("WithLegacySecret 读取内容与旧条目不匹配")
			}
			return nil
		})
	})
	if err != nil {
		t.Fatalf("WithLegacySecret(%q, %q) 失败: %v", store, item, err)
	}
}
