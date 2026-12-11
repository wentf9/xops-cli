package wincred_test

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/vault/wincred"
	"go.uber.org/goleak"
)

var _ ports.SecretVault = (*wincred.Store)(nil)

type memWinCredBackend struct {
	mu     sync.Mutex
	locked bool
	items  map[string][]byte
}

func newMemWinCredBackend(locked bool) *memWinCredBackend {
	return &memWinCredBackend{locked: locked, items: make(map[string][]byte)}
}

func (m *memWinCredBackend) Read(target string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.locked {
		return nil, ports.ErrVaultLocked
	}
	v, ok := m.items[target]
	if !ok {
		return nil, ports.ErrSecretNotFound
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

func (m *memWinCredBackend) Write(target, _ string, box *secret.SecretBox) error {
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
			m.items[target] = []byte(tok)
			return nil
		}
	}
	return ports.ErrInvalidArgument
}

func (m *memWinCredBackend) Delete(target string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.locked {
		return ports.ErrVaultLocked
	}
	if _, ok := m.items[target]; !ok {
		return ports.ErrSecretNotFound
	}
	delete(m.items, target)
	return nil
}

func TestTCKSecretVault_WinCred(t *testing.T) {
	defer goleak.VerifyNone(t)
	tck.RunSecretVaultSuite(t, tck.SecretVaultFixture{
		NewVault: func(t *testing.T) ports.SecretVault {
			st, err := wincred.NewStoreWithBackend(newMemWinCredBackend(false))
			if err != nil {
				t.Fatalf("NewStoreWithBackend 失败: %v", err)
			}
			return st
		},
		NewLockedVault: func(t *testing.T) ports.SecretVault {
			st, err := wincred.NewStoreWithBackend(newMemWinCredBackend(true))
			if err != nil {
				t.Fatalf("NewStoreWithBackend(locked) 失败: %v", err)
			}
			return st
		},
	})
}

func TestWinCred_ZeroValueAndTargetName(t *testing.T) {
	defer goleak.VerifyNone(t)
	var zero wincred.Store
	ref := tck.MustRef(t, "win", "key1")
	if got := wincred.TargetName(ref); got != "xops:win:key1" {
		t.Fatalf("TargetName = %q, 期望 xops:win:key1", got)
	}
	if err := zero.WithSecret(context.Background(), ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 WithSecret = %v, 期望 ErrInvalidArgument", err)
	}
}

type dropWriteWinCredBackend struct{}

func (dropWriteWinCredBackend) Read(string) ([]byte, error)                   { return nil, ports.ErrSecretNotFound }
func (dropWriteWinCredBackend) Write(string, string, *secret.SecretBox) error { return nil }
func (dropWriteWinCredBackend) Delete(string) error                           { return ports.ErrSecretNotFound }

func TestWinCred_PutAndVerifyWrapsReadbackError(t *testing.T) {
	defer goleak.VerifyNone(t)
	st, err := wincred.NewStoreWithBackend(dropWriteWinCredBackend{})
	if err != nil {
		t.Fatalf("NewStoreWithBackend 失败: %v", err)
	}
	ref := tck.MustRef(t, "win", "drop")
	err = secret.WithBytes([]byte("tok"), func(box *secret.SecretBox) error {
		return st.PutAndVerify(context.Background(), ref, box)
	})
	if !errors.Is(err, ports.ErrSecretVerifyFailed) {
		t.Fatalf("回读失败 PutAndVerify = %v, 期望 ErrSecretVerifyFailed", err)
	}
}

type legacySpyWinCredBackend struct {
	mem         *memWinCredBackend
	writeCalls  atomic.Int32
	deleteCalls atomic.Int32
}

func (b *legacySpyWinCredBackend) Read(target string) ([]byte, error) { return b.mem.Read(target) }
func (b *legacySpyWinCredBackend) Write(target, user string, box *secret.SecretBox) error {
	b.writeCalls.Add(1)
	return b.mem.Write(target, user, box)
}
func (b *legacySpyWinCredBackend) Delete(target string) error {
	b.deleteCalls.Add(1)
	return b.mem.Delete(target)
}

func TestWinCred_LegacyTargetName(t *testing.T) {
	defer goleak.VerifyNone(t)
	if got := wincred.LegacyTargetName("prod", "db-pass"); got != "xops:prod/db-pass" {
		t.Fatalf("LegacyTargetName = %q, 期望 xops:prod/db-pass", got)
	}
	for _, tc := range [][2]string{{"", "i"}, {"s", ""}, {"s\x00x", "i"}, {"s", "i\x00x"}} {
		if got := wincred.LegacyTargetName(tc[0], tc[1]); got != "" {
			t.Fatalf("LegacyTargetName(%q, %q) = %q, 期望空串", tc[0], tc[1], got)
		}
	}
}

func TestWinCred_WithLegacySecretReadOnly(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	mem := newMemWinCredBackend(false)
	mem.items["xops:legacy store/my:item"] = []byte("win-legacy-secret")
	spy := &legacySpyWinCredBackend{mem: mem}
	st, err := wincred.NewStoreWithBackend(spy)
	if err != nil {
		t.Fatalf("NewStoreWithBackend: %v", err)
	}

	if err := secret.WithBytes([]byte("win-legacy-secret"), func(want *secret.SecretBox) error {
		return st.WithLegacySecret(ctx, "legacy store", "my:item", func(got *secret.SecretBox) error {
			if !got.IsValid() || !got.Equal(want) {
				t.Fatal("WithLegacySecret 返回明文不匹配")
			}
			return nil
		})
	}); err != nil {
		t.Fatalf("WithLegacySecret 失败: %v", err)
	}
	if spy.writeCalls.Load() != 0 || spy.deleteCalls.Load() != 0 {
		t.Fatalf("WithLegacySecret 严禁修改或删除旧条目: writes=%d deletes=%d", spy.writeCalls.Load(), spy.deleteCalls.Load())
	}

	missErr := st.WithLegacySecret(ctx, "legacy store", "missing", func(*secret.SecretBox) error { return nil })
	if !errors.Is(missErr, ports.ErrNotFound) || !errors.Is(missErr, ports.ErrSecretNotFound) {
		t.Fatalf("缺失旧条目 = %v, 期望匹配 ErrNotFound/ErrSecretNotFound", missErr)
	}
	assertWinCredLegacyGuards(t, st)
}

func assertWinCredLegacyGuards(t *testing.T, st *wincred.Store) {
	t.Helper()
	ctx := context.Background()
	lockedSt, _ := wincred.NewStoreWithBackend(newMemWinCredBackend(true))
	if err := lockedSt.WithLegacySecret(ctx, "s", "i", func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("锁定态 WithLegacySecret = %v, 期望 ErrVaultLocked", err)
	}
	var nilCtx context.Context
	var zero wincred.Store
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
	if runtime.GOOS != "windows" {
		if err := wincred.NewStore().WithLegacySecret(ctx, "prod", "k1", func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("非 Windows 默认后端 WithLegacySecret = %v, 期望 ErrUnsupported", err)
		}
		if err := wincred.NewStore().ProbeAvailable(ctx); !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("非 Windows 默认后端 ProbeAvailable = %v, 期望 ErrUnsupported", err)
		}
	}
}

func TestWinCred_ProbeAvailable(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	okSt, err := wincred.NewStoreWithBackend(newMemWinCredBackend(false))
	if err != nil {
		t.Fatalf("NewStoreWithBackend(ok): %v", err)
	}
	if err := okSt.ProbeAvailable(ctx); err != nil {
		t.Fatalf("可用 WinCred ProbeAvailable = %v, 期望 nil", err)
	}

	lockedSt, err := wincred.NewStoreWithBackend(newMemWinCredBackend(true))
	if err != nil {
		t.Fatalf("NewStoreWithBackend(locked): %v", err)
	}
	if err := lockedSt.ProbeAvailable(ctx); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("锁定态 WinCred ProbeAvailable = %v, 期望 ErrVaultLocked", err)
	}

	var nilCtx context.Context
	if err := okSt.ProbeAvailable(nilCtx); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx ProbeAvailable = %v, 期望 ErrNilContext", err)
	}
	var zero wincred.Store
	if err := zero.ProbeAvailable(ctx); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 Store ProbeAvailable = %v, 期望 ErrInvalidArgument", err)
	}
}
