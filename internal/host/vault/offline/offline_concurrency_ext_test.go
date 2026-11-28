package offline_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"go.uber.org/goleak"
)

// TestOfflineVault_ConcurrentKeyFileLifecycleNoRace 在 -race 下并发压测 InitWithKeyFile / Init(nil) /
// Unlock / UnlockWithKeyFile / Status / WithSecret，验证 snapshotStoreNames() 与 unlockKeyFile 直接返回
// cipher.AEAD 彻底消除 v.storeNames 读写竞态与解锁后再加锁窗口。
func TestOfflineVault_ConcurrentKeyFileLifecycleNoRace(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	kd, kn, _ := writeKeyFileInSandbox(t, bytes.Repeat([]byte{0xD4}, offline.KeyFileBytes))
	vaultDir := newFreshVaultDir(t)
	v := newKeyFileVault(t, vaultDir, kd, kn, nil, 0, false)
	ref := tck.MustRef(t, "offline", "race-item")

	// 1. 冷库竞态：并发 InitWithKeyFile / Init(nil) 与 Unlock / Status 零数据竞争。
	if err := runColdKeyFileRace(ctx, v); err != nil {
		t.Fatalf("冷库并发 Init/Unlock/Status 失败: %v", err)
	}

	// 2. 已初始化库：写入测试凭据并从冷态并发执行 WithSecret 自动解锁、Unlock、Status 与重复 Init。
	if err := v.Unlock(ctx, nil); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	putSecret(t, v, ref, "concurrent-kf-secret")

	vCold := newKeyFileVault(t, vaultDir, kd, kn, nil, 0, false)
	if err := runHotKeyFileRace(ctx, vCold, ref, "concurrent-kf-secret"); err != nil {
		t.Fatalf("热库并发 WithSecret/Unlock/Status/InitWithKeyFile 失败: %v", err)
	}
}

func runColdKeyFileRace(ctx context.Context, v *offline.Vault) error {
	return conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for i := range 6 {
			idx := i
			if err := n.Go(func(gCtx context.Context) error { return stepColdKeyFileWorker(gCtx, v, idx) }); err != nil {
				return err
			}
		}
		for range 4 {
			if err := n.Go(func(gCtx context.Context) error { return stepStatusLoop(gCtx, v, 8) }); err != nil {
				return err
			}
		}
		return nil
	})
}

func stepColdKeyFileWorker(ctx context.Context, v *offline.Vault, idx int) error {
	switch idx % 3 {
	case 0:
		return ignoreErr(v.InitWithKeyFile(ctx), ports.ErrAlreadyExists)
	case 1:
		return ignoreErr(v.Init(ctx, nil), ports.ErrAlreadyExists)
	default:
		return ignoreErr(v.Unlock(ctx, nil), ports.ErrNotFound)
	}
}

func runHotKeyFileRace(ctx context.Context, v *offline.Vault, ref secret.Ref, want string) error {
	return conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for range 4 {
			if err := n.Go(func(gCtx context.Context) error { return stepHotSecretReader(gCtx, v, ref, want) }); err != nil {
				return err
			}
		}
		for i := range 4 {
			idx := i
			if err := n.Go(func(gCtx context.Context) error { return stepHotControlWorker(gCtx, v, idx) }); err != nil {
				return err
			}
		}
		return nil
	})
}

func stepHotSecretReader(ctx context.Context, v *offline.Vault, ref secret.Ref, want string) error {
	for range 6 {
		if err := verifyVaultSecretOnce(ctx, v, ref, want); err != nil {
			return err
		}
	}
	return nil
}

func verifyVaultSecretOnce(ctx context.Context, v *offline.Vault, ref secret.Ref, want string) error {
	return v.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
		return secret.WithBytes([]byte(want), func(wantBox *secret.SecretBox) error {
			if !box.Equal(wantBox) {
				return errors.New("concurrent secret mismatch")
			}
			return nil
		})
	})
}

func stepHotControlWorker(ctx context.Context, v *offline.Vault, idx int) error {
	for range 6 {
		if err := stepHotControlOnce(ctx, v, idx); err != nil {
			return err
		}
	}
	return nil
}

func stepHotControlOnce(ctx context.Context, v *offline.Vault, idx int) error {
	switch idx % 3 {
	case 0:
		return v.UnlockWithKeyFile(ctx)
	case 1:
		_, err := v.Status(ctx)
		return err
	default:
		if err := v.InitWithKeyFile(ctx); !errors.Is(err, ports.ErrAlreadyExists) {
			return errors.New("expected ErrAlreadyExists during concurrent InitWithKeyFile")
		}
		return nil
	}
}

// TestOfflineVault_ConcurrentPassphraseInitUnlockStatusNoRace 验证 passphrase 模式下并发 Init / Unlock / Status 零数据竞争。
func TestOfflineVault_ConcurrentPassphraseInitUnlockStatusNoRace(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	v := newTestOfflineVault(t, newFreshVaultDir(t), false)

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for i := range 4 {
			idx := i
			if gErr := n.Go(func(gCtx context.Context) error { return stepPassphraseWorker(gCtx, v, idx) }); gErr != nil {
				return gErr
			}
		}
		for range 2 {
			if gErr := n.Go(func(gCtx context.Context) error { return stepStatusLoop(gCtx, v, 6) }); gErr != nil {
				return gErr
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("passphrase 并发 Init/Unlock/Status 失败: %v", err)
	}
}

func stepPassphraseWorker(ctx context.Context, v *offline.Vault, idx int) error {
	return secret.WithBytes([]byte("concurrent-pass"), func(pass *secret.SecretBox) error {
		if idx%2 == 0 {
			return ignoreErr(v.Init(ctx, pass), ports.ErrAlreadyExists)
		}
		return ignoreErr(v.Unlock(ctx, pass), ports.ErrNotFound)
	})
}

func stepStatusLoop(ctx context.Context, v *offline.Vault, rounds int) error {
	for range rounds {
		if _, err := v.Status(ctx); err != nil {
			return err
		}
	}
	return nil
}

func ignoreErr(err, allowed error) error {
	if err != nil && !errors.Is(err, allowed) {
		return err
	}
	return nil
}
