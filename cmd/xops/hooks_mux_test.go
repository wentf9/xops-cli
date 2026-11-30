package main

import (
	"context"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
)

// TestCheckOfflineVaultLocked_WithCoexistingExternalHelper 验证 checkOfflineVaultLocked 在同时配置
// external_helper（依赖真实 SystemProcess）与 offline_aead 离线库时：
//  1. 含锁定态口令离线库 + external_helper 共存时正常装配并返回 (true, nil)；
//  2. 仅 external_helper 或 key_file/non_interactive 离线库 + external_helper 时返回 (false, nil)。
func TestCheckOfflineVaultLocked_WithCoexistingExternalHelper(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("LockedPassphraseOfflineWithExternalHelperReturnsTrue", func(t *testing.T) {
		assertCheckOfflineLockedWithHelper(t, ctx)
	})
	t.Run("NonInteractiveOrKeyFileWithExternalHelperReturnsFalse", func(t *testing.T) {
		assertCheckOfflineKeyFileWithHelper(t, ctx)
	})
}

func assertCheckOfflineLockedWithHelper(t *testing.T, ctx context.Context) {
	t.Helper()
	_, xopsHome := setupIsolatedRootEnv(t)
	vaultDir, err := xopsHome.JoinComponent("vault_pass")
	if err != nil {
		t.Fatalf("JoinComponent(vault_pass): %v", err)
	}
	offV, err := offline.NewVault(offline.Spec{
		ScopedFS:   osfs.NewScopedRootFS(),
		RootDir:    vaultDir,
		Entropy:    sys.NewCryptoEntropy(),
		Clock:      sys.NewSystemClock(),
		StoreNames: []string{"offline"},
	})
	if err != nil {
		t.Fatalf("offline.NewVault: %v", err)
	}
	if err := secret.WithBytes([]byte("TestPass#2026!"), func(passBox *secret.SecretBox) error {
		return offV.Init(ctx, passBox)
	}); err != nil {
		t.Fatalf("offV.Init: %v", err)
	}
	if err := offV.Lock(ctx); err != nil {
		t.Fatalf("offV.Lock: %v", err)
	}

	writeConfigYAML(t, xopsHome, `version: 2
vault:
  default_store: ext_helper
  stores:
    ext_helper:
      kind: external_helper
      command: /bin/true
    offline:
      kind: offline_aead
      path: vault_pass
      unlock: passphrase
`)
	locked, err := checkOfflineVaultLocked(ctx, sys.NewSystemEnv())
	if err != nil {
		t.Fatalf("checkOfflineVaultLocked(coexisting locked offline + external_helper) 失败: %v", err)
	}
	if !locked {
		t.Fatalf("存在锁定态口令离线库时 checkOfflineVaultLocked 期望 true，实际 false")
	}
}

func assertCheckOfflineKeyFileWithHelper(t *testing.T, ctx context.Context) {
	t.Helper()
	homeDir, xopsHome := setupIsolatedRootEnv(t)
	keyDir, err := homeDir.JoinComponent("keys")
	if err != nil {
		t.Fatalf("JoinComponent(keys): %v", err)
	}
	writeOwnerOnlySecretFile(t, keyDir, "auto.key", random32Bytes(t))
	kfVaultDir, err := xopsHome.JoinComponent("vault_kf")
	if err != nil {
		t.Fatalf("JoinComponent(vault_kf): %v", err)
	}
	kfDest, err := pathalg.ParseLocalRootedDest("auto.key")
	if err != nil {
		t.Fatalf("ParseLocalRootedDest: %v", err)
	}
	seedKeyFileVault(t, ctx, kfVaultDir, keyDir, kfDest, "kf_store", "demo", "Secret#KeyFile1")

	writeConfigYAML(t, xopsHome, `version: 2
vault:
  default_store: ext_helper
  stores:
    ext_helper:
      kind: external_helper
      command: /bin/true
    kf_store:
      kind: offline_aead
      path: vault_kf
      unlock: key_file
      key_file: ~/keys/auto.key
`)
	locked, err := checkOfflineVaultLocked(ctx, sys.NewSystemEnv())
	if err != nil {
		t.Fatalf("checkOfflineVaultLocked(key_file + external_helper) 失败: %v", err)
	}
	if locked {
		t.Fatalf("仅 key_file + external_helper 时 checkOfflineVaultLocked 期望 false，实际 true")
	}
}
