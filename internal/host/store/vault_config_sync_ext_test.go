package store_test

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
)

func TestYAMLInventoryStore_SyncVaultUnlockMode_MaterializeAndRoundTrip(t *testing.T) {
	ctx := context.Background()
	rootDir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	st, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: osfs.NewScopedRootFS(),
		RootDir:  rootDir,
	})
	if err != nil {
		t.Fatalf("NewYAMLInventoryStore: %v", err)
	}

	// 1. 尚无 config.yaml 时，空 storeName 自动归并并物化隐式默认 "offline" 离线库为 key_file。
	if err := st.SyncVaultUnlockMode(ctx, "", ports.VaultUnlockModeKeyFile, "/tmp/xops/vault.key"); err != nil {
		t.Fatalf("SyncVaultUnlockMode(default->key_file): %v", err)
	}
	doc1, _, err := st.LoadDocument(ctx)
	if err != nil {
		t.Fatalf("LoadDocument(1): %v", err)
	}
	if doc1.Revision != 1 || doc1.Vault == nil || doc1.Vault.DefaultStore != "offline" {
		t.Fatalf("物化默认离线库失败: rev=%d vault=%+v", doc1.Revision, doc1.Vault)
	}
	off1 := doc1.Vault.Stores["offline"]
	if off1.Kind != "offline_aead" || off1.Unlock != "key_file" || off1.KeyFile != "/tmp/xops/vault.key" {
		t.Fatalf("offline 存储字段异常: %+v", off1)
	}

	// 2. 切回 passphrase 时必须清空 key_file 并递增 Revision。
	if err := st.SyncVaultUnlockMode(ctx, "offline", ports.VaultUnlockModePassphrase, ""); err != nil {
		t.Fatalf("SyncVaultUnlockMode(offline->passphrase): %v", err)
	}
	doc2, _, err := st.LoadDocument(ctx)
	if err != nil {
		t.Fatalf("LoadDocument(2): %v", err)
	}
	if doc2.Revision != 2 {
		t.Fatalf("期望 Revision=2，实际=%d", doc2.Revision)
	}
	off2 := doc2.Vault.Stores["offline"]
	if off2.Unlock != "passphrase" || off2.KeyFile != "" {
		t.Fatalf("切回 passphrase 须清空 key_file: %+v", off2)
	}
}

func TestYAMLInventoryStore_SyncVaultUnlockMode_PreservesOtherSectionsAndRejectsInvalid(t *testing.T) {
	ctx := context.Background()
	rootDir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	fsPort := osfs.NewScopedRootFS()
	cfgDest, _ := pathalg.ParseLocalRootedDest("config.yaml")
	seedYAML := `version: 2
revision: 5
vault:
  default_store: corp
  stores:
    corp:
      kind: offline_aead
      path: vault_corp
      unlock: passphrase
    keychain:
      kind: os_keychain
policy:
  cli_default: strict
`
	if err := fsPort.WithRoot(rootDir, func(root ports.RootHandle) error {
		return root.CreateExclusive(cfgDest, 0o600, func(w io.Writer) error {
			_, wErr := w.Write([]byte(seedYAML))
			return wErr
		})
	}); err != nil {
		t.Fatalf("seed config.yaml: %v", err)
	}

	st, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{ScopedFS: fsPort, RootDir: rootDir})
	if err != nil {
		t.Fatalf("NewYAMLInventoryStore: %v", err)
	}

	assertSyncVaultUnlockModeInvalidCases(t, ctx, st)

	// 正常更新 corp -> key_file，并验证保留 path、keychain 与 policy 段。
	if err := st.SyncVaultUnlockMode(ctx, "corp", ports.VaultUnlockModeKeyFile, "/etc/xops/corp.key"); err != nil {
		t.Fatalf("SyncVaultUnlockMode(corp->key_file): %v", err)
	}
	doc, _, err := st.LoadDocument(ctx)
	if err != nil {
		t.Fatalf("LoadDocument: %v", err)
	}
	if doc.Revision != 6 || doc.Policy == nil || doc.Policy.CLIDefault != "strict" {
		t.Fatalf("Policy 段或 Revision 未保留: rev=%d policy=%+v", doc.Revision, doc.Policy)
	}
	corp := doc.Vault.Stores["corp"]
	if corp.Path != "vault_corp" || corp.Unlock != "key_file" || corp.KeyFile != "/etc/xops/corp.key" {
		t.Fatalf("corp 存储更新异常: %+v", corp)
	}
	if doc.Vault.Stores["keychain"].Kind != "os_keychain" {
		t.Fatalf("既有 keychain 存储丢失: %+v", doc.Vault.Stores)
	}
}

func assertSyncVaultUnlockModeInvalidCases(t *testing.T, ctx context.Context, st *store.YAMLInventoryStore) {
	t.Helper()
	var nilCtx context.Context
	cases := []struct {
		name  string
		ctx   context.Context
		store string
		mode  ports.VaultUnlockMode
		kf    string
		want  error
	}{
		{"nil ctx", nilCtx, "corp", ports.VaultUnlockModePassphrase, "", ports.ErrNilContext},
		{"invalid mode", ctx, "corp", ports.VaultUnlockModeInvalid, "", ports.ErrInvalidArgument},
		{"key_file missing path", ctx, "corp", ports.VaultUnlockModeKeyFile, "", ports.ErrInvalidArgument},
		{"passphrase with key_file", ctx, "corp", ports.VaultUnlockModePassphrase, "/tmp/k", ports.ErrInvalidArgument},
		{"unknown store", ctx, "unknown", ports.VaultUnlockModePassphrase, "", ports.ErrNotFound},
		{"non offline store", ctx, "keychain", ports.VaultUnlockModePassphrase, "", ports.ErrInvalidArgument},
	}
	for _, tc := range cases {
		if err := st.SyncVaultUnlockMode(tc.ctx, tc.store, tc.mode, tc.kf); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestSyncVaultUnlockMode_ImplicitOfflinePreservesOSKeychain(t *testing.T) {
	ctx := context.Background()
	fsPort := osfs.NewScopedRootFS()
	rootDir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	cfgDest, _ := pathalg.ParseLocalRootedDest("config.yaml")
	if err := fsPort.WithRoot(rootDir, func(root ports.RootHandle) error {
		return root.CreateExclusive(cfgDest, 0o600, func(w io.Writer) error {
			_, wErr := w.Write([]byte("version: 2\nrevision: 1\nvault:\n  default_store: os_keychain\n"))
			return wErr
		})
	}); err != nil {
		t.Fatalf("seed config.yaml: %v", err)
	}
	st, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{ScopedFS: fsPort, RootDir: rootDir})
	if err != nil {
		t.Fatalf("NewYAMLInventoryStore: %v", err)
	}
	if err := st.SyncVaultUnlockMode(ctx, "offline", ports.VaultUnlockModeKeyFile, "/tmp/offline.key"); err != nil {
		t.Fatalf("SyncVaultUnlockMode(offline->key_file): %v", err)
	}
	doc, _, err := st.LoadDocument(ctx)
	if err != nil {
		t.Fatalf("LoadDocument: %v", err)
	}
	if doc.Vault.DefaultStore != "os_keychain" {
		t.Fatalf("default_store 必须保留 os_keychain，实际=%q", doc.Vault.DefaultStore)
	}
	if doc.Vault.Stores["os_keychain"].Kind != "os_keychain" {
		t.Fatalf("显式落盘默认 offline 时必须同步保留隐式 os_keychain: %+v", doc.Vault.Stores)
	}
	if doc.Vault.Stores["offline"].Unlock != "key_file" || doc.Vault.Stores["offline"].KeyFile != "/tmp/offline.key" {
		t.Fatalf("offline 配置更新失配: %+v", doc.Vault.Stores["offline"])
	}
}
