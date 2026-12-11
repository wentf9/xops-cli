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

func mustLoadVaultSyncDoc(t *testing.T, ctx context.Context, st *store.YAMLInventoryStore, wantRev uint64, wantDefault string) store.ConfigDocument {
	t.Helper()
	doc, _, err := st.LoadDocument(ctx)
	if err != nil {
		t.Fatalf("LoadDocument: %v", err)
	}
	if doc.Revision != wantRev || doc.Vault == nil || doc.Vault.DefaultStore != wantDefault {
		t.Fatalf("文档修订号或 default_store 失配: got=(rev=%d, vault=%+v) want=(rev=%d, default=%q)",
			doc.Revision, doc.Vault, wantRev, wantDefault)
	}
	return doc
}

func TestYAMLInventoryStore_SyncVaultDefaultStore_ImplicitMaterializationAndIdempotency(t *testing.T) {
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

	if err := st.SyncVaultDefaultStore(ctx, "corp"); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("空 stores 下未知目标存储应返回 ErrNotFound，实际=%v", err)
	}

	if err := st.SyncVaultDefaultStore(ctx, "os_keychain"); err != nil {
		t.Fatalf("SyncVaultDefaultStore(os_keychain): %v", err)
	}
	doc1 := mustLoadVaultSyncDoc(t, ctx, st, 1, "os_keychain")
	if doc1.Vault.Stores["offline"].Kind != "offline_aead" || doc1.Vault.Stores["os_keychain"].Kind != "os_keychain" {
		t.Fatalf("须同时物化 offline 与 os_keychain: %+v", doc1.Vault.Stores)
	}

	if err := st.SyncVaultDefaultStore(ctx, "os_keychain"); err != nil {
		t.Fatalf("SyncVaultDefaultStore(idempotent): %v", err)
	}
	mustLoadVaultSyncDoc(t, ctx, st, 1, "os_keychain")

	if err := st.SyncVaultDefaultStore(ctx, "offline"); err != nil {
		t.Fatalf("SyncVaultDefaultStore(offline): %v", err)
	}
	doc3 := mustLoadVaultSyncDoc(t, ctx, st, 2, "offline")
	if len(doc3.Vault.Stores) != 2 {
		t.Fatalf("切回 offline 后 stores 数量异常: %+v", doc3.Vault.Stores)
	}
}

func TestYAMLInventoryStore_SyncVaultDefaultStore_ExplicitStoresPreservationAndRejections(t *testing.T) {
	ctx := context.Background()
	fsPort := osfs.NewScopedRootFS()
	rootDir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	cfgDest, _ := pathalg.ParseLocalRootedDest("config.yaml")
	seedYAML := `version: 2
revision: 7
vault:
  default_store: corp
  remember_prompted: ask
  stores:
    corp:
      kind: offline_aead
      path: vault_corp
      unlock: passphrase
    keychain:
      kind: os_keychain
    disabled:
      kind: none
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

	assertSyncVaultDefaultStoreInvalidCases(t, ctx, st)

	if err := st.SyncVaultDefaultStore(ctx, "corp"); err != nil {
		t.Fatalf("SyncVaultDefaultStore(corp idempotent): %v", err)
	}
	mustLoadVaultSyncDoc(t, ctx, st, 7, "corp")

	if err := st.SyncVaultDefaultStore(ctx, "keychain"); err != nil {
		t.Fatalf("SyncVaultDefaultStore(keychain): %v", err)
	}
	doc := mustLoadVaultSyncDoc(t, ctx, st, 8, "keychain")
	if doc.Vault.RememberPrompted != "ask" || doc.Policy == nil || doc.Policy.CLIDefault != "strict" {
		t.Fatalf("RememberPrompted 或 Policy 段未保留: vault=%+v policy=%+v", doc.Vault, doc.Policy)
	}
	if doc.Vault.Stores["corp"].Path != "vault_corp" || doc.Vault.Stores["disabled"].Kind != "none" {
		t.Fatalf("既有 stores 条目未完整保留: %+v", doc.Vault.Stores)
	}
}

func assertSyncVaultDefaultStoreInvalidCases(t *testing.T, ctx context.Context, st *store.YAMLInventoryStore) {
	t.Helper()
	var nilCtx context.Context
	cases := []struct {
		name  string
		ctx   context.Context
		store string
		want  error
	}{
		{"nil ctx", nilCtx, "keychain", ports.ErrNilContext},
		{"empty store", ctx, "", ports.ErrInvalidArgument},
		{"whitespace store", ctx, "   ", ports.ErrInvalidArgument},
		{"invalid ref segment", ctx, "bad/store", ports.ErrInvalidArgument},
		{"unknown store", ctx, "missing", ports.ErrNotFound},
		{"none kind store", ctx, "disabled", ports.ErrInvalidArgument},
	}
	for _, tc := range cases {
		if err := st.SyncVaultDefaultStore(tc.ctx, tc.store); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
}
