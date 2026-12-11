package store_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
)

func TestYAMLInventoryStore_InitConfigLifecycle(t *testing.T) {
	defer goleak.VerifyNone(t)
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

	kcVault := &store.VaultConfigDTO{
		DefaultStore: "os_keychain",
		Stores:       map[string]store.VaultStoreDTO{"os_keychain": {Kind: "os_keychain"}},
	}
	res1, err := st.InitConfig(ctx, store.InitConfigOptions{Vault: kcVault})
	if err != nil {
		t.Fatalf("InitConfig(create): %v", err)
	}
	if res1.Revision != 1 || res1.DefaultStore != "os_keychain" || res1.StoreKind != "os_keychain" || res1.Overwritten {
		t.Fatalf("InitConfig(create) 结果异常: %+v", res1)
	}
	doc1, _, err := st.LoadDocument(ctx)
	if err != nil || doc1.Vault == nil || doc1.Vault.DefaultStore != "os_keychain" || doc1.Vault.Stores["os_keychain"].Kind != "os_keychain" {
		t.Fatalf("InitConfig 落盘文档异常: err=%v doc=%+v", err, doc1)
	}

	offVault := &store.VaultConfigDTO{
		DefaultStore: "offline",
		Stores:       map[string]store.VaultStoreDTO{"offline": {Kind: "offline_aead"}},
	}
	if _, err := st.InitConfig(ctx, store.InitConfigOptions{Vault: offVault}); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("既有文件未设 Force 期望 ErrAlreadyExists，实际=%v", err)
	}

	res2, err := st.InitConfig(ctx, store.InitConfigOptions{Vault: offVault, Force: true})
	if err != nil {
		t.Fatalf("InitConfig(force): %v", err)
	}
	if res2.Revision != 2 || res2.DefaultStore != "offline" || res2.StoreKind != "offline_aead" || !res2.Overwritten {
		t.Fatalf("InitConfig(force) 结果异常: %+v", res2)
	}
	doc2, _, err := st.LoadDocument(ctx)
	if err != nil || doc2.Vault == nil || doc2.Vault.DefaultStore != "offline" || doc2.Vault.Stores["offline"].Kind != "offline_aead" {
		t.Fatalf("InitConfig(force) 落盘文档异常: err=%v doc=%+v", err, doc2)
	}
}

func TestYAMLInventoryStore_CommitCAS_InitialVaultMaterializationAndPreservation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	kcInitial := &store.VaultConfigDTO{
		DefaultStore: "os_keychain",
		Stores:       map[string]store.VaultStoreDTO{"os_keychain": {Kind: "os_keychain"}},
	}

	rootDir1, _ := pathalg.ParseLocalDir(t.TempDir())
	st1, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS:     osfs.NewScopedRootFS(),
		RootDir:      rootDir1,
		InitialVault: kcInitial,
	})
	if err != nil {
		t.Fatalf("NewYAMLInventoryStore(1): %v", err)
	}
	snap1, err := st1.Load(ctx)
	if err != nil {
		t.Fatalf("Load(empty): %v", err)
	}
	id1, _ := inventory.ParseIdentityID("id-agent")
	u1, _ := option.ParseUsername("deploy")
	agentAuth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	ident1, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: id1, User: u1, Auth: agentAuth})
	g1, err := inventory.NewGraph(inventory.GraphSpec{Identities: []inventory.Identity{ident1}})
	if err != nil {
		t.Fatalf("NewGraph(1): %v", err)
	}
	if _, err := st1.CommitCAS(ctx, snap1.Revision(), g1); err != nil {
		t.Fatalf("CommitCAS(1): %v", err)
	}
	doc1, _, err := st1.LoadDocument(ctx)
	if err != nil || doc1.Vault == nil || doc1.Vault.DefaultStore != "os_keychain" || len(doc1.Vault.Stores) != 1 || doc1.Vault.Stores["os_keychain"].Kind != "os_keychain" {
		t.Fatalf("首次写盘应注入 os_keychain 初始配置: err=%v vault=%+v", err, doc1.Vault)
	}

	rootDir2, _ := pathalg.ParseLocalDir(t.TempDir())
	st2, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS:     osfs.NewScopedRootFS(),
		RootDir:      rootDir2,
		InitialVault: kcInitial,
	})
	if err != nil {
		t.Fatalf("NewYAMLInventoryStore(2): %v", err)
	}
	snap2, err := st2.Load(ctx)
	if err != nil {
		t.Fatalf("Load(empty 2): %v", err)
	}
	offRef, _ := secret.NewRef("offline", "db-pw")
	pwAuth, _ := inventory.NewAuthPassword(offRef)
	id2, _ := inventory.ParseIdentityID("id-pw")
	ident2, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: id2, User: u1, Auth: pwAuth})
	g2, err := inventory.NewGraph(inventory.GraphSpec{Identities: []inventory.Identity{ident2}, KnownStores: []string{"os_keychain", "offline"}})
	if err != nil {
		t.Fatalf("NewGraph(2): %v", err)
	}
	if _, err := st2.CommitCAS(ctx, snap2.Revision(), g2); err != nil {
		t.Fatalf("CommitCAS(2): %v", err)
	}
	doc2, _, err := st2.LoadDocument(ctx)
	if err != nil || doc2.Vault == nil || doc2.Vault.DefaultStore != "os_keychain" ||
		doc2.Vault.Stores["os_keychain"].Kind != "os_keychain" || doc2.Vault.Stores["offline"].Kind != "offline_aead" {
		t.Fatalf("引用 offline 首次写盘须同时保留 os_keychain 与 offline: err=%v vault=%+v", err, doc2.Vault)
	}
}
