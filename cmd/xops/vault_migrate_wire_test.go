package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"strings"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type nonControlledStubKeychain struct {
	inner *offline.Vault
}

//xops:syncclosure
//xops:borrowed
func (k *nonControlledStubKeychain) WithSecret(ctx context.Context, ref secret.Ref, fn func(*secret.SecretBox) error) error {
	if fn == nil {
		return ports.ErrNilCallback
	}
	return k.inner.WithSecret(ctx, ref, func(box *secret.SecretBox) error { return fn(box) })
}

func (k *nonControlledStubKeychain) PutAndVerify(ctx context.Context, ref secret.Ref,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	return k.inner.PutAndVerify(ctx, ref, box)
}

func (k *nonControlledStubKeychain) Delete(ctx context.Context, ref secret.Ref) error {
	return k.inner.Delete(ctx, ref)
}

func newUnlockedStubKeychain(t *testing.T, ctx context.Context) (*nonControlledStubKeychain, func()) {
	t.Helper()
	dir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir(stub keychain): %v", err)
	}
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:   osfs.NewScopedRootFS(),
		RootDir:    dir,
		Entropy:    sys.NewCryptoEntropy(),
		Clock:      sys.NewSystemClock(),
		StoreNames: []string{"os_keychain"},
	})
	if err != nil {
		t.Fatalf("offline.NewVault(stub keychain): %v", err)
	}
	if err := secret.WithBytes([]byte("StubKeychain!Pass#1"), func(pass *secret.SecretBox) error {
		return v.Init(ctx, pass)
	}); err != nil {
		t.Fatalf("Init(stub keychain): %v", err)
	}
	return &nonControlledStubKeychain{inner: v}, func() { _ = v.Lock(context.Background()) }
}

func seedPassphraseOfflineVault(t *testing.T, ctx context.Context, vaultDir pathalg.LocalDir, passText string, secrets map[string]string) {
	t.Helper()
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:   osfs.NewScopedRootFS(),
		RootDir:    vaultDir,
		Entropy:    sys.NewCryptoEntropy(),
		Clock:      sys.NewSystemClock(),
		StoreNames: []string{"offline"},
	})
	if err != nil {
		t.Fatalf("offline.NewVault(seed): %v", err)
	}
	defer func() { _ = v.Lock(context.Background()) }()
	if err := secret.WithBytes([]byte(passText), func(pass *secret.SecretBox) error {
		return v.Init(ctx, pass)
	}); err != nil {
		t.Fatalf("Init(offline): %v", err)
	}
	for item, val := range secrets {
		ref, err := secret.NewRef("offline", item)
		if err != nil {
			t.Fatalf("NewRef(%s): %v", item, err)
		}
		if err := secret.WithBytes([]byte(val), func(box *secret.SecretBox) error {
			return v.PutAndVerify(ctx, ref, box)
		}); err != nil {
			t.Fatalf("PutAndVerify(%s): %v", ref, err)
		}
	}
}

type wiredMigrateTestHarness struct {
	rt       *wiredRuntime
	keychain *nonControlledStubKeychain
	catalog  *i18n.Catalog
}

func wireMigrateCLIHarness(
	t *testing.T,
	ctx context.Context,
	kc *nonControlledStubKeychain,
	opts cli.EngineInitOptions,
) *wiredMigrateTestHarness {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	stack := newShutdownStack(defaultShutdownGrace)
	engCfg, extras, err := assembleHostAdapters(ctx, opts, runtimeModeCLI, strings.NewReader(""), io.Discard, cat.For(domi18n.LocaleEn), stack)
	if err != nil {
		_ = stack.Close(ctx)
		t.Fatalf("assembleHostAdapters: %v", err)
	}
	_ = extras.vaultRouter.Close()
	invStore, ok := engCfg.Storage.InventoryStore.(*store.YAMLInventoryStore)
	if !ok {
		_ = stack.Close(ctx)
		t.Fatalf("InventoryStore 类型失配: %T", engCfg.Storage.InventoryStore)
	}
	doc, _, err := invStore.LoadDocument(ctx)
	if err != nil {
		_ = stack.Close(ctx)
		t.Fatalf("LoadDocument: %v", err)
	}
	wv, err := buildVaultAdapters(ctx, doc.Vault, doc.Inventory.KnownStores, vaultWireDeps{
		ScopedFS:        engCfg.Runtime.ScopedFS,
		StateDir:        extras.stateDir,
		HomeDir:         extras.homeDir,
		Clock:           engCfg.Runtime.Clock,
		Env:             engCfg.Runtime.Env,
		Entropy:         engCfg.Runtime.Entropy,
		Proc:            engCfg.Runtime.Process,
		Mode:            runtimeModeCLI,
		NewOSKeychain:   func(ports.EnvPort, ports.Entropy) (ports.SecretVault, error) { return kc, nil },
		ProbeOSKeychain: func(context.Context, ports.SecretVault) error { return nil },
	})
	if err != nil {
		_ = stack.Close(ctx)
		t.Fatalf("buildVaultAdapters(stub): %v", err)
	}
	applyWiredVault(&engCfg, &extras, wv)
	stack.Add("vault_stub", func(context.Context) error { return wv.Router.Close() })
	configureCLIInteractionPolicy(&engCfg, extras.interaction, opts, strings.NewReader(""), io.Discard, io.Discard, true)

	if engCfg.Vault.DefaultStoreSyncer == nil {
		_ = stack.Close(ctx)
		t.Fatal("assembleHostAdapters 必须注入 Vault.DefaultStoreSyncer")
	}
	eng, err := engine.New(engCfg)
	if err != nil {
		_ = stack.Close(ctx)
		t.Fatalf("engine.New: %v", err)
	}
	stack.Add("engine", eng.Close)
	if _, err := eng.ReconcileCrashedAudits(ctx); err != nil {
		_ = stack.Close(ctx)
		t.Fatalf("ReconcileCrashedAudits: %v", err)
	}
	rt := &wiredRuntime{engine: eng, engineCfg: engCfg, hostExtras: extras, shutdown: stack}
	return &wiredMigrateTestHarness{rt: rt, keychain: kc, catalog: cat}
}

func (h *wiredMigrateTestHarness) Close(t *testing.T) {
	t.Helper()
	if h == nil || h.rt == nil {
		return
	}
	if err := h.rt.Close(context.Background()); err != nil {
		t.Errorf("rt.Close: %v", err)
	}
	h.rt = nil
}

func (h *wiredMigrateTestHarness) runCLI(t *testing.T, ctx context.Context, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	app, err := cli.NewApp(cli.AppConfig{
		BuildInfo:     currentBuildInfo(),
		Catalog:       h.catalog,
		DefaultLocale: domi18n.LocaleEn,
		Stdin:         strings.NewReader(""),
		Stdout:        &stdout,
		Stderr:        &stderr,
		EngineFactory: func(context.Context, cli.EngineInitOptions) (cli.EngineHandle, error) {
			eh := cli.NewEngineHandle(h.rt.engine)
			eh.Close = func(context.Context) error { return nil }
			return eh, nil
		},
	})
	if err != nil {
		t.Fatalf("cli.NewApp: %v", err)
	}
	code := app.Run(ctx, args)
	return code, stdout.String(), stderr.String()
}

func assertVaultSecretEquals(t *testing.T, ctx context.Context, v ports.SecretVault, ref secret.Ref, want string) {
	t.Helper()
	matched := false
	err := v.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
		return secret.WithBytes([]byte(want), func(exp *secret.SecretBox) error {
			matched = box.IsValid() && box.Equal(exp)
			return nil
		})
	})
	if err != nil || !matched {
		t.Fatalf("验证凭据 %s 失败: err=%v matched=%v", ref, err, matched)
	}
}

func TestVaultMigrateWireE2E_OfflineToOSKeychainDryRunLiveDeleteAndSetDefault(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	_, xopsHome := setupIsolatedRootEnv(t)

	vaultDir, err := xopsHome.JoinComponent("vault")
	if err != nil {
		t.Fatalf("JoinComponent(vault): %v", err)
	}
	const masterPass = "MasterPass!Migrate#2026"
	seedPassphraseOfflineVault(t, ctx, vaultDir, masterPass, map[string]string{
		"web-pw":  "LoginSecret!111",
		"sudo-pw": "SudoSecret!222",
	})
	writeConfigYAML(t, xopsHome, `version: 2
revision: 1
policy:
  cli_default: direct_operator
inventory:
  hosts:
    host-web:
      address: 192.0.2.10
      port: 22
  identities:
    id-ops:
      user: deploy
      auth:
        kind: password
        password_ref:
          store: offline
          item: web-pw
  nodes:
    node-web:
      host: host-web
      identity: id-ops
      privilege:
        method: sudo
      privilege_password_ref:
        store: offline
        item: sudo-pw
`)

	kc, closeKC := newUnlockedStubKeychain(t, ctx)
	defer closeKC()
	h := wireMigrateCLIHarness(t, ctx, kc, cli.EngineInitOptions{JSONOut: true})
	defer h.Close(t)

	code, dryOut, dryErr := h.runCLI(t, ctx, "creds", "migrate", "--from", "offline", "--to", "os_keychain", "--dry-run", "--json")
	if code != 0 || dryErr != "" {
		t.Fatalf("locked dry-run 应成功: code=%d stdout=%q stderr=%q", code, dryOut, dryErr)
	}
	var dryView map[string]any
	if err := jsonv2.Unmarshal([]byte(dryOut), &dryView); err != nil ||
		dryView["ok"] != true || dryView["dry_run"] != true || dryView["source_ref_count"] != float64(2) || dryView["committed"] != false {
		t.Fatalf("dry-run JSON 失配: err=%v view=%+v", err, dryView)
	}

	code, lockOut, _ := h.runCLI(t, ctx, "creds", "migrate", "--from", "offline", "--to", "os_keychain", "--json")
	if code != 1 {
		t.Fatalf("锁定且非交互态正式迁移应失败关闭(exit=1): code=%d out=%q", code, lockOut)
	}
	var lockEnv map[string]any
	if err := jsonv2.Unmarshal([]byte(lockOut), &lockEnv); err != nil || lockEnv["ok"] != false || lockEnv["error_code"] != "interaction_unavailable" {
		t.Fatalf("锁定态非交互迁移错误信封失配: err=%v env=%+v", err, lockEnv)
	}

	ctrl, err := h.rt.engineCfg.Vault.ControlRouter.ControlFor("offline")
	if err != nil {
		t.Fatalf("ControlFor(offline): %v", err)
	}
	if err := secret.WithBytes([]byte(masterPass), func(pass *secret.SecretBox) error {
		return ctrl.Unlock(ctx, pass)
	}); err != nil {
		t.Fatalf("Unlock(offline): %v", err)
	}
	code, liveOut, liveErr := h.runCLI(t, ctx, "creds", "migrate", "--from", "offline", "--to", "os_keychain", "--delete-source", "--set-default", "--json")
	if code != 0 || liveErr != "" {
		t.Fatalf("live migrate 失败: code=%d stdout=%q stderr=%q", code, liveOut, liveErr)
	}
	assertLiveMigrationVerified(t, ctx, h, liveOut, xopsHome)
}

func assertLiveMigrationVerified(t *testing.T, ctx context.Context, h *wiredMigrateTestHarness, liveOut string, xopsHome pathalg.LocalDir) {
	t.Helper()
	var res struct {
		OK                 bool   `json:"ok"`
		Committed          bool   `json:"committed"`
		ConfigSynced       bool   `json:"config_synced"`
		DefaultStore       string `json:"default_store"`
		SourceRefCount     int    `json:"source_ref_count"`
		MigratedCount      int    `json:"migrated_count"`
		RewrittenRefCount  int    `json:"rewritten_ref_count"`
		SourceDeletedCount int    `json:"source_deleted_count"`
		Items              []struct {
			SourceRef     string `json:"source_ref"`
			TargetRef     string `json:"target_ref"`
			Copied        bool   `json:"copied"`
			SourceDeleted bool   `json:"source_deleted"`
		} `json:"items"`
	}
	if err := jsonv2.Unmarshal([]byte(liveOut), &res); err != nil {
		t.Fatalf("Unmarshal live JSON: %v raw=%q", err, liveOut)
	}
	if !res.OK || !res.Committed || !res.ConfigSynced || res.DefaultStore != "os_keychain" ||
		res.SourceRefCount != 2 || res.MigratedCount != 2 || res.RewrittenRefCount != 2 || res.SourceDeletedCount != 2 || len(res.Items) != 2 {
		t.Fatalf("live migrate 结果失配: %+v", res)
	}
	wantBySrc := map[string]string{
		"offline/web-pw":  "LoginSecret!111",
		"offline/sudo-pw": "SudoSecret!222",
	}
	for _, it := range res.Items {
		assertMigratedItemSecrets(t, ctx, h, it.SourceRef, it.TargetRef, it.Copied, it.SourceDeleted, wantBySrc)
	}
	assertMigratedConfigAndNoop(t, ctx, h, xopsHome)
}

func assertMigratedItemSecrets(
	t *testing.T,
	ctx context.Context,
	h *wiredMigrateTestHarness,
	srcRaw, dstRaw string,
	copied, sourceDeleted bool,
	wantBySrc map[string]string,
) {
	t.Helper()
	if !copied || !sourceDeleted {
		t.Fatalf("条目状态失配: src=%s dst=%s copied=%v deleted=%v", srcRaw, dstRaw, copied, sourceDeleted)
	}
	dstRef, err := secret.ParseRef(dstRaw)
	if err != nil || dstRef.Store() != "os_keychain" {
		t.Fatalf("目标引用非法: %q err=%v", dstRaw, err)
	}
	assertVaultSecretEquals(t, ctx, h.keychain, dstRef, wantBySrc[srcRaw])
	srcRef, _ := secret.ParseRef(srcRaw)
	if err := h.rt.vaultRouter.WithSecret(ctx, srcRef, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("源凭据 %s 应已被删除，实际=%v", srcRef, err)
	}
}

func assertMigratedConfigAndNoop(t *testing.T, ctx context.Context, h *wiredMigrateTestHarness, xopsHome pathalg.LocalDir) {
	t.Helper()
	st, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{ScopedFS: osfs.NewScopedRootFS(), RootDir: xopsHome})
	if err != nil {
		t.Fatalf("NewYAMLInventoryStore: %v", err)
	}
	doc, snap, err := st.LoadDocument(ctx)
	if err != nil {
		t.Fatalf("LoadDocument: %v", err)
	}
	if doc.Vault == nil || doc.Vault.DefaultStore != "os_keychain" ||
		doc.Vault.Stores["offline"].Kind != "offline_aead" || doc.Vault.Stores["os_keychain"].Kind != "os_keychain" {
		t.Fatalf("config.yaml vault 物化失配: %+v", doc.Vault)
	}
	if doc.Policy == nil || doc.Policy.CLIDefault != "direct_operator" {
		t.Fatalf("policy 段未保留: %+v", doc.Policy)
	}
	if left := snap.Graph().FindStoreReferences("offline"); len(left) != 0 {
		t.Fatalf("offline 引用未清空: %+v", left)
	}
	if moved := snap.Graph().FindStoreReferences("os_keychain"); len(moved) != 2 {
		t.Fatalf("os_keychain 引用数期望 2，实际=%d", len(moved))
	}

	code, noopOut, noopErr := h.runCLI(t, ctx, "creds", "migrate", "--from", "offline", "--to", "os_keychain", "--json")
	if code != 0 || noopErr != "" || !strings.Contains(noopOut, `"source_ref_count":0`) {
		t.Fatalf("重复迁移 0-ref 路径失配: code=%d out=%q err=%q", code, noopOut, noopErr)
	}
	h.Close(t)
	assertZeroRemainingLocks(t, xopsHome)
}

func TestVaultMigrateWireE2E_HeadlessKeyFileAutoUnlockMigration(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	homeDir, xopsHome := setupIsolatedRootEnv(t)

	keyDir, err := homeDir.JoinComponent("keys")
	if err != nil {
		t.Fatalf("JoinComponent(keys): %v", err)
	}
	writeOwnerOnlySecretFile(t, keyDir, "migrate.key", random32Bytes(t))
	kfVaultDir, err := xopsHome.JoinComponent("vault_kf")
	if err != nil {
		t.Fatalf("JoinComponent(vault_kf): %v", err)
	}
	kfDest, _ := pathalg.ParseLocalRootedDest("migrate.key")
	seedKeyFileVault(t, ctx, kfVaultDir, keyDir, kfDest, "offline", "auto-pw", "Headless!KeyFile#777")

	writeConfigYAML(t, xopsHome, `version: 2
revision: 1
vault:
  default_store: offline
  stores:
    offline:
      kind: offline_aead
      path: vault_kf
      unlock: key_file
      key_file: ~/keys/migrate.key
    os_keychain:
      kind: os_keychain
policy:
  cli_default: direct_operator
inventory:
  hosts:
    host-kf:
      address: 192.0.2.30
      port: 22
  identities:
    id-kf:
      user: ops
      auth:
        kind: password
        password_ref:
          store: offline
          item: auto-pw
  nodes:
    node-kf:
      host: host-kf
      identity: id-kf
`)

	kc, closeKC := newUnlockedStubKeychain(t, ctx)
	defer closeKC()
	h := wireMigrateCLIHarness(t, ctx, kc, cli.EngineInitOptions{JSONOut: true})
	defer h.Close(t)

	code, out, errOut := h.runCLI(t, ctx, "creds", "migrate", "--from", "offline", "--to", "os_keychain", "--delete-source", "--set-default", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("headless key_file migrate 失败: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	var res struct {
		OK            bool   `json:"ok"`
		Committed     bool   `json:"committed"`
		ConfigSynced  bool   `json:"config_synced"`
		DefaultStore  string `json:"default_store"`
		MigratedCount int    `json:"migrated_count"`
		Items         []struct {
			TargetRef string `json:"target_ref"`
		} `json:"items"`
	}
	if err := jsonv2.Unmarshal([]byte(out), &res); err != nil || !res.OK || !res.Committed || !res.ConfigSynced ||
		res.DefaultStore != "os_keychain" || res.MigratedCount != 1 || len(res.Items) != 1 {
		t.Fatalf("headless key_file migrate JSON 失配: err=%v res=%+v raw=%q", err, res, out)
	}
	dstRef, err := secret.ParseRef(res.Items[0].TargetRef)
	if err != nil {
		t.Fatalf("ParseRef: %v", err)
	}
	assertVaultSecretEquals(t, ctx, kc, dstRef, "Headless!KeyFile#777")
	h.Close(t)
	assertZeroRemainingLocks(t, xopsHome)
}
