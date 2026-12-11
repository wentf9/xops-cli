package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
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
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestDefaultVaultSelection_PrefersOSKeychainAndFallsBackToOffline(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	homeDir, stateDir := setupIsolatedRootEnv(t)

	baseDeps := vaultWireDeps{
		ScopedFS: osfs.NewScopedRootFS(),
		StateDir: stateDir,
		HomeDir:  homeDir,
		Clock:    sys.NewSystemClock(),
		Env:      sys.NewHomeAwareEnv(sys.NewSystemEnv()),
		Entropy:  sys.NewCryptoEntropy(),
		Proc:     sys.NewSystemProcess(),
		Mode:     runtimeModeCLI,
		NewOSKeychain: func(ports.EnvPort, ports.Entropy) (ports.SecretVault, error) {
			return &spyKeychainVault{err: ports.ErrSecretNotFound}, nil
		},
	}

	availDeps := baseDeps
	availDeps.ProbeOSKeychain = func(context.Context, ports.SecretVault) error { return nil }
	wKC, err := buildDefaultVaultAdapters(ctx, "", nil, availDeps)
	if err != nil {
		t.Fatalf("BuildDefaultVaultAdapters(available): %v", err)
	}
	defer func() { _ = wKC.Router.Close() }()
	if wKC.DefaultStore != "os_keychain" || wKC.Control != nil || !wKC.RequireExplicitStore {
		t.Fatalf("可用系统钥匙串期望默认 os_keychain+Control=nil+RequireExplicit=true, 实际=%+v", wKC)
	}

	unavailDeps := baseDeps
	unavailDeps.ProbeOSKeychain = func(context.Context, ports.SecretVault) error { return ports.ErrUnsupported }
	wOff, err := buildDefaultVaultAdapters(ctx, "", nil, unavailDeps)
	if err != nil {
		t.Fatalf("BuildDefaultVaultAdapters(unavailable): %v", err)
	}
	defer func() { _ = wOff.Router.Close() }()
	if wOff.DefaultStore != "offline" || wOff.Control == nil || wOff.RequireExplicitStore {
		t.Fatalf("不可用系统钥匙串期望自动回退 offline+Control!=nil+RequireExplicit=false, 实际=%+v", wOff)
	}

	dualCfg := &store.VaultConfigDTO{
		Stores: map[string]store.VaultStoreDTO{
			"os_keychain": {Kind: "os_keychain"},
			"offline":     {Kind: "offline_aead", Path: "vault_dual"},
		},
	}
	wDualKC, err := buildConfiguredVaultAdapters(ctx, dualCfg, nil, availDeps)
	if err != nil {
		t.Fatalf("BuildConfiguredVaultAdapters(dual avail): %v", err)
	}
	defer func() { _ = wDualKC.Router.Close() }()
	if wDualKC.DefaultStore != "os_keychain" || !wDualKC.RequireExplicitStore {
		t.Fatalf("双库省略 default_store 在钥匙串可用时应选 os_keychain: %+v", wDualKC)
	}

	wDualOff, err := buildConfiguredVaultAdapters(ctx, dualCfg, nil, unavailDeps)
	if err != nil {
		t.Fatalf("BuildConfiguredVaultAdapters(dual unavail): %v", err)
	}
	defer func() { _ = wDualOff.Router.Close() }()
	if wDualOff.DefaultStore != "offline" || wDualOff.RequireExplicitStore {
		t.Fatalf("双库省略 default_store 在钥匙串不可用时应回退 offline: %+v", wDualOff)
	}
}

func TestInitConfigWithDeps_AutoKeychainAndOfflineFallback(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	_, xopsHome1 := setupIsolatedRootEnv(t)
	env1 := sys.NewHomeAwareEnv(sys.NewSystemEnv())
	deps1 := vaultWireDeps{
		ScopedFS:        osfs.NewScopedRootFS(),
		Clock:           sys.NewSystemClock(),
		Entropy:         sys.NewCryptoEntropy(),
		Proc:            sys.NewSystemProcess(),
		Mode:            runtimeModeCLI,
		NewOSKeychain:   func(ports.EnvPort, ports.Entropy) (ports.SecretVault, error) { return &spyKeychainVault{}, nil },
		ProbeOSKeychain: func(context.Context, ports.SecretVault) error { return nil },
	}
	res1, err := initConfigWithDeps(ctx, cli.ConfigInitRequest{Store: "auto"}, env1, deps1)
	if err != nil {
		t.Fatalf("initConfigWithDeps(auto avail): %v", err)
	}
	if res1.DefaultStore != "os_keychain" || res1.StoreKind != "os_keychain" || !res1.KeychainAvailable || res1.FallbackUsed || res1.Overwritten || res1.VaultInitialized {
		t.Fatalf("auto 可用钥匙串结果异常: %+v", res1)
	}
	if _, err := initConfigWithDeps(ctx, cli.ConfigInitRequest{Store: "auto"}, env1, deps1); !errors.Is(err, engine.ErrAlreadyExists) {
		t.Fatalf("重复 init 无 --force 期望 ErrAlreadyExists，实际=%v", err)
	}

	deps1.ProbeOSKeychain = func(context.Context, ports.SecretVault) error { return ports.ErrVaultLocked }
	assertOfflineFallbackKeyFileAndForcePreserve(t, ctx, xopsHome1, env1, deps1)
}

func assertOfflineFallbackKeyFileAndForcePreserve(
	t *testing.T,
	ctx context.Context,
	xopsHome pathalg.LocalDir,
	env ports.EnvPort,
	deps vaultWireDeps,
) {
	t.Helper()
	if _, err := initConfigWithDeps(ctx, cli.ConfigInitRequest{Store: "auto", Force: true}, env, deps); !errors.Is(err, engine.ErrInteractionUnavailable) {
		t.Fatalf("非交互回退 offline 缺 --unlock 期望 ErrInteractionUnavailable，实际=%v", err)
	}
	metaPath := filepath.Join(filepath.FromSlash(xopsHome.String()), "vault", "vault.meta.json")
	keyPath := filepath.Join(filepath.FromSlash(xopsHome.String()), "vault.key")
	for _, p := range []string{metaPath, keyPath} {
		if _, sErr := os.Stat(p); !errors.Is(sErr, os.ErrNotExist) {
			t.Fatalf("失败关闭后不得创建 %s: %v", p, sErr)
		}
	}

	res2, err := initConfigWithDeps(ctx, cli.ConfigInitRequest{Store: "auto", UnlockMode: "key_file", Force: true}, env, deps)
	if err != nil {
		t.Fatalf("initConfigWithDeps(auto fallback key_file force): %v", err)
	}
	if res2.DefaultStore != "offline" || res2.StoreKind != "offline_aead" || res2.KeychainAvailable ||
		!res2.FallbackUsed || !res2.Overwritten || res2.Revision != 2 ||
		res2.UnlockMode != "key_file" || !res2.VaultInitialized || res2.VaultAlreadyInitialized || !res2.KeyFileCreated {
		t.Fatalf("auto 回退一步初始化结果异常: %+v", res2)
	}
	origMeta, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("ReadFile(vault.meta.json): %v", err)
	}
	origKey, err := os.ReadFile(keyPath)
	if err != nil || len(origKey) != offline.KeyFileBytes {
		t.Fatalf("ReadFile(vault.key): err=%v len=%d", err, len(origKey))
	}

	assertForcePreserveAndConflict(t, ctx, xopsHome, env, deps, metaPath, keyPath, origMeta, origKey)
}

func assertForcePreserveAndConflict(
	t *testing.T,
	ctx context.Context,
	xopsHome pathalg.LocalDir,
	env ports.EnvPort,
	deps vaultWireDeps,
	metaPath, keyPath string,
	origMeta, origKey []byte,
) {
	t.Helper()
	res3, err := initConfigWithDeps(ctx, cli.ConfigInitRequest{Store: "offline", Force: true}, env, deps)
	if err != nil {
		t.Fatalf("initConfigWithDeps(--force preserve existing key_file): %v", err)
	}
	if !res3.VaultAlreadyInitialized || res3.VaultInitialized || res3.KeyFileCreated || res3.UnlockMode != "key_file" || res3.Revision != 3 {
		t.Fatalf("--force 保留已有离线库结果异常: %+v", res3)
	}
	afterMeta, _ := os.ReadFile(metaPath)
	afterKey, _ := os.ReadFile(keyPath)
	if !bytes.Equal(origMeta, afterMeta) || !bytes.Equal(origKey, afterKey) {
		t.Fatal("--force 绝不得覆盖已有 vault.meta.json 或 vault.key")
	}

	_, conflictErr := initConfigWithDeps(ctx, cli.ConfigInitRequest{Store: "offline", UnlockMode: "passphrase", Force: true}, env, deps)
	if !errors.Is(conflictErr, engine.ErrInvalidRequest) || !strings.Contains(conflictErr.Error(), "rewrap") {
		t.Fatalf("冲突解锁模式期望 ErrInvalidRequest + rewrap 提示，实际=%v", conflictErr)
	}

	st, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{ScopedFS: osfs.NewScopedRootFS(), RootDir: xopsHome})
	if err != nil {
		t.Fatalf("NewYAMLInventoryStore: %v", err)
	}
	doc, _, err := st.LoadDocument(ctx)
	if err != nil || doc.Vault == nil || doc.Vault.DefaultStore != "offline" ||
		doc.Vault.Stores["offline"].Kind != "offline_aead" ||
		doc.Vault.Stores["offline"].Unlock != "key_file" ||
		doc.Vault.Stores["offline"].KeyFile != "vault.key" {
		t.Fatalf("回退后落盘配置异常: err=%v doc=%+v", err, doc)
	}
}

func TestInitConfigWithOptions_InteractiveStreamAndAtomicRollback(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	assertInteractiveStreamPassphraseInit(t, cat)
	assertInteractiveStreamCancelAndMismatchZeroFiles(t, cat)
	assertInitConfigWriteFailureRollsBackVaultAndKeyFile(t, cat)
}

func assertInteractiveStreamPassphraseInit(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	ctx := context.Background()
	_, xopsHome := setupIsolatedRootEnv(t)
	env := sys.NewHomeAwareEnv(sys.NewSystemEnv())
	deps := vaultWireDeps{
		ScopedFS:        osfs.NewScopedRootFS(),
		Clock:           sys.NewSystemClock(),
		Entropy:         sys.NewCryptoEntropy(),
		Proc:            sys.NewSystemProcess(),
		Mode:            runtimeModeCLI,
		NewOSKeychain:   func(ports.EnvPort, ports.Entropy) (ports.SecretVault, error) { return &spyKeychainVault{}, nil },
		ProbeOSKeychain: func(context.Context, ports.SecretVault) error { return ports.ErrUnsupported },
	}
	var promptOut bytes.Buffer
	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader("bogus\n1\nInitPass!2026\nInitPass!2026\n"),
		Out:         &promptOut,
		Interactive: true,
		Localizer:   cat.For(domi18n.LocaleEn),
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction: %v", err)
	}
	res, err := initConfigWithOptions(ctx, cli.ConfigInitRequest{
		Store: "auto", Locale: domi18n.LocaleEn, Stderr: &promptOut,
	}, env, deps, initConfigOptions{catalog: cat, defaultLocale: domi18n.LocaleEn, interaction: ui})
	if err != nil {
		t.Fatalf("interactive passphrase init: %v", err)
	}
	if !res.FallbackUsed || !res.VaultInitialized || res.VaultAlreadyInitialized || res.UnlockMode != "passphrase" {
		t.Fatalf("interactive passphrase 结果异常: %+v", res)
	}
	for _, want := range []string{"OS keychain is unavailable", "[1] passphrase", "[2] key_file", "SECURITY RISK", "invalid selection"} {
		if !strings.Contains(promptOut.String(), want) {
			t.Fatalf("交互引导缺少 %q: got=%q", want, promptOut.String())
		}
	}

	vaultDir, _ := xopsHome.JoinComponent("vault")
	v, err := offline.NewVault(offline.Spec{
		ScopedFS: osfs.NewScopedRootFS(), RootDir: vaultDir,
		Entropy: sys.NewCryptoEntropy(), Clock: sys.NewSystemClock(),
		StoreNames: []string{"offline"}, UnlockMode: offline.UnlockModePassphrase,
	})
	if err != nil {
		t.Fatalf("offline.NewVault: %v", err)
	}
	defer func() { _ = v.Close() }()
	if err := secret.WithBytes([]byte("InitPass!2026"), func(p *secret.SecretBox) error { return v.Unlock(ctx, p) }); err != nil {
		t.Fatalf("新初始化的 passphrase 离线库无法解锁: %v", err)
	}

	// Existing passphrase vault with --force preserves vault and rejects conflicting --unlock key_file.
	resPreserve, err := initConfigWithOptions(ctx, cli.ConfigInitRequest{
		Store: "offline", Force: true, Locale: domi18n.LocaleEn,
	}, env, deps, initConfigOptions{catalog: cat, defaultLocale: domi18n.LocaleEn})
	if err != nil || !resPreserve.VaultAlreadyInitialized || resPreserve.VaultInitialized || resPreserve.UnlockMode != "passphrase" {
		t.Fatalf("已有 passphrase 库 --force 保留异常: err=%v res=%+v", err, resPreserve)
	}
	if _, cErr := initConfigWithOptions(ctx, cli.ConfigInitRequest{
		Store: "offline", UnlockMode: "key_file", Force: true,
	}, env, deps, initConfigOptions{catalog: cat, defaultLocale: domi18n.LocaleEn}); !errors.Is(cErr, engine.ErrInvalidRequest) || !strings.Contains(cErr.Error(), "rewrap") {
		t.Fatalf("已有 passphrase 库冲突 --unlock key_file 期望拒绝并提示 rewrap: %v", cErr)
	}
}

func assertInteractiveStreamCancelAndMismatchZeroFiles(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	ctx := context.Background()
	cases := []struct {
		name    string
		input   string
		wantErr error
	}{
		{"eof_cancel_mode", "", engine.ErrInteractionCanceled},
		{"mismatch_passphrase", "1\nPassOne!2026\nPassTwo!2026\n", engine.ErrInvalidRequest},
		{"three_invalid_choices", "x\ny\nz\n", engine.ErrInvalidRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, xopsHome := setupIsolatedRootEnv(t)
			env := sys.NewHomeAwareEnv(sys.NewSystemEnv())
			deps := vaultWireDeps{
				ScopedFS: osfs.NewScopedRootFS(), Clock: sys.NewSystemClock(),
				Entropy: sys.NewCryptoEntropy(), Proc: sys.NewSystemProcess(), Mode: runtimeModeCLI,
			}
			var buf bytes.Buffer
			ui, err := interact.NewStreamInteraction(interact.StreamSpec{
				In: strings.NewReader(tc.input), Out: &buf, Interactive: true, Localizer: cat.For(domi18n.LocaleEn),
			})
			if err != nil {
				t.Fatalf("NewStreamInteraction: %v", err)
			}
			_, err = initConfigWithOptions(ctx, cli.ConfigInitRequest{
				Store: "offline", Locale: domi18n.LocaleEn, Stderr: &buf,
			}, env, deps, initConfigOptions{catalog: cat, defaultLocale: domi18n.LocaleEn, interaction: ui})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s 期望 %v，实际=%v", tc.name, tc.wantErr, err)
			}
			for _, rel := range []string{"config.yaml", filepath.Join("vault", "vault.meta.json"), "vault.key"} {
				p := filepath.Join(filepath.FromSlash(xopsHome.String()), rel)
				if _, sErr := os.Stat(p); !errors.Is(sErr, os.ErrNotExist) {
					t.Fatalf("%s 失败后不得残留 %s: %v", tc.name, rel, sErr)
				}
			}
		})
	}
}

type failConfigWriteFS struct {
	ports.ScopedRootFS
	xopsHome   pathalg.LocalDir
	metaPath   string
	failErr    error
	failedOnce *bool
}

//xops:syncclosure
//xops:borrowed
func (f failConfigWriteFS) WithRoot(dir pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	if !*f.failedOnce && dir.Equal(f.xopsHome) {
		if _, err := os.Stat(f.metaPath); err == nil {
			*f.failedOnce = true
			return f.failErr
		}
	}
	return f.ScopedRootFS.WithRoot(dir, func(root ports.RootHandle) error { return fn(root) })
}

func assertInitConfigWriteFailureRollsBackVaultAndKeyFile(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	ctx := context.Background()
	_, xopsHome := setupIsolatedRootEnv(t)
	env := sys.NewHomeAwareEnv(sys.NewSystemEnv())
	boom := errors.New("simulated config write failure")
	metaPath := filepath.Join(filepath.FromSlash(xopsHome.String()), "vault", "vault.meta.json")
	failedOnce := false
	deps := vaultWireDeps{
		ScopedFS: failConfigWriteFS{
			ScopedRootFS: osfs.NewScopedRootFS(),
			xopsHome:     xopsHome,
			metaPath:     metaPath,
			failErr:      boom,
			failedOnce:   &failedOnce,
		},
		Clock:   sys.NewSystemClock(),
		Entropy: sys.NewCryptoEntropy(),
		Proc:    sys.NewSystemProcess(),
		Mode:    runtimeModeCLI,
	}
	_, err := initConfigWithOptions(ctx, cli.ConfigInitRequest{
		Store: "offline", UnlockMode: "key_file",
	}, env, deps, initConfigOptions{catalog: cat, defaultLocale: domi18n.LocaleEn})
	if !errors.Is(err, boom) || !failedOnce {
		t.Fatalf("期望返回模拟写盘失败错误，实际 err=%v failedOnce=%v", err, failedOnce)
	}
	for _, rel := range []string{"config.yaml", filepath.Join("vault", "vault.meta.json"), "vault.key"} {
		p := filepath.Join(filepath.FromSlash(xopsHome.String()), rel)
		if _, sErr := os.Stat(p); !errors.Is(sErr, os.ErrNotExist) {
			t.Fatalf("写 config.yaml 失败后必须回滚 %s: statErr=%v", rel, sErr)
		}
	}
}

func TestRunProcess_ConfigInitAndHardBlockBootstrapE2E(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	_, xopsHome := setupIsolatedRootEnv(t)
	var out, errBuf bytes.Buffer
	if code := runProcessWithContext(ctx, []string{"config", "init", "--store", "os_keychain", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("config init --store os_keychain 失败: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	var initRes cli.ConfigInitResult
	if err := jsonv2.Unmarshal(out.Bytes(), &initRes); err != nil || !initRes.OK || initRes.DefaultStore != "os_keychain" || initRes.StoreKind != "os_keychain" {
		t.Fatalf("config init JSON 失配: err=%v res=%+v raw=%q", err, initRes, out.String())
	}

	var docOut, docErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{"doctor", "--json"}, strings.NewReader(""), &docOut, &docErr); code != 0 {
		t.Fatalf("doctor 失败: code=%d stdout=%q stderr=%q", code, docOut.String(), docErr.String())
	}
	if strings.Contains(docOut.String(), "vault_uninitialized") {
		t.Fatalf("仅配置 os_keychain 时 doctor 不应出现 vault_uninitialized 告警: %s", docOut.String())
	}

	// Blank XOPS_HOME: hosts add MUST be hard-blocked before init, then succeed after top-level xops init.
	_, xopsHome2 := setupIsolatedRootEnv(t)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	var blkOut, blkErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{
		"hosts",
		"add",
		"web-01",
		"deploy@192.0.2.10",
	}, strings.NewReader(""), &blkOut, &blkErr); code != 1 || !strings.Contains(blkErr.String(), "xops init") {
		t.Fatalf("未初始化 hosts add 必须硬拦截并提示 xops init: code=%d stdout=%q stderr=%q", code, blkOut.String(), blkErr.String())
	}
	if _, sErr := os.Stat(filepath.Join(filepath.FromSlash(xopsHome2.String()), "config.yaml")); !errors.Is(sErr, os.ErrNotExist) {
		t.Fatalf("硬拦截不得隐式创建 config.yaml: %v", sErr)
	}

	var topOut, topErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{"init", "--store", "offline", "--unlock", "key_file", "--json"}, strings.NewReader(""), &topOut, &topErr); code != 0 {
		t.Fatalf("顶层 xops init --store offline --unlock key_file 失败: code=%d stdout=%q stderr=%q", code, topOut.String(), topErr.String())
	}
	var topRes cli.ConfigInitResult
	if err := jsonv2.Unmarshal(topOut.Bytes(), &topRes); err != nil || !topRes.OK || !topRes.VaultInitialized || !topRes.KeyFileCreated || topRes.UnlockMode != "key_file" {
		t.Fatalf("顶层 xops init JSON 失配: err=%v res=%+v raw=%q", err, topRes, topOut.String())
	}

	var addOut, addErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{"hosts", "add", "web-01", "deploy@192.0.2.10"}, strings.NewReader(""), &addOut, &addErr); code != 0 {
		t.Fatalf("init 后 hosts add 失败: code=%d stdout=%q stderr=%q", code, addOut.String(), addErr.String())
	}
	st2, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{ScopedFS: osfs.NewScopedRootFS(), RootDir: xopsHome2})
	if err != nil {
		t.Fatalf("NewYAMLInventoryStore(2): %v", err)
	}
	doc2, _, err := st2.LoadDocument(ctx)
	if err != nil || doc2.Vault == nil || doc2.Vault.DefaultStore != "offline" || doc2.Vault.Stores["offline"].Unlock != "key_file" {
		t.Fatalf("init 后落盘 vault 段异常: err=%v doc=%+v", err, doc2)
	}

	assertZeroRemainingLocks(t, xopsHome)
	assertZeroRemainingLocks(t, xopsHome2)
}
