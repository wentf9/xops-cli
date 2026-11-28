package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
)

// TestM2Fix_SandboxDanglingSymlinkAndLoopFailClosed 验证悬空祖先符号链接指向 TransferRoot / ArtifactRoot
// 尚未创建的子目录以及符号链接死循环均在 MCP 启动期被 osfs.IsPathWithinRoot 严格 fail-closed 拦截。
func TestM2Fix_SandboxDanglingSymlinkAndLoopFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	if runtime.GOOS == "windows" {
		t.Skip("POSIX 悬空符号链接测试仅在非 Windows 平台执行")
	}
	base := t.TempDir()
	transferRaw := filepath.Join(base, "transfer_root")
	artifactRaw := filepath.Join(base, "artifact_root")
	if err := os.MkdirAll(transferRaw, 0o700); err != nil {
		t.Fatalf("MkdirAll(transfer): %v", err)
	}
	if err := os.MkdirAll(artifactRaw, 0o700); err != nil {
		t.Fatalf("MkdirAll(artifact): %v", err)
	}
	transferDir, _ := pathalg.ParseLocalDir(transferRaw)
	artifactDir, _ := pathalg.ParseLocalDir(artifactRaw)

	// 1. 悬空祖先符号链接指向尚未创建的 TransferRoot/future_dir 与 ArtifactRoot/future_art。
	danglingTransfer := filepath.Join(base, "dangling_to_transfer")
	danglingArtifact := filepath.Join(base, "dangling_to_artifact")
	if err := os.Symlink(filepath.Join(transferRaw, "future_dir"), danglingTransfer); err != nil {
		t.Fatalf("Symlink(danglingTransfer): %v", err)
	}
	if err := os.Symlink(filepath.Join(artifactRaw, "future_art"), danglingArtifact); err != nil {
		t.Fatalf("Symlink(danglingArtifact): %v", err)
	}
	tOpt, aOpt := algebraic.Some(transferDir), algebraic.Some(artifactDir)
	if err := validateMCPSandboxExclusion([]string{filepath.Join(danglingTransfer, "deep", "vault.key")}, "", tOpt, aOpt); !errors.Is(err, engine.ErrInvalidConfig) {
		t.Fatalf("悬空祖先软链指向 TransferRoot 未建子目录 key_file 必须拦截: %v", err)
	}
	if err := validateMCPSandboxExclusion(nil, filepath.Join(danglingArtifact, "deep", "mcp.token"), tOpt, aOpt); !errors.Is(err, engine.ErrInvalidConfig) {
		t.Fatalf("悬空祖先软链指向 ArtifactRoot 未建子目录 token_file 必须拦截: %v", err)
	}

	// 2. 符号链接死循环（>40 跳）经 IsPathWithinRoot 报错后 fail-closed 返回 ErrInvalidConfig。
	loopA, loopB := filepath.Join(base, "loop_a"), filepath.Join(base, "loop_b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatalf("Symlink(loopA): %v", err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatalf("Symlink(loopB): %v", err)
	}
	if err := validateMCPSandboxExclusion([]string{filepath.Join(loopA, "vault.key")}, "", tOpt, aOpt); !errors.Is(err, engine.ErrInvalidConfig) {
		t.Fatalf("符号链接死循环必须 fail-closed 返回 ErrInvalidConfig，实际=%v", err)
	}
	assertPrepareMCPLaunchRejectsDanglingTokenSymlink(t)
}

// TestM2Fix_MCPTokenFileAndEnvVerifierStrictSyntax 验证 token_file（经 secret.NewBearerTokenFileVerifier）
// 与 token_env（经 secret.NewBearerTokenVerifier）严格拒绝 "\n\n"、" \t\n"、"tok \n" 与空令牌，
// 且运行期仅执行单次 VerifyBytes 精确匹配。
func TestM2Fix_MCPTokenFileAndEnvVerifierStrictSyntax(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, xopsHome := setupIsolatedRootEnv(t)
	scopedFS := osfs.NewScopedRootFS()
	entropy := sys.NewCryptoEntropy()

	badCases := []struct {
		name    string
		content string
		wantSub string
	}{
		{"empty_zero", "", "must not be empty"},
		{"empty_lf", "\n", "must not be empty"},
		{"empty_crlf", "\r\n", "must not be empty"},
		{"double_lf", "\n\n", "invalid whitespace or control characters"},
		{"space_tab_lf", " \t\n", "invalid whitespace or control characters"},
		{"trailing_space_lf", "tok \n", "invalid whitespace or control characters"},
		{"leading_space_lf", " tok\n", "invalid whitespace or control characters"},
		{"spaces_crlf", "   \r\n", "invalid whitespace or control characters"},
	}
	for _, tc := range badCases {
		t.Run("file_"+tc.name, func(t *testing.T) {
			fileName := tc.name + ".token"
			full := writeOwnerOnlySecretFile(t, xopsHome, fileName, []byte(tc.content))
			tf := resolvedTokenFile{raw: full, rootDir: xopsHome, fileName: mustRootedDest(t, fileName), fullPath: full}
			_, verifier, err := buildTokenFileVerifier(scopedFS, entropy, tf)
			if verifier != nil {
				verifier.Wipe()
			}
			if !errors.Is(err, engine.ErrInvalidConfig) || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("token_file(%q) 期望含 %q 的 ErrInvalidConfig，实际=%v", tc.content, tc.wantSub, err)
			}
		})
	}

	// 合法单尾换行令牌与 token_env 语法校验。
	assertValidTokenFilesAndEnv(t, xopsHome, scopedFS, entropy)
}

func assertValidTokenFilesAndEnv(t *testing.T, xopsHome pathalg.LocalDir, scopedFS ports.ScopedRootFS, entropy ports.Entropy) {
	t.Helper()
	ctx := context.Background()
	for _, tc := range []struct{ name, content string }{
		{"bare", "ValidBearer#123"},
		{"lf", "ValidBearer#123\n"},
		{"crlf", "ValidBearer#123\r\n"},
	} {
		fileName := "good_" + tc.name + ".token"
		full := writeOwnerOnlySecretFile(t, xopsHome, fileName, []byte(tc.content))
		tf := resolvedTokenFile{raw: full, rootDir: xopsHome, fileName: mustRootedDest(t, fileName), fullPath: full}
		fn, v, err := buildTokenFileVerifier(scopedFS, entropy, tf)
		if err != nil || v == nil || !v.IsValid() {
			t.Fatalf("合法 token_file(%s) 构造失败: err=%v", tc.name, err)
		}
		okGood, _ := fn(ctx, []byte("ValidBearer#123"))
		okWithLF, _ := fn(ctx, []byte("ValidBearer#123\n"))
		okWrong, _ := fn(ctx, []byte("wrong"))
		v.Wipe()
		if !okGood || okWithLF || okWrong {
			t.Fatalf("token_file(%s) VerifyBytes 判定异常: good=%v withLF=%v wrong=%v", tc.name, okGood, okWithLF, okWrong)
		}
	}
	t.Setenv("XOPS_M2_BAD_ENV", "tok with space")
	_, badV, badErr := buildTokenEnvVerifier(sys.NewSystemEnv(), entropy, "XOPS_M2_BAD_ENV")
	if badV != nil {
		badV.Wipe()
	}
	if !errors.Is(badErr, engine.ErrInvalidConfig) || !strings.Contains(badErr.Error(), "invalid whitespace or control characters") {
		t.Fatalf("含内部空白 token_env 期望非法语法错误，实际=%v", badErr)
	}
	t.Setenv("XOPS_M2_GOOD_ENV", "  EnvTok!99\r\n")
	envFn, envV, err := buildTokenEnvVerifier(sys.NewSystemEnv(), entropy, "XOPS_M2_GOOD_ENV")
	if err != nil || envV == nil {
		t.Fatalf("合法 token_env 构造失败: %v", err)
	}
	defer envV.Wipe()
	if matched, _ := envFn(ctx, []byte("EnvTok!99")); !matched {
		t.Fatal("合法 token_env 核验未命中")
	}
}

// TestM2Fix_VaultDefaultRouteReadOnlyAndExplicitStore 验证：
//  1. 仅配单库 os_keychain/external_helper 或显式 default_store 标 read_only:true 时，默认路由写入/删除被 ReadOnlyVault 拦截；
//  2. 显式 default_store: os_keychain + 旁挂离线库（含显式 stores 与默认省略 stores 两条路径）时，无 --store 控制调用 fail-closed；
//  3. 多离线库无 default_store 时无 --store 控制调用 fail-closed，指定 --store 正常路由。
func TestM2Fix_VaultDefaultRouteReadOnlyAndExplicitStore(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("single_and_default_readonly_blocks_default_route", testSingleAndDefaultReadOnlyBlocksFallback)
	t.Run("explicit_os_keychain_default_with_side_offline_requires_store", testExplicitKeychainDefaultRequiresStore)
	t.Run("multi_offline_without_default_requires_store", testMultiOfflineWithoutDefaultRequiresStore)
}

func testSingleAndDefaultReadOnlyBlocksFallback(t *testing.T) {
	homeDir, xopsHome := setupIsolatedRootEnv(t)
	ctx := context.Background()
	spy := &spyKeychainVault{err: errors.New("should not be invoked on read_only write/delete")}
	deps := vaultWireDeps{
		scopedFS:      osfs.NewScopedRootFS(),
		stateDir:      xopsHome,
		homeDir:       homeDir,
		clock:         sys.NewSystemClock(),
		env:           newHomeAwareEnv(sys.NewSystemEnv()),
		entropy:       sys.NewCryptoEntropy(),
		proc:          sys.NewSystemProcess(),
		mode:          runtimeModeCLI,
		newOSKeychain: func(ports.EnvPort, ports.Entropy) (ports.SecretVault, error) { return spy, nil },
	}
	fallbackRef, _ := secret.NewRef("unregistered_store", "k1")

	assertBlockedDefaultWriteDelete := func(label string, cfg *store.VaultConfigDTO) {
		t.Helper()
		wired, err := buildVaultAdapters(cfg, nil, deps)
		if err != nil {
			t.Fatalf("%s buildVaultAdapters: %v", label, err)
		}
		defer func() { _ = wired.router.Close() }()
		putErr := secret.WithBytes([]byte("v"), func(box *secret.SecretBox) error {
			return wired.router.PutAndVerify(ctx, fallbackRef, box)
		})
		if !errors.Is(putErr, ports.ErrPermissionDenied) {
			t.Fatalf("%s 默认路由写入期望 ErrPermissionDenied，实际=%v", label, putErr)
		}
		if delErr := wired.router.Delete(ctx, fallbackRef); !errors.Is(delErr, ports.ErrPermissionDenied) {
			t.Fatalf("%s 默认路由删除期望 ErrPermissionDenied，实际=%v", label, delErr)
		}
	}

	// 单库 os_keychain read_only: true（无 default_store）。
	assertBlockedDefaultWriteDelete("single_os_keychain_ro", &store.VaultConfigDTO{
		Stores: map[string]store.VaultStoreDTO{"kc": {Kind: "os_keychain", ReadOnly: true}},
	})
	// 单库 external_helper read_only: true（无 default_store）。
	assertBlockedDefaultWriteDelete("single_helper_ro", &store.VaultConfigDTO{
		Stores: map[string]store.VaultStoreDTO{"ext": {Kind: "external_helper", Command: "/bin/true", ReadOnly: true}},
	})
	// 多库显式 default_store 指向 read_only: true 的 os_keychain（旁挂可写离线库）。
	assertBlockedDefaultWriteDelete("explicit_default_ro_with_writable_offline", &store.VaultConfigDTO{
		DefaultStore: "kc",
		Stores: map[string]store.VaultStoreDTO{
			"kc":  {Kind: "os_keychain", ReadOnly: true},
			"off": {Kind: "offline_aead", Path: "vault_off"},
		},
	})
	if spy.calls.Load() != 0 {
		t.Fatalf("read_only 默认路由不得穿透调用底层 os_keychain，spyCalls=%d", spy.calls.Load())
	}
}

func testExplicitKeychainDefaultRequiresStore(t *testing.T) {
	cases := []struct {
		name, cfgYAML, sideStore string
	}{
		{
			name:      "configured_stores",
			cfgYAML:   "version: 2\nvault:\n  default_store: os_keychain\n  stores:\n    os_keychain:\n      kind: os_keychain\n    side_off:\n      kind: offline_aead\n      path: vault_side\n",
			sideStore: "side_off",
		},
		{
			name:      "default_omitted_stores",
			cfgYAML:   "version: 2\nvault:\n  default_store: os_keychain\n",
			sideStore: "offline",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertKeychainDefaultRequiresStoreCase(t, tc.cfgYAML, tc.sideStore)
		})
	}
}

func assertKeychainDefaultRequiresStoreCase(t *testing.T, cfgYAML, sideStore string) {
	t.Helper()
	ctx := context.Background()
	_, xopsHome := setupIsolatedRootEnv(t)
	writeConfigYAML(t, xopsHome, cfgYAML)
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{OpenSSHConfigFile: "none"}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime: %v", err)
	}
	defer func() { _ = rt.Close(ctx) }()
	if rt.engineCfg.VaultControl != nil || !rt.engineCfg.RequireExplicitVaultStore {
		t.Fatalf("default_store=os_keychain 旁挂离线库须设 VaultControl=nil 且 RequireExplicitVaultStore=true")
	}
	if _, err := rt.engine.VaultStatus(ctx, engine.VaultOpRequest{}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("无 --store VaultStatus 期望 ErrInvalidRequest，实际=%v", err)
	}
	if err := rt.engine.VaultLock(ctx, engine.VaultOpRequest{}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("无 --store VaultLock 期望 ErrInvalidRequest，实际=%v", err)
	}
	st, err := rt.engine.VaultStatus(ctx, engine.VaultOpRequest{Store: sideStore})
	if err != nil || st.State() != ports.VaultStateUninitialized {
		t.Fatalf("显式 --store=%s VaultStatus 异常: st=%+v err=%v", sideStore, st, err)
	}
}

func testMultiOfflineWithoutDefaultRequiresStore(t *testing.T) {
	_, xopsHome := setupIsolatedRootEnv(t)
	ctx := context.Background()
	writeConfigYAML(t, xopsHome, "version: 2\nvault:\n  stores:\n    off_a:\n      kind: offline_aead\n      path: vault_a\n    off_b:\n      kind: offline_aead\n      path: vault_b\n")
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{OpenSSHConfigFile: "none"}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime: %v", err)
	}
	defer func() { _ = rt.Close(ctx) }()
	if rt.engineCfg.VaultControl != nil {
		t.Fatal("多离线库未指定 default_store 时 VaultControl 必须为 nil（禁止 firstControl 兜底）")
	}
	if _, err := rt.engine.VaultStatus(ctx, engine.VaultOpRequest{}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("多离线库无 --store VaultStatus 期望 ErrInvalidRequest，实际=%v", err)
	}
	if st, err := rt.engine.VaultStatus(ctx, engine.VaultOpRequest{Store: "off_b"}); err != nil || st.State() != ports.VaultStateUninitialized {
		t.Fatalf("显式 --store=off_b VaultStatus 异常: st=%+v err=%v", st, err)
	}
}

// TestM2Fix_KeyFileHeadlessInteractiveAndPassphraseNonInteractive 验证：
//   - unlock: key_file + non_interactive: true 离线库经真实装配 Engine（无 TTY）完成
//     VaultInitInteractive -> VaultLock -> VaultUnlockInteractive 全周期；
//   - unlock: passphrase + non_interactive: true 阻断交互提示返回 ErrInteractionUnavailable。
func TestM2Fix_KeyFileHeadlessInteractiveAndPassphraseNonInteractive(t *testing.T) {
	defer goleak.VerifyNone(t)
	homeDir, xopsHome := setupIsolatedRootEnv(t)
	ctx := context.Background()

	keyDir, err := homeDir.JoinComponent("ci_keys")
	if err != nil {
		t.Fatalf("JoinComponent(ci_keys): %v", err)
	}
	writeOwnerOnlySecretFile(t, keyDir, "ci.key", random32Bytes(t))

	cfgYAML := `version: 2
vault:
  default_store: ci_kf
  stores:
    ci_kf:
      kind: offline_aead
      path: vault_ci_kf
      unlock: key_file
      key_file: ~/ci_keys/ci.key
      non_interactive: true
      prompt_timeout: 5s
    ci_pass:
      kind: offline_aead
      path: vault_ci_pass
      unlock: passphrase
      non_interactive: true
      prompt_timeout: 5s
`
	writeConfigYAML(t, xopsHome, cfgYAML)

	rt, err := wireRuntime(ctx, cli.EngineInitOptions{OpenSSHConfigFile: "none"}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime: %v", err)
	}
	defer func() { _ = rt.Close(ctx) }()

	prompt, err := engine.NewSecretPromptRequest(engine.SecretPromptRequestSpec{Prompt: "Vault passphrase"})
	if err != nil {
		t.Fatalf("NewSecretPromptRequest: %v", err)
	}
	st, err := rt.engine.VaultStatus(ctx, engine.VaultOpRequest{Store: "ci_kf"})
	if err != nil || st.State() != ports.VaultStateUninitialized || st.EffectiveUnlockMode() != engine.VaultUnlockModeKeyFile || !st.NonInteractive() {
		t.Fatalf("ci_kf 初始状态投影失配: st=%+v err=%v", st, err)
	}
	if pt, ok := st.PromptTimeout().Get(); !ok || pt.Std() != 5*time.Second {
		t.Fatalf("ci_kf PromptTimeout 投影失配: ok=%v pt=%v", ok, pt)
	}
	if err := rt.engine.VaultInitInteractive(ctx, engine.InteractiveVaultOpRequest{Store: "ci_kf", Prompt: prompt}); err != nil {
		t.Fatalf("key_file+non_interactive 无 TTY VaultInitInteractive 失败: %v", err)
	}
	if err := rt.engine.VaultLock(ctx, engine.VaultOpRequest{Store: "ci_kf"}); err != nil {
		t.Fatalf("VaultLock(ci_kf): %v", err)
	}
	if err := rt.engine.VaultUnlockInteractive(ctx, engine.InteractiveVaultOpRequest{Store: "ci_kf", Prompt: prompt}); err != nil {
		t.Fatalf("key_file+non_interactive 无 TTY VaultUnlockInteractive 失败: %v", err)
	}
	stAfter, err := rt.engine.VaultStatus(ctx, engine.VaultOpRequest{Store: "ci_kf"})
	if err != nil || stAfter.State() != ports.VaultStateUnlocked {
		t.Fatalf("重解锁后 ci_kf 期望 Unlocked: st=%+v err=%v", stAfter, err)
	}

	// passphrase + non_interactive: true 必须阻断交互口令提示。
	if err := rt.engine.VaultInitInteractive(ctx, engine.InteractiveVaultOpRequest{Store: "ci_pass", Prompt: prompt}); !errors.Is(err, engine.ErrInteractionUnavailable) {
		t.Fatalf("passphrase+non_interactive 必须返回 ErrInteractionUnavailable，实际=%v", err)
	}
	if err := rt.Close(ctx); err != nil {
		t.Fatalf("rt.Close: %v", err)
	}
	assertZeroRemainingLocks(t, xopsHome)
}

// TestM2Fix_LegacyConfigCoexistenceAndLstatSymlinkIgnored 验证：
//   - config.yaml 与 xops_config.yaml 共存时，engine.Config.LegacyConfigDetectedPath 非空且 InventoryDoctor
//     报告 legacy_config_detected，而 EngineHandle.LegacyConfigHintPath 为空（普通命令零噪音）；
//   - 指向 xops_config.yaml 的符号链接或同名目录均被 Lstat + IsRegular 忽略。
func TestM2Fix_LegacyConfigCoexistenceAndLstatSymlinkIgnored(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// 1. 共存场景：config.yaml + 常规文件 xops_config.yaml。
	_, xopsHome := setupIsolatedRootEnv(t)
	t.Setenv("XOPS_CONFIG_DIR", "")
	writeConfigYAML(t, xopsHome, "version: 2\ninventory: {}\n")
	legacyNative := filepath.Join(filepath.FromSlash(xopsHome.String()), legacyConfigFileName)
	if err := os.WriteFile(legacyNative, []byte(":::unparsed-legacy"), 0o600); err != nil {
		t.Fatalf("WriteFile(xops_config.yaml): %v", err)
	}
	wantLegacy := joinLocalDirDestString(xopsHome, mustRootedDest(t, legacyConfigFileName))

	rt, err := wireRuntime(ctx, cli.EngineInitOptions{OpenSSHConfigFile: "none"}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(coexistence): %v", err)
	}
	defer func() {
		if cErr := rt.Close(ctx); cErr != nil {
			t.Errorf("rt.Close(coexistence): %v", cErr)
		}
	}()
	if rt.engineCfg.LegacyConfigDetectedPath != wantLegacy || rt.legacyConfigHintPath != "" {
		t.Fatalf("共存态双通道失配: detected=%q want=%q hint=%q", rt.engineCfg.LegacyConfigDetectedPath, wantLegacy, rt.legacyConfigHintPath)
	}
	rep, err := rt.engine.InventoryDoctor(ctx, engine.InventoryDoctorRequest{})
	if err != nil {
		t.Fatalf("InventoryDoctor(coexistence): %v", err)
	}
	assertCoexistenceDoctorFinding(t, rep, wantLegacy)

	handle, err := wireEngine(ctx, cli.EngineInitOptions{OpenSSHConfigFile: "none"}, strings.NewReader(""), io.Discard, nil, domi18n.LocaleEn)
	if err != nil {
		t.Fatalf("wireEngine(coexistence): %v", err)
	}
	defer func() { _ = handle.Close(ctx) }()
	if handle.LegacyConfigHintPath != "" {
		t.Fatalf("共存态 EngineHandle.LegacyConfigHintPath 必须为空，实际=%q", handle.LegacyConfigHintPath)
	}

	// 2. 符号链接与同名目录均必须被 Lstat + Mode().IsRegular() 忽略。
	assertLegacyLstatIgnoresSymlinkAndDir(t)
}

func assertCoexistenceDoctorFinding(t *testing.T, rep engine.InventoryDoctorRep, wantLegacy string) {
	t.Helper()
	for _, f := range rep.Findings {
		if f.Code == "legacy_config_detected" && f.Subject == wantLegacy {
			return
		}
	}
	t.Fatalf("共存态 InventoryDoctor 必须报告 legacy_config_detected(%q)，实际=%+v", wantLegacy, rep.Findings)
}

func assertLegacyLstatIgnoresSymlinkAndDir(t *testing.T) {
	t.Helper()
	homeDir, dirForDir := setupIsolatedRootEnv(t)
	t.Setenv("XOPS_CONFIG_DIR", "")
	if err := os.Mkdir(filepath.Join(filepath.FromSlash(dirForDir.String()), legacyConfigFileName), 0o700); err != nil {
		t.Fatalf("Mkdir(xops_config.yaml): %v", err)
	}
	if got := detectLegacyConfigPath(osfs.NewScopedRootFS(), newHomeAwareEnv(sys.NewSystemEnv()), dirForDir, homeDir); got != "" {
		t.Fatalf("同名目录 xops_config.yaml 必须被忽略，实际=%q", got)
	}
	if runtime.GOOS == "windows" {
		return
	}
	homeDir2, dirForSym := setupIsolatedRootEnv(t)
	targetFile := filepath.Join(t.TempDir(), "real_legacy.yaml")
	if err := os.WriteFile(targetFile, []byte("legacy: true\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(target): %v", err)
	}
	symPath := filepath.Join(filepath.FromSlash(dirForSym.String()), legacyConfigFileName)
	if err := os.Symlink(targetFile, symPath); err != nil {
		t.Fatalf("Symlink(xops_config.yaml): %v", err)
	}
	if got := detectLegacyConfigPath(osfs.NewScopedRootFS(), newHomeAwareEnv(sys.NewSystemEnv()), dirForSym, homeDir2); got != "" {
		t.Fatalf("符号链接 xops_config.yaml 必须被 Lstat 忽略，实际=%q", got)
	}
}

func assertPrepareMCPLaunchRejectsDanglingTokenSymlink(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	setupIsolatedRootEnv(t)
	ctx := context.Background()
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{OpenSSHConfigFile: "none"}, runtimeModeMCP, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(MCP): %v", err)
	}
	defer func() { _ = rt.Close(ctx) }()

	base := t.TempDir()
	transferRaw := filepath.Join(base, "tr")
	if err := os.MkdirAll(transferRaw, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	transferDir, _ := pathalg.ParseLocalDir(transferRaw)
	dangling := filepath.Join(base, "dangling_tok_dir")
	if err := os.Symlink(filepath.Join(transferRaw, "uncreated_sub"), dangling); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	req := cli.MCPStartRequest{
		Overrides: mcpcmd.LaunchOptions{
			Transport:    algebraic.Some(mcpcmd.TransportHTTP),
			TransferRoot: algebraic.Some(transferDir),
			Auth:         mcpcmd.AuthSource{TokenFile: algebraic.Some(filepath.Join(dangling, "mcp.token"))},
		},
	}
	if _, err := prepareMCPLaunch(rt, req, currentBuildInfo()); !errors.Is(err, engine.ErrInvalidConfig) {
		t.Fatalf("prepareMCPLaunch 悬空符号链接 token_file 必须 fail-closed，实际=%v", err)
	}
}
