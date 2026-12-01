package apply_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

func TestApply_MCPSandboxExclusionPrecheckAndDryLoad(t *testing.T) {
	scopedFS := osfs.NewScopedRootFS()
	clk := fixedClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}

	t.Run("vault_key_inside_transfer_root_blocked_before_phase1", func(t *testing.T) {
		testMCPSandboxBlocksBeforeWrite(t, scopedFS, clk, &yamlcodec.MCPConfigDTO{TransferRoot: "."})
	})
	t.Run("vault_key_inside_artifact_root_blocked_before_phase1", func(t *testing.T) {
		testMCPSandboxBlocksBeforeWrite(t, scopedFS, clk, &yamlcodec.MCPConfigDTO{ArtifactRoot: "."})
	})
	t.Run("mcp_token_file_inside_transfer_root_blocked_before_phase1", func(t *testing.T) {
		testMCPSandboxBlocksBeforeWrite(t, scopedFS, clk, &yamlcodec.MCPConfigDTO{
			TransferRoot: "sandbox",
			Auth:         &yamlcodec.MCPAuthDTO{TokenFile: "sandbox/mcp.token"},
		})
	})
	t.Run("separate_sandbox_root_passes", func(t *testing.T) {
		base := t.TempDir()
		sourceDir := filepath.Join(base, "src")
		targetDir := filepath.Join(base, "dst")
		legacyCfg, plan := buildBasicOfflineKeyFilePlan(t, sourceDir, []legacyOfflineItemSpec{
			{id: "pw1", value: "v1"},
			{id: "pw2", value: "v2"},
		}, "")
		plan.Document.MCP = &yamlcodec.MCPConfigDTO{
			TransferRoot: "mcp-transfers",
			ArtifactRoot: "mcp-artifacts",
			Auth:         &yamlcodec.MCPAuthDTO{TokenFile: "mcp-auth.token"},
		}
		res, err := apply.Apply(context.Background(), apply.ApplyRequest{
			Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, targetDir),
			ScopedFS: scopedFS, Entropy: &detEntropy{seed: 0x31}, Clock: clk,
		})
		if err != nil || !res.DryLoadPassed {
			t.Fatalf("合法隔离 MCP 沙箱应通过迁移与 Dry-Load: err=%v res=%+v", err, res)
		}
	})
}

func testMCPSandboxBlocksBeforeWrite(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock, mcpCfg *yamlcodec.MCPConfigDTO) {
	t.Helper()
	base := t.TempDir()
	sourceDir := filepath.Join(base, "src")
	targetDir := filepath.Join(base, "dst")
	legacyCfg, plan := buildBasicOfflineKeyFilePlan(t, sourceDir, []legacyOfflineItemSpec{
		{id: "pw1", value: "v1"},
		{id: "pw2", value: "v2"},
	}, "")
	plan.Document.MCP = mcpCfg

	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 0x32}, Clock: clk,
	})
	if !errors.Is(err, apply.ErrDryLoadFailed) || res.DryLoadPassed {
		t.Fatalf("MCP 沙箱冲突应立即 fail-closed 返回 ErrDryLoadFailed: err=%v res=%+v", err, res)
	}
	// 必须在阶段 1 写盘之前拦截，磁盘绝不残留 config.yaml、vault.key 或 vault/ 目录。
	assertFileAbsent(t, filepath.Join(targetDir, "config.yaml"))
	assertFileAbsent(t, filepath.Join(targetDir, "vault.key"))
	assertFileAbsent(t, filepath.Join(targetDir, "vault"))
	assertBilingualError(t, err)
}

func TestApply_DryLoadPrivateKeySelfCheck(t *testing.T) {
	scopedFS := osfs.NewScopedRootFS()
	clk := fixedClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}

	t.Run("existing_0600_and_home_tilde_keys_pass_without_warning", func(t *testing.T) {
		base := t.TempDir()
		homeDir := filepath.Join(base, "home")
		keyPath := filepath.Join(base, "keys", "id_valid")
		tildeKey := filepath.Join(homeDir, ".ssh", "id_ed25519")
		mustWriteFile(t, keyPath, []byte("synthetic-private-key-placeholder"), 0o600)
		mustWriteFile(t, tildeKey, []byte("synthetic-home-key-placeholder"), 0o600)
		legacyCfg, plan := buildPrivateKeyMigrationPlan(t, []string{keyPath, "~/.ssh/id_ed25519"})
		res, err := apply.Apply(context.Background(), apply.ApplyRequest{
			Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, base), TargetDir: mustLocalDir(t, filepath.Join(base, "v2")),
			HomeDir: mustLocalDir(t, homeDir), ScopedFS: scopedFS, Clock: clk,
		})
		if err != nil || !res.DryLoadPassed || len(res.Diagnostics) != 0 {
			t.Fatalf("合法 0600 绝对路径与 ~/ 私钥应通过且零告警: err=%v res=%+v", err, res)
		}
	})

	t.Run("missing_concrete_key_emits_diagnostic_without_false_block", func(t *testing.T) {
		base := t.TempDir()
		missingKey := filepath.Join(base, "keys", "does_not_exist")
		legacyCfg, plan := buildPrivateKeyMigrationPlan(t, []string{missingKey})
		res, err := apply.Apply(context.Background(), apply.ApplyRequest{
			Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, base), TargetDir: mustLocalDir(t, filepath.Join(base, "v2")),
			ScopedFS: scopedFS, Clock: clk,
		})
		if err != nil || !res.DryLoadPassed {
			t.Fatalf("缺失私钥应输出结构化告警而非误杀纯配置迁移: err=%v res=%+v", err, res)
		}
		if len(res.Diagnostics) != 1 || res.Diagnostics[0].Code != apply.DiagCodePrivateKeyMissing || res.Diagnostics[0].Item != "id_key" {
			t.Fatalf("期望 DiagCodePrivateKeyMissing 告警: %+v", res.Diagnostics)
		}
		assertBilingualMessage(t, res.Diagnostics[0].Message)
	})

	t.Run("insecure_perm_and_symlink_and_dir_fail_closed", func(t *testing.T) {
		testPrivateKeyUnsafeTargetsFailClosed(t, scopedFS, clk)
	})
}

func testPrivateKeyUnsafeTargetsFailClosed(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	t.Helper()
	base := t.TempDir()

	// 1. 目录冒充私钥文件 -> 跨平台一律 fail-closed。
	dirKey := filepath.Join(base, "dir_as_key")
	if err := os.MkdirAll(dirKey, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	legacyCfg, plan := buildPrivateKeyMigrationPlan(t, []string{dirKey})
	if _, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, base), TargetDir: mustLocalDir(t, filepath.Join(base, "v2-dir")),
		ScopedFS: scopedFS, Clock: clk,
	}); !errors.Is(err, apply.ErrDryLoadFailed) || !errors.Is(err, ports.ErrNotRegularFile) {
		t.Fatalf("目录冒充私钥应 fail-closed 返回 ErrNotRegularFile: got=%v", err)
	}

	if runtime.GOOS == "windows" {
		return
	}

	// 2. Unix 0644 过宽权限私钥 -> fail-closed。
	wideKey := filepath.Join(base, "keys", "id_wide")
	mustWriteFile(t, wideKey, []byte("synthetic-key"), 0o600)
	if err := os.Chmod(wideKey, 0o644); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	legacyWide, planWide := buildPrivateKeyMigrationPlan(t, []string{wideKey})
	errWide := applyPrivateKeyExpectFail(t, legacyWide, planWide, base, "v2-wide", scopedFS, clk)
	if !errors.Is(errWide, apply.ErrDryLoadFailed) || !errors.Is(errWide, ports.ErrPermissionDenied) || !errors.Is(errWide, osfs.ErrInsecurePermissions) {
		t.Fatalf("0644 过宽权限私钥应 fail-closed 返回 ErrPermissionDenied+ErrInsecurePermissions: got=%v", errWide)
	}
	assertBilingualError(t, errWide)

	// 3. 符号链接私钥 -> fail-closed。
	realKey := filepath.Join(base, "keys", "id_real")
	mustWriteFile(t, realKey, []byte("synthetic-key"), 0o600)
	symKey := filepath.Join(base, "keys", "id_link")
	if err := os.Symlink(realKey, symKey); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	legacySym, planSym := buildPrivateKeyMigrationPlan(t, []string{symKey})
	errSym := applyPrivateKeyExpectFail(t, legacySym, planSym, base, "v2-sym", scopedFS, clk)
	if !errors.Is(errSym, apply.ErrDryLoadFailed) || !errors.Is(errSym, ports.ErrSymlinkRejected) {
		t.Fatalf("符号链接私钥应 fail-closed 返回 ErrSymlinkRejected: got=%v", errSym)
	}
	assertBilingualError(t, errSym)
}

func applyPrivateKeyExpectFail(
	t *testing.T,
	legacyCfg legacyschema.LegacyConfig,
	plan transform.ConfigMigrationPlan,
	base, targetSub string,
	scopedFS ports.ScopedRootFS,
	clk ports.Clock,
) error {
	t.Helper()
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, base), TargetDir: mustLocalDir(t, filepath.Join(base, targetSub)),
		ScopedFS: scopedFS, Clock: clk,
	})
	if err == nil || res.DryLoadPassed {
		t.Fatalf("预期私钥安全自检失败，却成功: res=%+v", res)
	}
	assertFileAbsent(t, filepath.Join(base, targetSub, "config.yaml"))
	return err
}

func buildPrivateKeyMigrationPlan(t *testing.T, keyPaths []string) (legacyschema.LegacyConfig, transform.ConfigMigrationPlan) {
	t.Helper()
	const baseYAML = `
schema_version: 2
hosts: { h1: { address: 10.2.0.1 } }
identities:
  id_key:
    user: ops
    auth_type: agent
nodes: { n1: { host_ref: h1, identity_ref: id_key } }
`
	legacyCfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(baseYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML: %v", err)
	}
	plan, err := transform.TransformConfig(context.Background(), legacyCfg, transform.ConfigTransformOptions{})
	if err != nil || plan.Report.HasBlocking() {
		t.Fatalf("TransformConfig: err=%v findings=%+v", err, plan.Report.Findings)
	}
	ident := plan.Document.Inventory.Identities["id_key"]
	ident.Auth = yamlcodec.AuthMethodDTO{
		Kind:     "private_key",
		KeyPaths: keyPaths,
	}
	plan.Document.Inventory.Identities["id_key"] = ident
	return legacyCfg, plan
}

func TestApply_EmptyOfflinePassphraseVaultAlwaysInitialized(t *testing.T) {
	scopedFS := osfs.NewScopedRootFS()
	clk := fixedClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}

	const legacyYAML = `
schema_version: 2
credential:
  default_store: empty_pass
  stores:
    empty_pass:
      type: encrypted-file
      path: credentials
      unlock: prompt
hosts: { h1: { address: 10.8.0.1 } }
identities: { id1: { user: ops, auth_type: agent } }
nodes: { n1: { host_ref: h1, identity_ref: id1 } }
`
	legacyCfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(legacyYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML: %v", err)
	}
	plan, err := transform.TransformConfig(context.Background(), legacyCfg, transform.ConfigTransformOptions{
		TargetOfflineVaultDir: "vault",
	})
	if err != nil || plan.Report.HasBlocking() || len(plan.SecretMigrations) != 0 {
		t.Fatalf("期望零凭据迁移任务的空口令仓计划: err=%v tasks=%d findings=%+v", err, len(plan.SecretMigrations), plan.Report.Findings)
	}

	// 1. 缺失 TargetPassphraseProvider 时即便 0 凭据也必须 fail-closed 报错，绝不写出半成品 config.yaml。
	base := t.TempDir()
	targetNoPass := filepath.Join(base, "v2-no-pass")
	if _, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, base), TargetDir: mustLocalDir(t, targetNoPass),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 0x41}, Clock: clk,
	}); !errors.Is(err, apply.ErrPhase1Failed) || !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("空口令离线库缺 TargetPassphraseProvider 应 fail-closed: got=%v", err)
	}
	assertFileAbsent(t, filepath.Join(targetNoPass, "config.yaml"))
	assertFileAbsent(t, filepath.Join(targetNoPass, "vault", "vault.meta.json"))

	// 2. 提供 TargetPassphraseProvider 时必须初始化空口令仓并生成可解锁的 vault.meta.json。
	targetOK := filepath.Join(base, "v2-ok")
	var calls atomic.Int32
	const newPass = "empty-vault-v2-passphrase!"
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, base), TargetDir: mustLocalDir(t, targetOK),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 0x42}, Clock: clk,
		TargetPassphraseProvider: staticPassphraseProvider(newPass, &calls),
	})
	if err != nil || !res.DryLoadPassed || res.MigratedSecrets != 0 || calls.Load() != 1 {
		t.Fatalf("空口令离线库应完成初始化并通过 Dry-Load: err=%v calls=%d res=%+v", err, calls.Load(), res)
	}
	if _, stErr := os.Stat(filepath.Join(targetOK, "vault", "vault.meta.json")); stErr != nil {
		t.Fatalf("空口令离线库必须生成完整 vault.meta.json: %v", stErr)
	}
	verifyVault, err := offline.NewVault(offline.Spec{
		ScopedFS: scopedFS, RootDir: mustLocalDir(t, filepath.Join(targetOK, "vault")),
		Entropy: &detEntropy{seed: 0x43}, Clock: clk, StoreNames: []string{"empty_pass"},
		UnlockMode: offline.UnlockModePassphrase, ReadOnly: true,
	})
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	defer func() { _ = verifyVault.Lock(context.Background()) }()
	if uErr := secret.WithBytes([]byte(newPass), func(box *secret.SecretBox) error {
		return verifyVault.Unlock(context.Background(), box)
	}); uErr != nil {
		t.Fatalf("初始化后的空口令离线库应可正常解锁: %v", uErr)
	}
}
