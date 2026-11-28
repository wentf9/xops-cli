package apply_test

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

func buildBasicOfflineKeyFilePlan(t *testing.T, sourceDir string, items []legacyOfflineItemSpec, extraYAML string) (legacyschema.LegacyConfig, transform.ConfigMigrationPlan) {
	t.Helper()
	buildLegacyKeyFileVault(t, filepath.Join(sourceDir, "credentials"), filepath.Join(sourceDir, "credentials.key"), "offline", items)
	rawYAML := `
schema_version: 2
credential:
  default_store: offline
  stores:
    offline:
      type: encrypted-file
      path: credentials
      unlock: key-file
      key_file: credentials.key
hosts:
  h1: { address: 10.1.0.1 }
identities:
  id1:
    user: ops
    auth_type: password
    login_password_ref: { store_id: offline, item_id: pw1 }
nodes:
  n1:
    host_ref: h1
    identity_ref: id1
    sudo_mode: sudo
    privilege_password_ref: { store_id: offline, item_id: pw2 }
` + extraYAML
	legacyCfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(rawYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML: %v", err)
	}
	plan, err := transform.TransformConfig(context.Background(), legacyCfg, transform.ConfigTransformOptions{
		TargetOfflineVaultDir: "vault",
		TargetVaultKeyPath:    "vault.key",
	})
	if err != nil || plan.Report.HasBlocking() {
		t.Fatalf("TransformConfig: err=%v findings=%+v", err, plan.Report.Findings)
	}
	return legacyCfg, plan
}

func TestApply_Phase1FailuresNeverWriteConfigYAML(t *testing.T) {
	scopedFS := osfs.NewScopedRootFS()
	clk := fixedClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	t.Run("missing_expected_secret_in_legacy_vault", func(t *testing.T) { testPhase1MissingSecret(t, scopedFS, clk) })
	t.Run("put_and_verify_mismatch_aborts_and_closes_vault", func(t *testing.T) { testPhase1VerifyMismatch(t, scopedFS, clk) })
	t.Run("wrong_legacy_passphrase_aborts_phase1", func(t *testing.T) { testPhase1WrongPassphrase(t, scopedFS, clk) })
}

func testPhase1MissingSecret(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	base := t.TempDir()
	sourceDir := filepath.Join(base, "src")
	targetDir := filepath.Join(base, "dst")
	legacyCfg, plan := buildBasicOfflineKeyFilePlan(t, sourceDir, []legacyOfflineItemSpec{{id: "pw1", value: "v1"}}, "")
	_, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan:         plan,
		LegacyConfig: legacyCfg,
		SourceDir:    mustLocalDir(t, sourceDir),
		TargetDir:    mustLocalDir(t, targetDir),
		ScopedFS:     scopedFS,
		Entropy:      &detEntropy{seed: 1},
		Clock:        clk,
	})
	if !errors.Is(err, apply.ErrPhase1Failed) || !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("缺凭据应中止阶段 1 并包装 ErrSecretNotFound: got=%v", err)
	}
	assertFileAbsent(t, filepath.Join(targetDir, "config.yaml"))
	assertBilingualError(t, err)
}

func testPhase1VerifyMismatch(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	base := t.TempDir()
	sourceDir := filepath.Join(base, "src")
	targetDir := filepath.Join(base, "dst")
	legacyCfg, plan := buildBasicOfflineKeyFilePlan(t, sourceDir, []legacyOfflineItemSpec{
		{id: "pw1", value: "v1"},
		{id: "pw2", value: "v2"},
	}, "")
	fakeVault := newMemoryTargetVault()
	fakeVault.failPutAt = 2
	fakeVault.failPutErr = ports.ErrSecretVerifyFailed

	_, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan:         plan,
		LegacyConfig: legacyCfg,
		SourceDir:    mustLocalDir(t, sourceDir),
		TargetDir:    mustLocalDir(t, targetDir),
		ScopedFS:     scopedFS,
		Entropy:      &detEntropy{seed: 2},
		Clock:        clk,
		TargetVaultOpener: func(_ context.Context, _ apply.TargetVaultOpenRequest) (apply.TargetVaultHandle, error) {
			return apply.TargetVaultHandle{Vault: fakeVault, Close: fakeVault.Close}, nil
		},
	})
	if !errors.Is(err, apply.ErrPhase1Failed) || !errors.Is(err, apply.ErrVerifyMismatch) {
		t.Fatalf("回读校验失配应同时命中 ErrPhase1Failed 与 ErrVerifyMismatch: got=%v", err)
	}
	if fakeVault.closeCount.Load() == 0 {
		t.Fatal("阶段 1 中止必须关闭/清零已打开的目标 Vault 句柄")
	}
	assertFileAbsent(t, filepath.Join(targetDir, "config.yaml"))
	assertBilingualError(t, err)
}

func testPhase1WrongPassphrase(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	base := t.TempDir()
	sourceDir := filepath.Join(base, "src")
	targetDir := filepath.Join(base, "dst")
	buildLegacyGoldenPasswordVault(t, filepath.Join(sourceDir, "credentials"))
	rawYAML := `
schema_version: 2
credential:
  default_store: offline
  stores:
    offline: { type: encrypted-file, path: credentials, unlock: prompt }
hosts: { h1: { address: 10.0.0.1 } }
identities: { id1: { user: root, auth_type: password, login_password_ref: { store_id: offline, item_id: "` + goldenItemID + `" } } }
nodes: { n1: { host_ref: h1, identity_ref: id1 } }
`
	legacyCfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(rawYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML: %v", err)
	}
	plan, err := transform.TransformConfig(context.Background(), legacyCfg, transform.ConfigTransformOptions{
		TargetOfflineVaultDir: "vault",
	})
	if err != nil || plan.Report.HasBlocking() {
		t.Fatalf("TransformConfig: err=%v findings=%+v", err, plan.Report.Findings)
	}
	_, err = apply.Apply(context.Background(), apply.ApplyRequest{
		Plan:                     plan,
		LegacyConfig:             legacyCfg,
		SourceDir:                mustLocalDir(t, sourceDir),
		TargetDir:                mustLocalDir(t, targetDir),
		ScopedFS:                 scopedFS,
		Entropy:                  &detEntropy{seed: 3},
		Clock:                    clk,
		LegacyPassphraseProvider: staticPassphraseProvider("wrong-passphrase", nil),
		TargetPassphraseProvider: staticPassphraseProvider("new-passphrase", nil),
	})
	if !errors.Is(err, apply.ErrPhase1Failed) || !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("错口令应中止阶段 1 并返回 ErrAuthFailed: got=%v", err)
	}
	assertFileAbsent(t, filepath.Join(targetDir, "config.yaml"))
}

func TestApply_OverwriteGuardAndOverwriteTrue(t *testing.T) {
	base := t.TempDir()
	sourceDir := filepath.Join(base, "src")
	legacyCfg, plan := buildBasicOfflineKeyFilePlan(t, sourceDir, []legacyOfflineItemSpec{
		{id: "pw1", value: "v1"},
		{id: "pw2", value: "v2"},
	}, "")
	scopedFS := osfs.NewScopedRootFS()
	clk := fixedClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}

	t.Run("existing_config_yaml_rejected", func(t *testing.T) { testOverwriteRejectsConfig(t, base, sourceDir, legacyCfg, plan, scopedFS, clk) })
	t.Run("existing_vault_dir_rejected", func(t *testing.T) { testOverwriteRejectsVaultDir(t, base, sourceDir, legacyCfg, plan, scopedFS, clk) })
	t.Run("existing_vault_key_rejected", func(t *testing.T) { testOverwriteRejectsVaultKey(t, base, sourceDir, legacyCfg, plan, scopedFS, clk) })
	t.Run("overwrite_true_replaces_and_passes_dry_load", func(t *testing.T) { testOverwriteTrueRerun(t, base, sourceDir, legacyCfg, plan, scopedFS, clk) })
}

func testOverwriteRejectsConfig(t *testing.T, base, sourceDir string, legacyCfg legacyschema.LegacyConfig, plan transform.ConfigMigrationPlan, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	targetDir := filepath.Join(base, "t-cfg")
	sentinel := []byte("# existing-v2-config\n")
	mustWriteFile(t, filepath.Join(targetDir, "config.yaml"), sentinel, 0o600)

	_, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 4}, Clock: clk,
	})
	if !errors.Is(err, apply.ErrTargetExists) {
		t.Fatalf("期望 ErrTargetExists: got=%v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(targetDir, "config.yaml")); !bytes.Equal(got, sentinel) {
		t.Fatalf("防覆盖失败：既有 config.yaml 被改动: %q", got)
	}
	assertFileAbsent(t, filepath.Join(targetDir, "vault.key"))
	assertBilingualError(t, err)
}

func testOverwriteRejectsVaultDir(t *testing.T, base, sourceDir string, legacyCfg legacyschema.LegacyConfig, plan transform.ConfigMigrationPlan, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	targetDir := filepath.Join(base, "t-vault")
	if err := os.MkdirAll(filepath.Join(targetDir, "vault"), 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	_, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 5}, Clock: clk,
	})
	if !errors.Is(err, apply.ErrTargetExists) {
		t.Fatalf("已有 vault/ 目录应返回 ErrTargetExists: got=%v", err)
	}
}

func testOverwriteRejectsVaultKey(t *testing.T, base, sourceDir string, legacyCfg legacyschema.LegacyConfig, plan transform.ConfigMigrationPlan, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	targetDir := filepath.Join(base, "t-key")
	mustWriteFile(t, filepath.Join(targetDir, "vault.key"), make([]byte, 32), 0o600)
	_, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 6}, Clock: clk,
	})
	if !errors.Is(err, apply.ErrTargetExists) {
		t.Fatalf("已有 vault.key 应返回 ErrTargetExists: got=%v", err)
	}
}

func testOverwriteTrueRerun(t *testing.T, base, sourceDir string, legacyCfg legacyschema.LegacyConfig, plan transform.ConfigMigrationPlan, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	targetDir := filepath.Join(base, "t-rerun")
	res1, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 0x10}, Clock: clk,
	})
	if err != nil || !res1.DryLoadPassed {
		t.Fatalf("首次 Apply 失败: err=%v res=%+v", err, res1)
	}
	key1, err := os.ReadFile(filepath.Join(targetDir, "vault.key"))
	if err != nil {
		t.Fatalf("读首次 vault.key: %v", err)
	}
	if _, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 0x20}, Clock: clk,
	}); !errors.Is(err, apply.ErrTargetExists) {
		t.Fatalf("二次默认应返回 ErrTargetExists: got=%v", err)
	}
	res2, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 0x99}, Clock: clk, Overwrite: true,
	})
	if err != nil || !res2.DryLoadPassed || res2.MigratedSecrets != 2 {
		t.Fatalf("Overwrite=true 重跑失败: err=%v res=%+v", err, res2)
	}
	key2, err := os.ReadFile(filepath.Join(targetDir, "vault.key"))
	if err != nil || bytes.Equal(key1, key2) {
		t.Fatalf("Overwrite=true 重跑应生成全新 32B 随机 vault.key: err=%v", err)
	}
}

func TestApply_BlockingPlanAndLegacyIsolationAndDryLoadGuards(t *testing.T) {
	scopedFS := osfs.NewScopedRootFS()
	clk := fixedClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	t.Run("blocking_plan_rejected_before_any_io", func(t *testing.T) { testBlockingPlanRejected(t, scopedFS, clk) })
	t.Run("legacy_vault_or_key_overlap_rejected", func(t *testing.T) { testLegacyOverlapRejected(t, scopedFS, clk) })
	t.Run("dry_load_detects_missing_secret_and_invalid_protected_glob", func(t *testing.T) { testDryLoadFailureGuards(t, scopedFS, clk) })
}

func testBlockingPlanRejected(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	base := t.TempDir()
	rawYAML := `
schema_version: 2
guardrail:
  disabled: true
hosts: { h1: { address: 10.0.0.1 } }
identities: { id1: { user: ops, auth_type: agent } }
nodes: { n1: { host_ref: h1, identity_ref: id1 } }
`
	legacyCfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(rawYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML: %v", err)
	}
	plan, err := transform.TransformConfig(context.Background(), legacyCfg, transform.ConfigTransformOptions{})
	if err != nil || !plan.Report.HasBlocking() {
		t.Fatalf("期望产生 Blocking 项: err=%v findings=%+v", err, plan.Report.Findings)
	}
	targetDir := filepath.Join(base, "dst")
	_, err = apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, base), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Clock: clk,
	})
	if !errors.Is(err, transform.ErrTransformFailed) {
		t.Fatalf("含阻断项的规划必须 fail-closed 返回 BlockingError: got=%v", err)
	}
	assertFileAbsent(t, targetDir)
}

func testLegacyOverlapRejected(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	base := t.TempDir()
	sourceDir := filepath.Join(base, "shared")
	legacyCfg, plan := buildBasicOfflineKeyFilePlan(t, sourceDir, []legacyOfflineItemSpec{
		{id: "pw1", value: "v1"},
		{id: "pw2", value: "v2"},
	}, "")

	badKeyPlan := clonePlanWithOfflineStore(plan, func(st *yamlcodec.VaultStoreDTO) {
		st.KeyFile = filepath.Join(sourceDir, "credentials.key")
	})
	if _, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: badKeyPlan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, filepath.Join(base, "v2-bad-key")),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 7}, Clock: clk,
	}); !errors.Is(err, apply.ErrPhase1Failed) {
		t.Fatalf("目标 key_file 与旧 credentials.key 重叠应返回 ErrPhase1Failed: got=%v", err)
	}

	badDirPlan := clonePlanWithOfflineStore(plan, func(st *yamlcodec.VaultStoreDTO) {
		st.Path = filepath.Join(sourceDir, "credentials")
	})
	if _, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: badDirPlan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, filepath.Join(base, "v2-bad-dir")),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 8}, Clock: clk,
	}); !errors.Is(err, apply.ErrPhase1Failed) {
		t.Fatalf("目标 vault 目录与旧 credentials 重叠应返回 ErrPhase1Failed: got=%v", err)
	}
}

func clonePlanWithOfflineStore(plan transform.ConfigMigrationPlan, mutate func(*yamlcodec.VaultStoreDTO)) transform.ConfigMigrationPlan {
	cp := plan
	vCopy := *plan.Document.Vault
	vCopy.Stores = maps.Clone(plan.Document.Vault.Stores)
	st := vCopy.Stores["offline"]
	mutate(&st)
	vCopy.Stores["offline"] = st
	cp.Document.Vault = &vCopy
	return cp
}

func testDryLoadFailureGuards(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	base := t.TempDir()
	sourceDir := filepath.Join(base, "src")
	legacyCfg, plan := buildBasicOfflineKeyFilePlan(t, sourceDir, []legacyOfflineItemSpec{
		{id: "pw1", value: "v1"},
		{id: "pw2", value: "v2"},
	}, "")

	fakeVault := newMemoryTargetVault()
	fakeVault.dropOnDryRun["offline/pw2"] = true
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, filepath.Join(base, "v2-missing")),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 9}, Clock: clk,
		TargetVaultOpener: func(_ context.Context, _ apply.TargetVaultOpenRequest) (apply.TargetVaultHandle, error) {
			return apply.TargetVaultHandle{Vault: fakeVault, Close: fakeVault.Close}, nil
		},
	})
	if !errors.Is(err, apply.ErrDryLoadFailed) || res.DryLoadPassed {
		t.Fatalf("Dry-Load 缺失凭据应 fail-closed 返回 ErrDryLoadFailed: err=%v res=%+v", err, res)
	}
	assertBilingualError(t, err)

	badGlobPlan := plan
	badGlobPlan.Document.Policy = &yamlcodec.PolicyConfigDTO{
		Guardrail: &yamlcodec.GuardrailConfigDTO{ProtectedPaths: []string{"/etc/[unclosed"}},
	}
	resGlob, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: badGlobPlan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, filepath.Join(base, "v2-glob")),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 10}, Clock: clk,
	})
	if !errors.Is(err, apply.ErrDryLoadFailed) || resGlob.DryLoadPassed {
		t.Fatalf("非法 protected_paths Glob 应在 Dry-Load 拦截: err=%v res=%+v", err, resGlob)
	}
}

func TestApply_KnownHostsCopyAndSymlinkRejection(t *testing.T) {
	scopedFS := osfs.NewScopedRootFS()
	clk := fixedClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	t.Run("missing_known_hosts_succeeds_silently", func(t *testing.T) { testKnownHostsMissing(t, scopedFS, clk) })
	t.Run("same_source_and_target_dir_leaves_known_hosts_untouched", func(t *testing.T) { testKnownHostsSameDir(t, scopedFS, clk) })
	t.Run("symlink_known_hosts_rejected", func(t *testing.T) { testKnownHostsSymlinkRejected(t, scopedFS, clk) })
}

func testKnownHostsMissing(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	base := t.TempDir()
	sourceDir := filepath.Join(base, "src")
	legacyCfg, plan := buildBasicOfflineKeyFilePlan(t, sourceDir, []legacyOfflineItemSpec{{id: "pw1", value: "v1"}, {id: "pw2", value: "v2"}}, "")
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, filepath.Join(base, "dst")),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 11}, Clock: clk, CopyKnownHosts: true,
	})
	if err != nil || !res.DryLoadPassed || res.KnownHostsCopied {
		t.Fatalf("缺失 known_hosts 应静默跳过并成功: err=%v res=%+v", err, res)
	}
}

func testKnownHostsSameDir(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	dir := t.TempDir()
	khPath := filepath.Join(dir, "known_hosts")
	mustWriteFile(t, khPath, []byte("host.local ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISameDir\n"), 0o600)
	legacyCfg, plan := buildBasicOfflineKeyFilePlan(t, dir, []legacyOfflineItemSpec{{id: "pw1", value: "v1"}, {id: "pw2", value: "v2"}}, "")
	beforeInfo, err := os.Lstat(khPath)
	if err != nil {
		t.Fatalf("Lstat known_hosts: %v", err)
	}
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, dir), TargetDir: mustLocalDir(t, dir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 12}, Clock: clk, CopyKnownHosts: true,
	})
	if err != nil || !res.DryLoadPassed || res.KnownHostsCopied {
		t.Fatalf("同目录迁移不应覆写原 known_hosts: err=%v res=%+v", err, res)
	}
	afterInfo, _ := os.Lstat(khPath)
	if beforeInfo.ModTime().UnixNano() != afterInfo.ModTime().UnixNano() {
		t.Fatal("同目录原 known_hosts mtime 不应变化")
	}
}

func testKnownHostsSymlinkRejected(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 非管理员环境不支持创建符号链接")
	}
	base := t.TempDir()
	sourceDir := filepath.Join(base, "src")
	targetDir := filepath.Join(base, "dst")
	legacyCfg, plan := buildBasicOfflineKeyFilePlan(t, sourceDir, []legacyOfflineItemSpec{{id: "pw1", value: "v1"}, {id: "pw2", value: "v2"}}, "")
	realTarget := filepath.Join(base, "outside_known_hosts")
	mustWriteFile(t, realTarget, []byte("evil ssh-ed25519 AAAA\n"), 0o600)
	if err := os.Symlink(realTarget, filepath.Join(sourceDir, "known_hosts")); err != nil {
		t.Fatalf("os.Symlink: %v", err)
	}
	_, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 13}, Clock: clk, CopyKnownHosts: true,
	})
	if !errors.Is(err, apply.ErrPhase2Failed) || !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("符号链接 known_hosts 必须被拒绝: got=%v", err)
	}
	assertFileAbsent(t, filepath.Join(targetDir, "known_hosts"))
	assertBilingualError(t, err)
}

func assertFileAbsent(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("文件 %q 不应存在: stat=%v", p, err)
	}
}
