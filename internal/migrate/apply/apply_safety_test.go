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

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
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
	assertFileAbsent(t, filepath.Join(targetDir, "vault.key"))
	assertFileAbsent(t, filepath.Join(targetDir, "vault"))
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
	assertNoMigrateBackupEntries(t, targetDir)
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
	missingDir := filepath.Join(base, "v2-missing")
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, missingDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 9}, Clock: clk,
		TargetVaultOpener: func(_ context.Context, _ apply.TargetVaultOpenRequest) (apply.TargetVaultHandle, error) {
			return apply.TargetVaultHandle{Vault: fakeVault, Close: fakeVault.Close}, nil
		},
	})
	if !errors.Is(err, apply.ErrDryLoadFailed) || res.DryLoadPassed || res.ConfigPath != "" {
		t.Fatalf("Dry-Load 缺失凭据应 fail-closed 返回 ErrDryLoadFailed 并回滚 config.yaml: err=%v res=%+v", err, res)
	}
	assertFileAbsent(t, filepath.Join(missingDir, "config.yaml"))
	assertFileAbsent(t, filepath.Join(missingDir, "vault.key"))
	assertFileAbsent(t, filepath.Join(missingDir, "vault"))
	assertBilingualError(t, err)

	badGlobPlan := plan
	badGlobPlan.Document.Policy = &yamlcodec.PolicyConfigDTO{
		Guardrail: &yamlcodec.GuardrailConfigDTO{ProtectedPaths: []string{"/etc/[unclosed"}},
	}
	globDir := filepath.Join(base, "v2-glob")
	resGlob, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: badGlobPlan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, globDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 10}, Clock: clk,
	})
	if !errors.Is(err, apply.ErrDryLoadFailed) || resGlob.DryLoadPassed {
		t.Fatalf("非法 protected_paths Glob 应在阶段 0 写盘前拦截: err=%v res=%+v", err, resGlob)
	}
	assertFileAbsent(t, filepath.Join(globDir, "config.yaml"))
	assertFileAbsent(t, filepath.Join(globDir, "vault.key"))
	assertFileAbsent(t, filepath.Join(globDir, "vault"))
}

func TestApply_FailureZeroPollutionAndOverwriteRollback(t *testing.T) {
	scopedFS := osfs.NewScopedRootFS()
	clk := fixedClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}

	t.Run("invalid_proxy_dag_blocked_before_any_write", func(t *testing.T) { testApplyInvalidDAGZeroWrite(t, scopedFS, clk) })
	t.Run("dry_load_failure_with_overwrite_restores_previous_config_and_known_hosts", func(t *testing.T) { testApplyOverwriteRollbackRestoresFiles(t, scopedFS, clk) })
	t.Run("overwrite_phase1_failure_restores_existing_v2_vault_and_key", func(t *testing.T) { testApplyOverwriteFailureRestoresExistingVault(t, scopedFS, clk) })
	t.Run("close_vault_failure_resets_dry_load_passed_and_rolls_back", func(t *testing.T) { testApplyCloseVaultFailureRollsBack(t, scopedFS, clk) })
	t.Run("target_known_hosts_symlink_rejected_before_writing_config", func(t *testing.T) { testApplyTargetKnownHostsSymlinkRejected(t, scopedFS, clk) })
	t.Run("phase1_rollback_allows_clean_rerun_without_overwrite", func(t *testing.T) { testApplyPhase1RollbackAllowsCleanRerun(t, scopedFS, clk) })
}

func testApplyInvalidDAGZeroWrite(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	base := t.TempDir()
	sourceDir := filepath.Join(base, "src")
	targetDir := filepath.Join(base, "dst")
	legacyCfg, plan := buildBasicOfflineKeyFilePlan(t, sourceDir, []legacyOfflineItemSpec{
		{id: "pw1", value: "v1"}, {id: "pw2", value: "v2"},
	}, "")
	badPlan := plan
	badNodes := maps.Clone(plan.Document.Inventory.Nodes)
	n1 := badNodes["n1"]
	n1.Proxy = &yamlcodec.ProxyRouteDTO{Kind: "jump", Hops: []string{"10.0.0.2"}}
	badNodes["n1"] = n1
	badPlan.Document.Inventory.Nodes = badNodes

	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: badPlan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 0x71}, Clock: clk,
	})
	if !errors.Is(err, apply.ErrDryLoadFailed) || !errors.Is(err, inventory.ErrMissingProxyHop) || res.DryLoadPassed {
		t.Fatalf("悬空 ProxyJump 必须在阶段 0 写盘前返回 ErrDryLoadFailed+ErrMissingProxyHop: err=%v res=%+v", err, res)
	}
	assertFileAbsent(t, filepath.Join(targetDir, "config.yaml"))
	assertFileAbsent(t, filepath.Join(targetDir, "vault.key"))
	assertFileAbsent(t, filepath.Join(targetDir, "vault"))
}

func testApplyOverwriteRollbackRestoresFiles(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	base := t.TempDir()
	sourceDir := filepath.Join(base, "src")
	targetDir := filepath.Join(base, "dst")
	legacyCfg, plan := buildBasicOfflineKeyFilePlan(t, sourceDir, []legacyOfflineItemSpec{
		{id: "pw1", value: "v1"}, {id: "pw2", value: "v2"},
	}, "")
	prevCfg := []byte("version: 2\ninventory: {}\n")
	prevKH := []byte("old.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOldKH\n")
	srcKH := []byte("new.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINewKH\n")
	mustWriteFile(t, filepath.Join(sourceDir, "known_hosts"), srcKH, 0o600)
	mustWriteFile(t, filepath.Join(targetDir, "config.yaml"), prevCfg, 0o600)
	mustWriteFile(t, filepath.Join(targetDir, "known_hosts"), prevKH, 0o600)

	fakeVault := newMemoryTargetVault()
	fakeVault.dropOnDryRun["offline/pw2"] = true
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 0x72}, Clock: clk, Overwrite: true, CopyKnownHosts: true,
		TargetVaultOpener: func(_ context.Context, _ apply.TargetVaultOpenRequest) (apply.TargetVaultHandle, error) {
			return apply.TargetVaultHandle{Vault: fakeVault, Close: fakeVault.Close}, nil
		},
	})
	if !errors.Is(err, apply.ErrDryLoadFailed) || res.DryLoadPassed || res.KnownHostsCopied {
		t.Fatalf("期望 ErrDryLoadFailed 并复位状态: err=%v res=%+v", err, res)
	}
	if got, rErr := os.ReadFile(filepath.Join(targetDir, "config.yaml")); rErr != nil || !bytes.Equal(got, prevCfg) {
		t.Fatalf("Overwrite=true 下阶段 3 失败必须恢复覆盖前 config.yaml: err=%v got=%q", rErr, got)
	}
	if gotKH, rErr := os.ReadFile(filepath.Join(targetDir, "known_hosts")); rErr != nil || !bytes.Equal(gotKH, prevKH) {
		t.Fatalf("Overwrite=true 下阶段 3 失败必须恢复覆盖前 known_hosts: err=%v got=%q", rErr, gotKH)
	}
	assertNoMigrateBackupEntries(t, targetDir)
}

func testApplyOverwriteFailureRestoresExistingVault(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	base := t.TempDir()
	goodSrc := filepath.Join(base, "good-src")
	targetDir := filepath.Join(base, "dst")
	goodCfg, goodPlan := buildBasicOfflineKeyFilePlan(t, goodSrc, []legacyOfflineItemSpec{
		{id: "pw1", value: "live-v2-pw1"}, {id: "pw2", value: "live-v2-pw2"},
	}, "")
	res1, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: goodPlan, LegacyConfig: goodCfg, SourceDir: mustLocalDir(t, goodSrc), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 0x81}, Clock: clk,
	})
	if err != nil || !res1.DryLoadPassed {
		t.Fatalf("初始化既有正常 v2 状态失败: err=%v res=%+v", err, res1)
	}
	origKey, err := os.ReadFile(filepath.Join(targetDir, "vault.key"))
	if err != nil {
		t.Fatalf("读既有 vault.key: %v", err)
	}
	origCfg, err := os.ReadFile(filepath.Join(targetDir, "config.yaml"))
	if err != nil {
		t.Fatalf("读既有 config.yaml: %v", err)
	}

	// 二次 --overwrite 迁移的旧库缺少 pw2 -> 阶段 1 失败，必须原子恢复既有 vault.key、vault/ 与 config.yaml！
	brokenSrc := filepath.Join(base, "broken-src")
	brokenCfg, brokenPlan := buildBasicOfflineKeyFilePlan(t, brokenSrc, []legacyOfflineItemSpec{
		{id: "pw1", value: "new-partial-pw1"},
	}, "")
	if _, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: brokenPlan, LegacyConfig: brokenCfg, SourceDir: mustLocalDir(t, brokenSrc), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 0x82}, Clock: clk, Overwrite: true,
	}); !errors.Is(err, apply.ErrPhase1Failed) {
		t.Fatalf("缺凭据二次 --overwrite 应中止阶段 1: got=%v", err)
	}

	gotKey, err := os.ReadFile(filepath.Join(targetDir, "vault.key"))
	if err != nil || !bytes.Equal(gotKey, origKey) {
		t.Fatalf("--overwrite 失败后必须完整恢复原 vault.key: err=%v", err)
	}
	gotCfg, err := os.ReadFile(filepath.Join(targetDir, "config.yaml"))
	if err != nil || !bytes.Equal(gotCfg, origCfg) {
		t.Fatalf("--overwrite 失败后必须保留原 config.yaml: err=%v", err)
	}
	assertNoMigrateBackupEntries(t, targetDir)

	v2Vault, err := offline.NewVault(offline.Spec{
		ScopedFS: scopedFS, RootDir: mustLocalDir(t, filepath.Join(targetDir, "vault")),
		Entropy: &detEntropy{seed: 0x83}, Clock: clk, StoreNames: []string{"offline"},
		UnlockMode: offline.UnlockModeKeyFile,
		KeyFile:    offline.KeyFileSpec{ScopedFS: scopedFS, RootDir: mustLocalDir(t, targetDir), FileName: mustLocalDest(t, "vault.key")},
		ReadOnly:   true,
	})
	if err != nil {
		t.Fatalf("打开恢复后的既有 v2 offline.Vault 失败: %v", err)
	}
	defer func() { _ = v2Vault.Lock(context.Background()) }()
	assertVaultSecretEquals(t, v2Vault, "offline", "pw1", "live-v2-pw1")
	assertVaultSecretEquals(t, v2Vault, "offline", "pw2", "live-v2-pw2")
}

func assertNoMigrateBackupEntries(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	for _, ent := range entries {
		if bytes.Contains([]byte(ent.Name()), []byte(".xops-migrate-bak-")) {
			t.Fatalf("目录 %q 不应残留暂存备份项: %q", dir, ent.Name())
		}
	}
}

func testApplyCloseVaultFailureRollsBack(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	base := t.TempDir()
	sourceDir := filepath.Join(base, "src")
	targetDir := filepath.Join(base, "dst")
	legacyCfg, plan := buildBasicOfflineKeyFilePlan(t, sourceDir, []legacyOfflineItemSpec{
		{id: "pw1", value: "v1"}, {id: "pw2", value: "v2"},
	}, "")
	fakeVault := newMemoryTargetVault()
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 0x75}, Clock: clk,
		TargetVaultOpener: func(_ context.Context, _ apply.TargetVaultOpenRequest) (apply.TargetVaultHandle, error) {
			return apply.TargetVaultHandle{
				Vault: fakeVault,
				Close: func() error { return ports.ErrPermissionDenied },
			}, nil
		},
	})
	if !errors.Is(err, apply.ErrApplyFailed) || res.DryLoadPassed || res.ConfigPath != "" {
		t.Fatalf("closeAllVaults 失败应返回 ErrApplyFailed 并复位 DryLoadPassed 与 ConfigPath: err=%v res=%+v", err, res)
	}
	assertFileAbsent(t, filepath.Join(targetDir, "config.yaml"))
	assertFileAbsent(t, filepath.Join(targetDir, "vault.key"))
	assertFileAbsent(t, filepath.Join(targetDir, "vault"))
}

func testApplyTargetKnownHostsSymlinkRejected(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 非管理员环境不支持创建符号链接")
	}
	base := t.TempDir()
	sourceDir := filepath.Join(base, "src")
	targetDir := filepath.Join(base, "dst")
	legacyCfg, plan := buildBasicOfflineKeyFilePlan(t, sourceDir, []legacyOfflineItemSpec{
		{id: "pw1", value: "v1"}, {id: "pw2", value: "v2"},
	}, "")
	mustWriteFile(t, filepath.Join(sourceDir, "known_hosts"), []byte("src.local ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISrc\n"), 0o600)
	outside := filepath.Join(base, "outside_kh")
	mustWriteFile(t, outside, []byte("outside"), 0o600)
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(targetDir, "known_hosts")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	_, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 0x76}, Clock: clk, CopyKnownHosts: true,
	})
	if !errors.Is(err, apply.ErrPhase2Failed) || !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("目标目录符号链接 known_hosts 应在写 config.yaml 前被拒绝: got=%v", err)
	}
	assertFileAbsent(t, filepath.Join(targetDir, "config.yaml"))
	assertFileAbsent(t, filepath.Join(targetDir, "vault.key"))
	assertFileAbsent(t, filepath.Join(targetDir, "vault"))
}

func testApplyPhase1RollbackAllowsCleanRerun(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	base := t.TempDir()
	sourceDir := filepath.Join(base, "src")
	targetDir := filepath.Join(base, "dst")
	expiredAt := clk.Now().Add(-time.Hour)
	legacyCfg, plan := buildBasicOfflineKeyFilePlan(t, sourceDir, []legacyOfflineItemSpec{
		{id: "pw1", value: "v1"}, {id: "pw2", value: "v2", expiresAt: &expiredAt},
	}, "")

	if _, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 0x73}, Clock: clk,
	}); !errors.Is(err, apply.ErrPhase1Failed) {
		t.Fatalf("首次未传 IncludeExpired 应中止阶段 1: got=%v", err)
	}
	assertFileAbsent(t, filepath.Join(targetDir, "config.yaml"))
	assertFileAbsent(t, filepath.Join(targetDir, "vault.key"))
	assertFileAbsent(t, filepath.Join(targetDir, "vault"))

	// 清理干净后，用户无需 --overwrite 即可直接修复参数重跑并成功通过 Dry-Load！
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, sourceDir), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 0x74}, Clock: clk, IncludeExpired: true,
	})
	if err != nil || !res.DryLoadPassed || res.MigratedSecrets != 2 {
		t.Fatalf("回滚后不带 --overwrite 重跑应直接成功: err=%v res=%+v", err, res)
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
	assertFileAbsent(t, filepath.Join(targetDir, "config.yaml"))
	assertFileAbsent(t, filepath.Join(targetDir, "known_hosts"))
	assertFileAbsent(t, filepath.Join(targetDir, "vault.key"))
	assertFileAbsent(t, filepath.Join(targetDir, "vault"))
	assertBilingualError(t, err)
}

func assertFileAbsent(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("文件 %q 不应存在: stat=%v", p, err)
	}
}
