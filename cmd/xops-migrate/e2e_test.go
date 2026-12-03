package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/legacyvault"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
)

// E2E-1: 验证旧版 Schema v1 目录与缺失 schema_version 配置在 plan/apply 下均 Fail-Closed 拒载并输出 EN/ZH 与 JSON 升级引导。
func TestE2E1_SchemaV1Reject_PlanAndApply(t *testing.T) {
	defer goleak.VerifyNone(t)

	v1Dir := migrateTestdataDir(t, "schema_v1_reject")
	targetDir := t.TempDir()

	for _, cmd := range []string{"plan", "apply"} {
		assertSchemaV1CommandRejected(t, cmd, v1Dir, targetDir)
	}

	// 仅含缺失 schema_version 的 xops_config.yaml（无 secret.key）同样被拒载。
	onlyCfgDir := t.TempDir()
	rawV1, err := os.ReadFile(filepath.Join(v1Dir, "xops_config.yaml"))
	if err != nil {
		t.Fatalf("读 v1 配置样本失败: %v", err)
	}
	if err := os.WriteFile(filepath.Join(onlyCfgDir, "xops_config.yaml"), rawV1, 0o600); err != nil {
		t.Fatalf("写隔离 v1 配置失败: %v", err)
	}
	var outOnly, errOnly bytes.Buffer
	code := runCLI(context.Background(), []string{"plan", "--source-dir", onlyCfgDir, "--json"}, cliDeps{
		Stdout: &outOnly, Stderr: &errOnly, Env: newTestEnv(t, nil),
	})
	if code == exitOK || !strings.Contains(outOnly.String(), "legacy_schema_v1_unsupported") {
		t.Fatalf("省略 schema_version 的配置应按 v1 拒载: code=%d out=%s", code, outOnly.String())
	}
	if _, statErr := os.Stat(filepath.Join(targetDir, "config.yaml")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("拒载路径绝不允许写出目标 config.yaml: %v", statErr)
	}
}

func assertSchemaV1CommandRejected(t *testing.T, cmd, v1Dir, targetDir string) {
	t.Helper()
	var outEn, errEn bytes.Buffer
	code := runCLI(context.Background(), []string{cmd, "--source-dir", v1Dir, "--target-dir", targetDir, "--lang", "en"}, cliDeps{
		Stdout: &outEn, Stderr: &errEn, Env: newTestEnv(t, nil),
	})
	if code == exitOK || !strings.Contains(errEn.String(), "secret.key") {
		t.Fatalf("%s(en) 应拒载旧 v1 目录并提示 secret.key: code=%d stderr=%s", cmd, code, errEn.String())
	}

	var outZh, errZh bytes.Buffer
	code = runCLI(context.Background(), []string{cmd, "--source-dir", v1Dir, "--target-dir", targetDir, "--lang", "zh"}, cliDeps{
		Stdout: &outZh, Stderr: &errZh, Env: newTestEnv(t, nil),
	})
	if code == exitOK || !strings.Contains(errZh.String(), "旧版 Schema v1") {
		t.Fatalf("%s(zh) 应输出中文旧 v1 升级引导: code=%d stderr=%s", cmd, code, errZh.String())
	}

	var outJSON, errJSON bytes.Buffer
	code = runCLI(context.Background(), []string{cmd, "--source-dir", v1Dir, "--target-dir", targetDir, "--json"}, cliDeps{
		Stdout: &outJSON, Stderr: &errJSON, Env: newTestEnv(t, nil),
	})
	if code == exitOK {
		t.Fatalf("%s(--json) 应返回非 0 退出码", cmd)
	}
	var errView cliErrorJSON
	if err := jsonv2.Unmarshal(outJSON.Bytes(), &errView); err != nil || errView.ErrorCode != "legacy_schema_v1_unsupported" {
		t.Fatalf("%s(--json) 错误码异常: err=%v view=%+v", cmd, err, errView)
	}
}

// E2E-2: 离线库 key-file & prompt 全链路迁移 -> 旧目录零写副作用 -> 新 32B vault.key 隔离 -> 真实 v2 Store/Vault + 真实 cmd/xops doctor 0 错误。
func TestE2E2_OfflineVaultDual_KeyFileAndPrompt_FullRealV2Verify(t *testing.T) {
	defer goleak.VerifyNone(t)

	xopsBin := buildRealXopsBinary(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("keyfile_case", func(t *testing.T) {
		runE2E2KeyFileCase(t, xopsBin, now)
	})
	t.Run("prompt_case", func(t *testing.T) {
		runE2E2PromptCase(t, xopsBin, now)
	})
}

func runE2E2KeyFileCase(t *testing.T, xopsBin string, now time.Time) {
	srcDir := filepath.Join(t.TempDir(), "legacy-keyfile")
	targetDir := filepath.Join(t.TempDir(), "v2-keyfile")
	copyDirTree(t, migrateTestdataDir(t, "offline_vault_dual", "keyfile_case"), srcDir)

	oldKeyBytes, err := os.ReadFile(filepath.Join(srcDir, "credentials.key"))
	if err != nil {
		t.Fatalf("读旧 credentials.key: %v", err)
	}
	beforeSrc := snapshotDirTree(t, srcDir)

	// 先跑只读 plan --json。
	var planOut, planErr bytes.Buffer
	planCode := runCLI(context.Background(), []string{"plan", "--source-dir", srcDir, "--target-dir", targetDir, "--json"}, cliDeps{
		Stdout: &planOut, Stderr: &planErr, Clock: fixedClock{now: now}, Env: newTestEnv(t, nil),
	})
	if planCode != exitOK {
		t.Fatalf("keyfile_case plan 失败: code=%d out=%s err=%s", planCode, planOut.String(), planErr.String())
	}

	// 再跑 apply --copy-known-hosts --yes --json。
	var applyOut, applyErr bytes.Buffer
	applyCode := runCLI(context.Background(), []string{
		"apply", "--source-dir", srcDir, "--target-dir", targetDir,
		"--copy-known-hosts", "--yes", "--json",
	}, cliDeps{
		Stdout: &applyOut, Stderr: &applyErr, Clock: fixedClock{now: now}, Env: newTestEnv(t, nil),
	})
	if applyCode != exitOK {
		t.Fatalf("keyfile_case apply 失败: code=%d out=%s err=%s", applyCode, applyOut.String(), applyErr.String())
	}
	assertSourceTreeUntouched(t, srcDir, beforeSrc)

	var rep wizard.ConfigReportJSON
	if err := jsonv2.Unmarshal(applyOut.Bytes(), &rep); err != nil {
		t.Fatalf("解码 keyfile apply JSON 报告失败: %v\nraw=%s", err, applyOut.String())
	}
	if !rep.OK || rep.ApplySummary == nil || !rep.ApplySummary.DryLoadPassed || rep.ApplySummary.SecretsMigrated != 2 || rep.ApplySummary.SecretsSkipped != 1 {
		t.Fatalf("keyfile apply 摘要异常: %+v", rep.ApplySummary)
	}

	verifyKeyFileV2ArtifactsAndDoctor(t, xopsBin, targetDir, oldKeyBytes, now)
}

func verifyKeyFileV2ArtifactsAndDoctor(t *testing.T, xopsBin, targetDir string, oldKeyBytes []byte, now time.Time) {
	t.Helper()
	newKeyPath := filepath.Join(targetDir, "vault.key")
	newKeyBytes, err := os.ReadFile(newKeyPath)
	if err != nil || len(newKeyBytes) != offline.KeyFileBytes || bytes.Equal(newKeyBytes, oldKeyBytes) {
		t.Fatalf("新 vault.key 应为 32B 且不同于旧 credentials.key: err=%v len=%d", err, len(newKeyBytes))
	}
	if runtime.GOOS != "windows" {
		if st, sErr := os.Stat(newKeyPath); sErr != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("vault.key 权限应为 0600: err=%v perm=%v", sErr, st.Mode().Perm())
		}
	}

	scopedFS := osfs.NewScopedRootFS()
	invStore, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: scopedFS,
		RootDir:  mustParseLocalDir(t, targetDir),
	})
	if err != nil {
		t.Fatalf("NewYAMLInventoryStore: %v", err)
	}
	doc, _, err := invStore.LoadDocument(context.Background())
	if err != nil || len(doc.Inventory.Nodes) != 2 {
		t.Fatalf("真实 v2 YAMLInventoryStore 加载失败: err=%v nodes=%d", err, len(doc.Inventory.Nodes))
	}

	v2Vault, err := offline.NewVault(offline.Spec{
		ScopedFS:   scopedFS,
		RootDir:    mustParseLocalDir(t, filepath.Join(targetDir, "vault")),
		Entropy:    sys.NewCryptoEntropy(),
		Clock:      fixedClock{now: now},
		StoreNames: []string{"offline"},
		UnlockMode: offline.UnlockModeKeyFile,
		KeyFile: offline.KeyFileSpec{
			ScopedFS: scopedFS,
			RootDir:  mustParseLocalDir(t, targetDir),
			FileName: mustParseLocalDest(t, "vault.key"),
		},
		ReadOnly: true,
	})
	if err != nil {
		t.Fatalf("真实 v2 offline.NewVault: %v", err)
	}
	defer func() { _ = v2Vault.Lock(context.Background()) }()
	assertVaultSecretEquals(t, v2Vault, "offline", "login_pw", "xops-test-login-secret-01")
	assertVaultSecretEquals(t, v2Vault, "offline", "sudo_pw", "xops-test-sudo-secret-02")

	// 实机调用真实 cmd/xops doctor --json，验证 Engine.InventoryDoctor + VaultDoctor 0 错误！
	docOut, docErr := runRealXopsCommand(t, xopsBin, targetDir, "doctor", "--check-vault", "--json")
	if docErr != nil {
		t.Fatalf("真实 xops doctor 失败: %v\noutput=%s", docErr, docOut)
	}
	var docView struct {
		OK        bool `json:"ok"`
		Healthy   bool `json:"healthy"`
		Inventory struct {
			Healthy    bool `json:"healthy"`
			ErrorCount int  `json:"error_count"`
			NodeCount  int  `json:"node_count"`
		} `json:"inventory"`
		Vault struct {
			Healthy bool `json:"healthy"`
		} `json:"vault"`
	}
	if err := jsonv2.Unmarshal([]byte(docOut), &docView); err != nil {
		t.Fatalf("解码 xops doctor JSON 失败: %v\nraw=%s", err, docOut)
	}
	if !docView.OK || !docView.Healthy || !docView.Inventory.Healthy || docView.Inventory.ErrorCount != 0 || docView.Inventory.NodeCount != 2 || !docView.Vault.Healthy {
		t.Fatalf("真实 xops doctor 未达 0 错误健康态: %+v\nraw=%s", docView, docOut)
	}
}

func runE2E2PromptCase(t *testing.T, xopsBin string, now time.Time) {
	srcDir := filepath.Join(t.TempDir(), "legacy-prompt")
	targetDir := filepath.Join(t.TempDir(), "v2-prompt")
	copyDirTree(t, migrateTestdataDir(t, "offline_vault_dual", "prompt_case"), srcDir)

	beforeSrc := snapshotDirTree(t, srcDir)
	const (
		legacyPass = "xops-test-legacy-passphrase"
		newV2Pass  = "xops-test-new-v2-passphrase!"
	)

	// 先直接验证 legacyvault.ReadOfflineSnapshot 100% 验签通过且默认跳过已过期条目。
	var seenItems []string
	var snapSummary legacyvault.OfflineReadSummary
	snapErr := secret.WithBytes([]byte(legacyPass), func(passBox *secret.SecretBox) error {
		var rErr error
		snapSummary, rErr = legacyvault.ReadOfflineSnapshot(context.Background(), legacyvault.OfflineReadRequest{
			ScopedFS:        osfs.NewScopedRootFS(),
			VaultDir:        mustParseLocalDir(t, filepath.Join(srcDir, "credentials")),
			Clock:           fixedClock{now: now},
			ExpectedStoreID: "offline",
		}, passBox, func(meta legacyvault.LegacySecretMeta, _ *secret.SecretBox) error {
			seenItems = append(seenItems, meta.ItemID)
			return nil
		})
		return rErr
	})
	if snapErr != nil || !snapSummary.CommitManifestVerified || len(snapSummary.SkippedExpired) != 1 || !slices.Equal(seenItems, []string{"db_login_pw", "db_su_pw"}) {
		t.Fatalf("legacyvault 验签读 prompt_case 异常: err=%v summary=%+v items=%v", snapErr, snapSummary, seenItems)
	}

	var applyOut, applyErr bytes.Buffer
	code := runCLI(context.Background(), []string{
		"apply", "--source-dir", srcDir, "--target-dir", targetDir, "--yes", "--json",
	}, cliDeps{
		Stdout:                   &applyOut,
		Stderr:                   &applyErr,
		Clock:                    fixedClock{now: now},
		Env:                      newTestEnv(t, nil),
		LegacyPassphraseProvider: staticPassphraseProvider(legacyPass),
		TargetPassphraseProvider: staticPassphraseProvider(newV2Pass),
	})
	if code != exitOK {
		t.Fatalf("prompt_case apply 失败: code=%d out=%s err=%s", code, applyOut.String(), applyErr.String())
	}
	assertSourceTreeUntouched(t, srcDir, beforeSrc)

	verifyPromptV2VaultAndDoctor(t, xopsBin, targetDir, legacyPass, newV2Pass, now)
}

func verifyPromptV2VaultAndDoctor(t *testing.T, xopsBin, targetDir, legacyPass, newV2Pass string, now time.Time) {
	t.Helper()
	scopedFS := osfs.NewScopedRootFS()
	v2Vault, err := offline.NewVault(offline.Spec{
		ScopedFS:   scopedFS,
		RootDir:    mustParseLocalDir(t, filepath.Join(targetDir, "vault")),
		Entropy:    sys.NewCryptoEntropy(),
		Clock:      fixedClock{now: now},
		StoreNames: []string{"offline"},
		UnlockMode: offline.UnlockModePassphrase,
		ReadOnly:   true,
	})
	if err != nil {
		t.Fatalf("NewVault(prompt_case): %v", err)
	}
	defer func() { _ = v2Vault.Lock(context.Background()) }()

	wrongErr := secret.WithBytes([]byte(legacyPass), func(box *secret.SecretBox) error {
		return v2Vault.Unlock(context.Background(), box)
	})
	if !errors.Is(wrongErr, ports.ErrAuthFailed) {
		t.Fatalf("新 v2 passphrase 库应拒绝旧口令: got=%v", wrongErr)
	}
	if err := secret.WithBytes([]byte(newV2Pass), func(box *secret.SecretBox) error {
		return v2Vault.Unlock(context.Background(), box)
	}); err != nil {
		t.Fatalf("新 v2 passphrase 库使用新口令解锁失败: %v", err)
	}
	assertVaultSecretEquals(t, v2Vault, "offline", "db_login_pw", "xops-test-db-login-01")
	assertVaultSecretEquals(t, v2Vault, "offline", "db_su_pw", "xops-test-db-su-02")

	// 实机调用真实 cmd/xops doctor --scope=inventory --json 验证 0 错误。
	docOut, docErr := runRealXopsCommand(t, xopsBin, targetDir, "doctor", "--scope", "inventory", "--json")
	if docErr != nil {
		t.Fatalf("prompt_case 真实 xops doctor(inventory) 失败: %v\noutput=%s", docErr, docOut)
	}
	var docView struct {
		Healthy   bool `json:"healthy"`
		Inventory struct {
			ErrorCount int `json:"error_count"`
			NodeCount  int `json:"node_count"`
		} `json:"inventory"`
	}
	if err := jsonv2.Unmarshal([]byte(docOut), &docView); err != nil || !docView.Healthy || docView.Inventory.ErrorCount != 0 || docView.Inventory.NodeCount != 1 {
		t.Fatalf("prompt_case xops doctor 异常: err=%v view=%+v", err, docView)
	}
}

// E2E-3: 复杂边界配置验证 57 项 ssh_options、.pub 与加密私钥指纹自动推导、CI Fail-Closed、显式参数放行与 TTY 交互向导。
func TestE2E3_ComplexSchemaV2_CIFailClosed_Flags_AndTTY(t *testing.T) {
	defer goleak.VerifyNone(t)

	srcDir := filepath.Join(t.TempDir(), "complex-v2")
	copyDirTree(t, migrateTestdataDir(t, "complex_schema_v2"), srcDir)
	rawCfg, err := os.ReadFile(filepath.Join(srcDir, "xops_config.yaml"))
	if err != nil {
		t.Fatalf("读 complex_schema_v2 失败: %v", err)
	}
	decoded, err := legacyschema.DecodeLegacyConfigYAML(rawCfg)
	if err != nil || len(decoded.SSHOptions.Keys()) != 57 ||
		len(decoded.SSHOptions.SupportedKeys()) != 52 || len(decoded.SSHOptions.CanonicalizeKeys()) != 5 {
		t.Fatalf("complex_schema_v2 应包含 57 项旧 ssh_options（52 支持 + 5 canonicalize_*）: err=%v all=%d sup=%d canon=%d",
			err, len(decoded.SSHOptions.Keys()), len(decoded.SSHOptions.SupportedKeys()), len(decoded.SSHOptions.CanonicalizeKeys()))
	}

	// 1. 无参数非交互 CI 模式必须 Fail-Closed 并输出完整 --json 阻断报告（且本地已自动推导 .pub 与加密私钥指纹）。
	var ciOut, ciErr bytes.Buffer
	ciCode := runCLI(context.Background(), []string{"plan", "--source-dir", srcDir, "--non-interactive", "--json"}, cliDeps{
		Stdout: &ciOut, Stderr: &ciErr, Env: newTestEnv(t, nil),
	})
	if ciCode == exitOK {
		t.Fatalf("无参数 CI 运行 complex_schema_v2 必须阻断: out=%s", ciOut.String())
	}
	var ciRep wizard.ConfigReportJSON
	if err := jsonv2.Unmarshal(ciOut.Bytes(), &ciRep); err != nil {
		t.Fatalf("解码 CI 阻断报告失败: %v\nraw=%s", err, ciOut.String())
	}
	assertComplexCIBlockingReport(t, ciRep)

	// 2. 显式传入 --allow-lossy --rehome-legacy-stores main_vault 清零全部阻断项。
	var flagOut, flagErr bytes.Buffer
	flagCode := runCLI(context.Background(), []string{
		"plan", "--source-dir", srcDir, "--allow-lossy", "--rehome-legacy-stores", "main_vault", "--non-interactive", "--json",
	}, cliDeps{
		Stdout: &flagOut, Stderr: &flagErr, Env: newTestEnv(t, nil),
	})
	if flagCode != exitOK {
		t.Fatalf("显式参数放行应通过: code=%d out=%s err=%s", flagCode, flagOut.String(), flagErr.String())
	}
	var okRep wizard.ConfigReportJSON
	if err := jsonv2.Unmarshal(flagOut.Bytes(), &okRep); err != nil || !okRep.OK || okRep.HasBlocking || len(okRep.Remaps) == 0 {
		t.Fatalf("显式参数放行报告异常: err=%v rep=%+v", err, okRep)
	}

	// 3. TTY 交互向导顺序回答（guardrail->y, legacy store combo->1, missing fp->strip, id remap->y）走通！
	isTTY := true
	ttyInput := strings.NewReader("y\n1\nstrip\ny\n")
	var ttyOut, ttyErr bytes.Buffer
	ttyCode := runCLI(context.Background(), []string{"plan", "--source-dir", srcDir, "--lang", "zh"}, cliDeps{
		Stdin: ttyInput, Stdout: &ttyOut, Stderr: &ttyErr, IsTTY: &isTTY, Env: newTestEnv(t, nil),
	})
	if ttyCode != exitOK || !strings.Contains(ttyOut.String(), "阻断项=0") {
		t.Fatalf("TTY 交互向导应清零全部阻断项: code=%d stdout=%s stderr=%s", ttyCode, ttyOut.String(), ttyErr.String())
	}

	// 4. 独立验证 --keep-helpers-as-v2 可放行纯 helper v1 存储并转换为 v2 external_helper。
	assertHelperOnlyPlanPasses(t)

	// 5. 跨目录完整 apply（pass 重入库 + helper 保留 v2 + 相对 key_path 锚定 + guardrail.audit_log 忽略 +
	// keyboard-interactive login_password_ref 迁移）+ 真实 cmd/xops doctor --check-vault --json 0 错误闭环！
	t.Run("cross_dir_apply_and_real_doctor", func(t *testing.T) {
		runE2E3ComplexApplyAndRealDoctor(t)
	})
}

func assertHelperOnlyPlanPasses(t *testing.T) {
	t.Helper()
	helperDir := t.TempDir()
	const helperOnlyYAML = `
schema_version: 2
credential:
  default_store: ext_h
  stores:
    ext_h:
      type: helper
      command: /usr/local/bin/xops-helper-v1
      args: ["--v2"]
      timeout: 10s
hosts:
  h1:
    address: 192.0.2.99
identities:
  id1:
    user: ops
    auth_type: password
    login_password_ref:
      store_id: ext_h
      item_id: pw1
nodes:
  n1:
    host_ref: h1
    identity_ref: id1
`
	if err := os.WriteFile(filepath.Join(helperDir, "xops_config.yaml"), []byte(helperOnlyYAML), 0o600); err != nil {
		t.Fatalf("写 helper_only 配置失败: %v", err)
	}
	var khOut, khErr bytes.Buffer
	khCode := runCLI(context.Background(), []string{"plan", "--source-dir", helperDir, "--keep-helpers-as-v2", "--json"}, cliDeps{
		Stdout: &khOut, Stderr: &khErr, Env: newTestEnv(t, nil),
	})
	if khCode != exitOK {
		t.Fatalf("--keep-helpers-as-v2 应放行 helper v1 存储: code=%d out=%s err=%s", khCode, khOut.String(), khErr.String())
	}
}

func assertComplexCIBlockingReport(t *testing.T, rep wizard.ConfigReportJSON) {
	t.Helper()
	if rep.OK || !rep.HasBlocking || rep.ErrorCode != "migration_blocked" {
		t.Fatalf("CI 报告应标记阻断: %+v", rep)
	}
	for _, cat := range []string{
		"guardrail_disabled", "guardrail_fallback",
		"legacy_store", "missing_fingerprint", "identifier_remap",
	} {
		if !hasFindingCategory(rep.Findings, "blocking", cat) {
			t.Fatalf("CI 阻断报告缺少分类 %q: %+v", cat, rep.Findings)
		}
	}
	derivedCount := 0
	for _, f := range rep.Findings {
		if f.Category.String() == "fingerprint_derived" {
			derivedCount++
		}
	}
	if derivedCount != 2 {
		t.Fatalf("期望自动补算 2 个指纹（.pub + 加密私钥），实际 %d: %+v", derivedCount, rep.Findings)
	}
}

// E2E-4: 验证真实旧版 user@host:port 节点 ID 作为 proxy_jump 时的端到端迁移与真实 cmd/xops doctor 0 错误，
// 以及遇到悬空跳板时 plan/apply 均零写入拦截、绝不残留损坏 config.yaml 影响新版 xops。
func TestE2E4_LegacyUserHostPortProxyJumpAndZeroBrokenConfigOnFailure(t *testing.T) {
	defer goleak.VerifyNone(t)

	xopsBin := buildRealXopsBinary(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("user_host_port_proxy_jump_remaps_and_passes_real_doctor", func(t *testing.T) {
		runE2E4UserHostPortProxyJumpCase(t, xopsBin, now)
	})
	t.Run("dangling_proxy_jump_blocked_zero_write_and_xops_stays_healthy", func(t *testing.T) {
		runE2E4DanglingProxyJumpBlockedCase(t, xopsBin, now)
	})
}

func runE2E4UserHostPortProxyJumpCase(t *testing.T, xopsBin string, now time.Time) {
	srcDir := filepath.Join(t.TempDir(), "legacy-src")
	targetDir := filepath.Join(t.TempDir(), "v2-dst")
	copyDirTree(t, migrateTestdataDir(t, "offline_vault_dual", "keyfile_case"), srcDir)

	const legacyYAML = `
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
  "10.0.0.2:22": { address: 10.0.0.2, port: 22 }
  "10.0.99.2:22": { address: 10.0.99.2, port: 22 }
identities:
  "root@10.0.0.2":
    user: root
    auth_type: password
    login_password_ref: { store_id: offline, item_id: login_pw }
  "node:root@10.0.99.2:22:identity":
    user: root
    auth_type: password
    login_password_ref: { store_id: offline, item_id: sudo_pw }
nodes:
  "root@10.0.0.2:22":
    alias: ["pve", "2"]
    host_ref: "10.0.0.2:22"
    identity_ref: "root@10.0.0.2"
    sudo_mode: auto
  "root@10.0.99.2:22":
    host_ref: "10.0.99.2:22"
    identity_ref: "node:root@10.0.99.2:22:identity"
    proxy_jump: "root@10.0.0.2:22"
    sudo_mode: auto
`
	if err := os.WriteFile(filepath.Join(srcDir, "xops_config.yaml"), []byte(legacyYAML), 0o600); err != nil {
		t.Fatalf("写测试旧配置失败: %v", err)
	}
	beforeSrc := snapshotDirTree(t, srcDir)

	var applyOut, applyErr bytes.Buffer
	code := runCLI(context.Background(), []string{
		"apply", "--source-dir", srcDir, "--target-dir", targetDir,
		"--allow-lossy", "--yes", "--json",
	}, cliDeps{Stdout: &applyOut, Stderr: &applyErr, Clock: fixedClock{now: now}, Env: newTestEnv(t, nil)})
	if code != exitOK {
		t.Fatalf("user@host:port proxy_jump apply 失败: code=%d out=%s err=%s", code, applyOut.String(), applyErr.String())
	}
	assertSourceTreeUntouched(t, srcDir, beforeSrc)

	scopedFS := osfs.NewScopedRootFS()
	invStore, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: scopedFS,
		RootDir:  mustParseLocalDir(t, targetDir),
	})
	if err != nil {
		t.Fatalf("NewYAMLInventoryStore: %v", err)
	}
	doc, snap, err := invStore.LoadDocument(context.Background())
	if err != nil || len(snap.Graph().Nodes()) != 2 {
		t.Fatalf("加载迁移后 v2 config.yaml 失败: err=%v nodes=%d", err, len(snap.Graph().Nodes()))
	}
	if got := doc.Inventory.Nodes["root-10.0.99.2-22"].Proxy; got == nil || !slices.Equal(got.Hops, []string{"root-10.0.0.2-22"}) {
		t.Fatalf("proxy.hops 应重映射为 [root-10.0.0.2-22]: %+v", got)
	}

	docOut, docErr := runRealXopsCommand(t, xopsBin, targetDir, "doctor", "--check-vault", "--json")
	if docErr != nil {
		t.Fatalf("迁移后真实 xops doctor 失败: %v\noutput=%s", docErr, docOut)
	}
	assertDoctorJSONZeroErrors(t, "all", []byte(docOut))
}

func runE2E4DanglingProxyJumpBlockedCase(t *testing.T, xopsBin string, now time.Time) {
	srcDir := filepath.Join(t.TempDir(), "broken-src")
	targetDir := filepath.Join(t.TempDir(), "broken-dst")
	copyDirTree(t, migrateTestdataDir(t, "offline_vault_dual", "keyfile_case"), srcDir)

	const danglingYAML = `
schema_version: 2
credential:
  default_store: offline
  stores:
    offline: { type: encrypted-file, path: credentials, unlock: key-file, key_file: credentials.key }
hosts:
  "10.0.99.2:22": { address: 10.0.99.2, port: 22 }
identities:
  "root@10.0.99.2": { user: root, auth_type: password, login_password_ref: { store_id: offline, item_id: login_pw } }
nodes:
  "root@10.0.99.2:22":
    host_ref: "10.0.99.2:22"
    identity_ref: "root@10.0.99.2"
    proxy_jump: "10.0.0.2"
`
	if err := os.WriteFile(filepath.Join(srcDir, "xops_config.yaml"), []byte(danglingYAML), 0o600); err != nil {
		t.Fatalf("写悬空跳板配置失败: %v", err)
	}

	for _, sub := range []string{"plan", "apply"} {
		args := []string{sub, "--source-dir", srcDir, "--target-dir", targetDir, "--allow-lossy", "--json"}
		if sub == "apply" {
			args = append(args, "--yes")
		}
		var out, errBuf bytes.Buffer
		code := runCLI(context.Background(), args, cliDeps{
			Stdout: &out, Stderr: &errBuf, Clock: fixedClock{now: now}, Env: newTestEnv(t, nil),
		})
		if code == exitOK {
			t.Fatalf("悬空跳板 %s 必须失败阻断: out=%s", sub, out.String())
		}
		var rep wizard.ConfigReportJSON
		if err := jsonv2.Unmarshal(out.Bytes(), &rep); err != nil || rep.OK || !rep.HasBlocking || rep.ErrorCode != "migration_blocked" {
			t.Fatalf("悬空跳板 %s 报告异常: err=%v rep=%+v raw=%s", sub, err, rep, out.String())
		}
	}

	// 严禁在目标目录残留损坏的 config.yaml、vault.key 或 vault/，确保后续 xops 正常运行不受污染。
	for _, rel := range []string{"config.yaml", "vault.key", "vault"} {
		if _, statErr := os.Stat(filepath.Join(targetDir, rel)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("迁移失败绝不可残留 %q: stat=%v", rel, statErr)
		}
	}
	docOut, docErr := runRealXopsCommand(t, xopsBin, targetDir, "doctor", "--scope", "inventory", "--json")
	if docErr != nil {
		t.Fatalf("迁移阻断后真实 xops doctor 应保持健康无损坏错误: %v\noutput=%s", docErr, docOut)
	}
	assertDoctorJSONZeroErrors(t, "inventory", []byte(docOut))
}
