package apply_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

func TestApply_EndToEndOfflineKeyFile_ZeroLegacySideEffectsAndDistinctKey(t *testing.T) {
	base := t.TempDir()
	sourceDir := filepath.Join(base, "legacy")
	targetDir := filepath.Join(base, "v2")

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	past := now.Add(-24 * time.Hour)
	future := now.Add(48 * time.Hour)

	oldKeyPath := filepath.Join(sourceDir, "credentials.key")
	oldKeyBytes := buildLegacyKeyFileVault(t, filepath.Join(sourceDir, "credentials"), oldKeyPath, "offline", []legacyOfflineItemSpec{
		{id: "login_pw", value: "s3cr3t-login-pw", expiresAt: &future},
		{id: "sudo_pw", value: "s3cr3t-sudo-pw"},
		{id: "totp_seed", value: "JBSWY3DPEHPK3PXP"},
		{id: "mcp_tok", value: "bearer-token-value-12345"},
		{id: "stale_unused", value: "expired-unused-secret", expiresAt: &past},
	})
	knownHostsContent := []byte("example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHostKey\n")
	mustWriteFile(t, filepath.Join(sourceDir, "known_hosts"), knownHostsContent, 0o600)

	const legacyYAML = `
schema_version: 2
credential:
  default_store: offline
  remember_prompted: ask
  stores:
    offline:
      type: encrypted-file
      path: credentials
      unlock: key-file
      key_file: credentials.key
      read_only: true
      unlock_idle_ttl: 5m
hosts:
  web_host:
    alias: [web-a]
    address: 10.20.30.40
    port: 2222
identities:
  ops:
    user: deploy
    auth_type: auto
    login_password_ref: { store_id: offline, item_id: login_pw }
    otp:
      totp_secret_ref: { store_id: offline, item_id: totp_seed }
nodes:
  web_prod:
    host_ref: web_host
    identity_ref: ops
    sudo_mode: sudo
    privilege_password_ref: { store_id: offline, item_id: sudo_pw }
    tags: [prod]
guardrail:
  approval_threshold: moderate
  protected_paths: ["/etc/*"]
  blocked_patterns: ["rm -rf /*"]
mcp:
  transport: http
  listen: 127.0.0.1:8080
  token_file: ""
`
	mustWriteFile(t, filepath.Join(sourceDir, "xops_config.yaml"), []byte(legacyYAML), 0o600)

	legacyCfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(legacyYAML))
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
	// 追加一条 MCP token_ref 凭据任务以完整验证 Dry-Load 对 Inventory + MCP 双通道校验。
	plan.Document.MCP.Auth = &store.MCPAuthDTO{TokenRef: &store.SecretRefDTO{Store: "offline", Item: "mcp_tok"}}
	plan.SecretMigrations = append(plan.SecretMigrations, transform.SecretMigrationTask{
		LegacyStore:     "offline",
		LegacyItem:      "mcp_tok",
		LegacyStoreType: legacyschema.StoreTypeEncryptedFile,
		TargetStore:     "offline",
		TargetItem:      "mcp_tok",
		TargetStoreKind: "offline_aead",
		Purpose:         transform.SecretPurposeMCPToken,
		OwnerPath:       "mcp.auth.token_ref",
	})

	// 落盘前拍下旧目录完整递归快照，确保 100% 零写副作用与零 .lock。
	beforeSrc := snapshotTree(t, sourceDir)

	var phases []string
	scopedFS := osfs.NewScopedRootFS()
	clk := fixedClock{now: now}
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan:           plan,
		LegacyConfig:   legacyCfg,
		SourceDir:      mustLocalDir(t, sourceDir),
		TargetDir:      mustLocalDir(t, targetDir),
		ScopedFS:       scopedFS,
		Entropy:        &detEntropy{seed: 0x5A},
		Clock:          clk,
		CopyKnownHosts: true,
		OnProgress: func(phase, _ string) {
			phases = append(phases, phase)
		},
	})
	if err != nil {
		t.Fatalf("Apply 失败: %v", err)
	}

	// 1. 强校验旧目录递归文件列表/权限/大小/mtime 100% 零变化且零 .lock。
	assertTreeUnchangedAndNoLocks(t, sourceDir, beforeSrc)

	// 2. 校验结果汇总、新密钥隔离与 known_hosts/config.yaml/独立冷启动校验。
	assertOfflineKeyFileResult(t, phases, res, targetDir, oldKeyBytes, knownHostsContent, scopedFS, clk)
}

func assertOfflineKeyFileResult(
	t *testing.T,
	phases []string,
	res apply.ApplyResult,
	targetDir string,
	oldKeyBytes, knownHostsContent []byte,
	scopedFS ports.ScopedRootFS,
	clk ports.Clock,
) {
	t.Helper()
	if !slices.Equal(phases, []string{"phase1", "phase2", "dry_load"}) {
		t.Fatalf("阶段进度回调顺序异常: got=%v", phases)
	}
	if !res.DryLoadPassed || res.DryLoadNodes != 1 || res.DryLoadSecretsChecked != 4 {
		t.Fatalf("Dry-Load 结果异常: %+v", res)
	}
	if res.MigratedSecrets != 4 || res.VerifiedSameSlotSecrets != 0 || !res.KnownHostsCopied {
		t.Fatalf("迁移统计异常: %+v", res)
	}
	if len(res.SkippedExpired) != 1 || res.SkippedExpired[0].ItemID != "stale_unused" {
		t.Fatalf("未引用过期条目应记入 SkippedExpired: %+v", res.SkippedExpired)
	}
	assertDistinctNewVaultKey(t, filepath.Join(targetDir, "vault.key"), oldKeyBytes)
	assertCopiedKnownHostsAndConfig(t, targetDir, knownHostsContent)
	assertIndependentKeyFileVaultSecrets(t, targetDir, scopedFS, clk)
}

func assertDistinctNewVaultKey(t *testing.T, newKeyPath string, oldKeyBytes []byte) {
	t.Helper()
	newKeyBytes, err := os.ReadFile(newKeyPath)
	if err != nil {
		t.Fatalf("读新 vault.key: %v", err)
	}
	if len(newKeyBytes) != offline.KeyFileBytes {
		t.Fatalf("新 vault.key 长度异常: got=%d want=%d", len(newKeyBytes), offline.KeyFileBytes)
	}
	if bytes.Equal(newKeyBytes, oldKeyBytes) {
		t.Fatal("新 vault.key 绝不能复用旧 credentials.key")
	}
	if runtime.GOOS != "windows" {
		if st, sErr := os.Stat(newKeyPath); sErr != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("新 vault.key 权限应为 0600: err=%v mode=%v", sErr, st.Mode().Perm())
		}
	}
}

func assertCopiedKnownHostsAndConfig(t *testing.T, targetDir string, knownHostsContent []byte) {
	t.Helper()
	gotKH, err := os.ReadFile(filepath.Join(targetDir, "known_hosts"))
	if err != nil || !bytes.Equal(gotKH, knownHostsContent) {
		t.Fatalf("known_hosts 拷贝异常: err=%v got=%q", err, gotKH)
	}
	cfgRaw, err := os.ReadFile(filepath.Join(targetDir, "config.yaml"))
	if err != nil {
		t.Fatalf("读 config.yaml: %v", err)
	}
	doc, graph, err := store.DecodeConfigDocumentYAML(cfgRaw)
	if err != nil || len(graph.Nodes()) != 1 {
		t.Fatalf("DecodeConfigDocumentYAML: err=%v nodes=%d", err, len(graph.Nodes()))
	}
	if !doc.Vault.Stores["offline"].ReadOnly {
		t.Fatal("config.yaml 应保留原 store 的 read_only=true 运行期属性")
	}
}

func assertIndependentKeyFileVaultSecrets(t *testing.T, targetDir string, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	t.Helper()
	verifyVault, err := offline.NewVault(offline.Spec{
		ScopedFS:   scopedFS,
		RootDir:    mustLocalDir(t, filepath.Join(targetDir, "vault")),
		Entropy:    &detEntropy{seed: 0x33},
		Clock:      clk,
		StoreNames: []string{"offline"},
		UnlockMode: offline.UnlockModeKeyFile,
		KeyFile: offline.KeyFileSpec{
			ScopedFS: scopedFS,
			RootDir:  mustLocalDir(t, targetDir),
			FileName: mustLocalDest(t, "vault.key"),
		},
		ReadOnly: true,
	})
	if err != nil {
		t.Fatalf("构造独立校验 offline.Vault: %v", err)
	}
	defer func() { _ = verifyVault.Lock(context.Background()) }()

	assertVaultSecretEquals(t, verifyVault, "offline", "login_pw", "s3cr3t-login-pw")
	assertVaultSecretEquals(t, verifyVault, "offline", "sudo_pw", "s3cr3t-sudo-pw")
	assertVaultSecretEquals(t, verifyVault, "offline", "totp_seed", "JBSWY3DPEHPK3PXP")
	assertVaultSecretEquals(t, verifyVault, "offline", "mcp_tok", "bearer-token-value-12345")
}

func TestApply_EndToEndOfflinePromptArgon2id_ToV2Passphrase(t *testing.T) {
	base := t.TempDir()
	sourceDir := filepath.Join(base, "legacy")
	targetDir := filepath.Join(base, "v2")

	buildLegacyGoldenPasswordVault(t, filepath.Join(sourceDir, "credentials"))

	legacyYAML := `
schema_version: 2
credential:
  default_store: offline
  stores:
    offline:
      type: encrypted-file
      path: credentials
      unlock: prompt
hosts:
  db_host:
    address: 10.0.0.5
identities:
  dba:
    user: postgres
    auth_type: password
    login_password_ref: { store_id: offline, item_id: "` + goldenItemID + `" }
nodes:
  db1:
    host_ref: db_host
    identity_ref: dba
`
	mustWriteFile(t, filepath.Join(sourceDir, "xops_config.yaml"), []byte(legacyYAML), 0o600)
	legacyCfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(legacyYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML: %v", err)
	}
	plan, err := transform.TransformConfig(context.Background(), legacyCfg, transform.ConfigTransformOptions{
		TargetOfflineVaultDir: "vault",
	})
	if err != nil || plan.Report.HasBlocking() {
		t.Fatalf("TransformConfig: err=%v findings=%+v", err, plan.Report.Findings)
	}

	beforeSrc := snapshotTree(t, sourceDir)
	scopedFS := osfs.NewScopedRootFS()
	clk := fixedClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}

	var legacyCalls, targetCalls atomic.Int32
	const newTargetPass = "brand-new-v2-master-passphrase!"

	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan:                     plan,
		LegacyConfig:             legacyCfg,
		SourceDir:                mustLocalDir(t, sourceDir),
		TargetDir:                mustLocalDir(t, targetDir),
		ScopedFS:                 scopedFS,
		Entropy:                  &detEntropy{seed: 0x22},
		Clock:                    clk,
		LegacyPassphraseProvider: staticPassphraseProvider(goldenPasswordStr, &legacyCalls),
		TargetPassphraseProvider: staticPassphraseProvider(newTargetPass, &targetCalls),
	})
	if err != nil {
		t.Fatalf("Apply(prompt->passphrase) 失败: %v", err)
	}

	assertTreeUnchangedAndNoLocks(t, sourceDir, beforeSrc)
	if !res.DryLoadPassed || res.MigratedSecrets != 1 || res.DryLoadSecretsChecked != 1 || res.VaultKeyPath != "" {
		t.Fatalf("prompt 模式迁移结果异常: %+v", res)
	}
	if legacyCalls.Load() != 1 || targetCalls.Load() != 1 {
		t.Fatalf("口令提供回调应惰性各触发 1 次: legacy=%d target=%d", legacyCalls.Load(), targetCalls.Load())
	}

	// 独立构造新 v2 passphrase offline.Vault：拒绝旧口令，接受新口令且凭据字节 100% 一致。
	verifyVault, err := offline.NewVault(offline.Spec{
		ScopedFS:   scopedFS,
		RootDir:    mustLocalDir(t, filepath.Join(targetDir, "vault")),
		Entropy:    &detEntropy{seed: 0x44},
		Clock:      clk,
		StoreNames: []string{"offline"},
		UnlockMode: offline.UnlockModePassphrase,
		ReadOnly:   true,
	})
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	defer func() { _ = verifyVault.Lock(context.Background()) }()

	wrongErr := secret.WithBytes([]byte(goldenPasswordStr), func(box *secret.SecretBox) error {
		return verifyVault.Unlock(context.Background(), box)
	})
	if !errors.Is(wrongErr, ports.ErrAuthFailed) {
		t.Fatalf("新库应拒绝旧口令: got=%v want=ErrAuthFailed", wrongErr)
	}
	if err := secret.WithBytes([]byte(newTargetPass), func(box *secret.SecretBox) error {
		return verifyVault.Unlock(context.Background(), box)
	}); err != nil {
		t.Fatalf("新库使用新口令解锁失败: %v", err)
	}
	assertVaultSecretEquals(t, verifyVault, "offline", goldenItemID, goldenSecretStr)
}

func TestApply_OfflineExpiredReferencedSecret_ToggleIncludeExpired(t *testing.T) {
	base := t.TempDir()
	sourceDir := filepath.Join(base, "legacy")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	expiredAt := now.Add(-time.Hour)

	buildLegacyKeyFileVault(t, filepath.Join(sourceDir, "credentials"), filepath.Join(sourceDir, "credentials.key"), "offline", []legacyOfflineItemSpec{
		{id: "exp_pw", value: "expired-login-pw", expiresAt: &expiredAt},
	})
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
  h1: { address: 10.0.0.1 }
identities:
  id1:
    user: root
    auth_type: password
    login_password_ref: { store_id: offline, item_id: exp_pw }
nodes:
  n1: { host_ref: h1, identity_ref: id1 }
`
	legacyCfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(legacyYAML))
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
	scopedFS := osfs.NewScopedRootFS()
	clk := fixedClock{now: now}

	// 1. 默认 IncludeExpired=false：被引用凭据过期 -> 阶段 1 中止，绝不写出 config.yaml！
	targetSkip := filepath.Join(base, "v2-skip")
	resSkip, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan:         plan,
		LegacyConfig: legacyCfg,
		SourceDir:    mustLocalDir(t, sourceDir),
		TargetDir:    mustLocalDir(t, targetSkip),
		ScopedFS:     scopedFS,
		Entropy:      &detEntropy{seed: 0x11},
		Clock:        clk,
	})
	if !errors.Is(err, apply.ErrPhase1Failed) {
		t.Fatalf("引用过期凭据且 IncludeExpired=false 应返回 ErrPhase1Failed: got=%v", err)
	}
	if len(resSkip.SkippedExpired) != 1 || resSkip.DryLoadPassed || resSkip.ConfigPath != "" {
		t.Fatalf("中止结果异常: %+v", resSkip)
	}
	if _, stErr := os.Stat(filepath.Join(targetSkip, "config.yaml")); !errors.Is(stErr, os.ErrNotExist) {
		t.Fatalf("阶段 1 失败绝不允许写出 config.yaml: stat=%v", stErr)
	}
	assertBilingualError(t, err)

	// 2. 开启 IncludeExpired=true：成功迁移并通过 Dry-Load！
	targetInc := filepath.Join(base, "v2-inc")
	resInc, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan:           plan,
		LegacyConfig:   legacyCfg,
		SourceDir:      mustLocalDir(t, sourceDir),
		TargetDir:      mustLocalDir(t, targetInc),
		ScopedFS:       scopedFS,
		Entropy:        &detEntropy{seed: 0x12},
		Clock:          clk,
		IncludeExpired: true,
	})
	if err != nil {
		t.Fatalf("IncludeExpired=true 应成功迁移: %v", err)
	}
	if !resInc.DryLoadPassed || resInc.MigratedSecrets != 1 || len(resInc.SkippedExpired) != 0 {
		t.Fatalf("IncludeExpired=true 结果异常: %+v", resInc)
	}
}
