package transform_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/legacyvault"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
	"golang.org/x/crypto/ssh"
)

func generateTestEd25519KeyPair(t *testing.T, passphrase string) (pubAuthorized, encryptedPEM []byte, wantFP inventory.KeyFingerprint) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("生成 Ed25519 密钥对失败: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("构造 SSH 公钥失败: %v", err)
	}
	pubAuthorized = ssh.MarshalAuthorizedKey(sshPub)
	wantFP, err = inventory.ParseKeyFingerprint(ssh.FingerprintSHA256(sshPub))
	if err != nil {
		t.Fatalf("解析期望指纹失败: %v", err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "test-key", []byte(passphrase))
	if err != nil {
		t.Fatalf("封装加密私钥 PEM 失败: %v", err)
	}
	encryptedPEM = pem.EncodeToMemory(block)
	return pubAuthorized, encryptedPEM, wantFP
}

func makeMissingFPConfig(t *testing.T) legacyschema.LegacyConfig {
	t.Helper()
	const raw = `
schema_version: 2
credential:
  default_store: local
  stores:
    local:
      type: encrypted-file
      path: /old/creds
      unlock: prompt
hosts:
  h1: { address: 10.0.0.5 }
identities:
  k1:
    user: ops
    auth_type: key
    key_path: ~/.ssh/id_test_ed25519
    passphrase_ref: { store_id: local, item_id: k1_pass }
nodes:
  n1: { host_ref: h1, identity_ref: k1 }
`
	cfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(raw))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML 失败: %v", err)
	}
	return cfg
}

func TestTransformConfigINVF1FingerprintPriority(t *testing.T) {
	pubBytes, encPEM, wantFP := generateTestEd25519KeyPair(t, "s3cr3t-pass!")
	cfg := makeMissingFPConfig(t)

	assertINVF1ManualPriority(t, cfg, pubBytes)
	assertINVF1PubKeyPriority(t, cfg, pubBytes, wantFP)
	assertINVF1EncryptedKeyDelegation(t, cfg, encPEM, wantFP)
}

func assertINVF1ManualPriority(t *testing.T, cfg legacyschema.LegacyConfig, pubBytes []byte) {
	t.Helper()
	manualFP, err := inventory.ParseKeyFingerprint("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU")
	if err != nil {
		t.Fatalf("ParseKeyFingerprint 失败: %v", err)
	}
	pubCalled := false
	planManual, err := transform.TransformConfig(context.Background(), cfg, transform.ConfigTransformOptions{
		ManualFingerprints: map[string]inventory.KeyFingerprint{"k1": manualFP},
		PubKeyReader: func(context.Context, string) ([]byte, error) {
			pubCalled = true
			return pubBytes, nil
		},
	})
	if err != nil || planManual.Report.HasBlocking() || pubCalled {
		t.Fatalf("ManualFingerprints 应最高优先且 0 阻断: err=%v pubCalled=%v findings=%+v", err, pubCalled, planManual.Report.Findings)
	}
	docM, _ := mustDecodeV2Config(t, planManual)
	if docM.Inventory.Identities["k1"].Auth.KeyFingerprint != manualFP.String() {
		t.Fatalf("Manual 指纹未写入: %q", docM.Inventory.Identities["k1"].Auth.KeyFingerprint)
	}
}

func assertINVF1PubKeyPriority(t *testing.T, cfg legacyschema.LegacyConfig, pubBytes []byte, wantFP inventory.KeyFingerprint) {
	t.Helper()
	encCalled := false
	planPub, err := transform.TransformConfig(context.Background(), cfg, transform.ConfigTransformOptions{
		PubKeyReader: func(_ context.Context, keyPath string) ([]byte, error) {
			if keyPath != "~/.ssh/id_test_ed25519" {
				t.Fatalf("意外 keyPath: %q", keyPath)
			}
			return pubBytes, nil
		},
		EncryptedKeyFingerprintResolver: func(context.Context, string, string, legacyschema.LegacySecretRef) (inventory.KeyFingerprint, bool, error) {
			encCalled = true
			return wantFP, true, nil
		},
	})
	if err != nil || planPub.Report.HasBlocking() || encCalled {
		t.Fatalf("PubKeyReader 应优先于加密私钥回调: err=%v encCalled=%v findings=%+v", err, encCalled, planPub.Report.Findings)
	}
	docP, _ := mustDecodeV2Config(t, planPub)
	if docP.Inventory.Identities["k1"].Auth.KeyFingerprint != wantFP.String() || planPub.Report.InfoCount() != 1 {
		t.Fatalf(".pub 补算结果异常: fp=%q findings=%+v", docP.Inventory.Identities["k1"].Auth.KeyFingerprint, planPub.Report.Findings)
	}
}

func assertINVF1EncryptedKeyDelegation(t *testing.T, cfg legacyschema.LegacyConfig, encPEM []byte, wantFP inventory.KeyFingerprint) {
	t.Helper()
	planEnc, err := transform.TransformConfig(context.Background(), cfg, transform.ConfigTransformOptions{
		PubKeyReader: func(context.Context, string) ([]byte, error) {
			return nil, errors.New("not found")
		},
		EncryptedKeyFingerprintResolver: func(_ context.Context, _, _ string, _ legacyschema.LegacySecretRef) (inventory.KeyFingerprint, bool, error) {
			var derived inventory.KeyFingerprint
			sErr := secret.WithBytes([]byte("s3cr3t-pass!"), func(box *secret.SecretBox) error {
				fp, dErr := legacyvault.DeriveEncryptedPrivateKeyFingerprint(encPEM, box)
				if dErr != nil {
					return dErr
				}
				derived = fp
				return nil
			})
			if sErr != nil {
				return derived, false, sErr
			}
			return derived, true, nil
		},
	})
	if err != nil || planEnc.Report.HasBlocking() {
		t.Fatalf("委派 legacyvault 补算失败: err=%v findings=%+v", err, planEnc.Report.Findings)
	}
	docE, _ := mustDecodeV2Config(t, planEnc)
	if docE.Inventory.Identities["k1"].Auth.KeyFingerprint != wantFP.String() {
		t.Fatalf("委派解密补算指纹不匹配: got=%q want=%q", docE.Inventory.Identities["k1"].Auth.KeyFingerprint, wantFP.String())
	}
	assertReportBilingual(t, planEnc.Report)
}

func TestTransformConfigINVF1UnresolvedAndStripPassphrase(t *testing.T) {
	cfg := makeMissingFPConfig(t)

	// 默认模式：阻断。
	planBlock, err := transform.TransformConfig(context.Background(), cfg, transform.ConfigTransformOptions{})
	if err != nil {
		t.Fatalf("TransformConfig 失败: %v", err)
	}
	if !planBlock.Report.HasBlockingCategory(transform.IncompatMissingFingerprint) {
		t.Fatalf("缺失指纹必须发射 Blocking IncompatMissingFingerprint: %+v", planBlock.Report.Findings)
	}

	// 显式同意剥离 passphrase_ref（或 AllowLossy）：保留 key_path、剥离 passphrase_ref、不生成凭据迁移任务、全量过 yamlcodec。
	for _, opts := range []transform.ConfigTransformOptions{
		{StripUnresolvedPassphraseRef: true},
		{AllowLossy: true},
	} {
		plan, err := transform.TransformConfig(context.Background(), cfg, opts)
		if err != nil || plan.Report.HasBlocking() {
			t.Fatalf("剥离 passphrase_ref 后不应阻断: err=%v findings=%+v", err, plan.Report.Findings)
		}
		if len(plan.SecretMigrations) != 0 {
			t.Fatalf("已剥离 passphrase_ref 不应进入 SecretMigrations: %+v", plan.SecretMigrations)
		}
		doc, _ := mustDecodeV2Config(t, plan)
		auth := doc.Inventory.Identities["k1"].Auth
		if auth.PassphraseRef != nil || auth.KeyFingerprint != "" || len(auth.KeyPaths) != 1 || auth.KeyPaths[0] != "~/.ssh/id_test_ed25519" {
			t.Fatalf("剥离结果不符预期: %+v", auth)
		}
	}

	// 无 passphrase_ref 但带冗余 key_fingerprint 时不得违反 v2 成对校验。
	noPassYAML := `
schema_version: 2
hosts: { h1: { address: 10.0.0.6 } }
identities:
  k_plain:
    user: ops
    auth_type: key
    key_path: ~/.ssh/id_ed25519
    key_fingerprint: SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU
nodes: { n1: { host_ref: h1, identity_ref: k_plain } }
`
	noPassCfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(noPassYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML 失败: %v", err)
	}
	planNoPass, err := transform.TransformConfig(context.Background(), noPassCfg, transform.ConfigTransformOptions{})
	if err != nil || planNoPass.Report.HasBlocking() {
		t.Fatalf("无 passphrase_ref 私钥不应阻断: err=%v findings=%+v", err, planNoPass.Report.Findings)
	}
	docNoPass, _ := mustDecodeV2Config(t, planNoPass)
	if docNoPass.Inventory.Identities["k_plain"].Auth.KeyFingerprint != "" {
		t.Fatalf("无 passphrase_ref 时不得输出裸 key_fingerprint")
	}
}

func TestTransformConfigLegacyStoresPassHelperAndMultiOffline(t *testing.T) {
	const legacyYAML = `
schema_version: 2
credential:
  default_store: pass_main
  stores:
    pass_main:
      type: pass
      prefix: xops/
    helper_v1:
      type: helper
      command: /usr/local/bin/xops-cred
      args: ["--profile", "prod"]
      timeout: 8s
      read_only: true
    off_a:
      type: encrypted-file
      path: /old/a
      unlock: key-file
      key_file: /old/a/credentials.key
    off_b:
      type: encrypted-file
      path: /old/b
      unlock: key-file
      key_file: /old/b/credentials.key
    disabled_store:
      type: none
      read_only: true
hosts:
  h1: { address: 10.0.0.8 }
identities:
  id_pass:
    user: u1
    auth_type: password
    login_password_ref: { store_id: pass_main, item_id: shared_item }
  id_helper:
    user: u2
    auth_type: password
    login_password_ref: { store_id: helper_v1, item_id: shared_item }
nodes:
  n1: { host_ref: h1, identity_ref: id_pass }
  n2: { host_ref: h1, identity_ref: id_helper }
`
	legacy, err := legacyschema.DecodeLegacyConfigYAML([]byte(legacyYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML 失败: %v", err)
	}

	assertPassBlocksEvenWithAllowLossyAndKeepHelpers(t, legacy)
	assertRehomePassAndHelperToExistingOffline(t, legacy)
	assertRehomeSynthesizesOfflineStore(t)
}

func assertPassBlocksEvenWithAllowLossyAndKeepHelpers(t *testing.T, legacy legacyschema.LegacyConfig) {
	t.Helper()
	planLossy, err := transform.TransformConfig(context.Background(), legacy, transform.ConfigTransformOptions{
		AllowLossy:      true,
		KeepHelpersAsV2: true,
	})
	if err != nil {
		t.Fatalf("TransformConfig 失败: %v", err)
	}
	if !planLossy.Report.HasBlockingCategory(transform.IncompatLegacyStore) {
		t.Fatalf("pass 在 AllowLossy+KeepHelpersAsV2 下仍必须阻断: %+v", planLossy.Report.Findings)
	}
	if planLossy.Document.Vault.Stores["helper_v1"].Kind != "external_helper" ||
		planLossy.Document.Vault.Stores["helper_v1"].Command != "/usr/local/bin/xops-cred" {
		t.Fatalf("KeepHelpersAsV2 应将 helper 转为 external_helper: %+v", planLossy.Document.Vault.Stores["helper_v1"])
	}
}

func assertRehomePassAndHelperToExistingOffline(t *testing.T, legacy legacyschema.LegacyConfig) {
	t.Helper()
	planRehome, err := transform.TransformConfig(context.Background(), legacy, transform.ConfigTransformOptions{
		TargetOfflineVaultDir:    "/v2/vault",
		TargetVaultKeyPath:       "/v2/vault.key",
		RehomeLegacyStoresTarget: "off_a",
		AcceptIDRemap:            true,
	})
	if err != nil || planRehome.Report.HasBlocking() {
		t.Fatalf("Rehome 至 off_a 不应阻断: err=%v findings=%+v", err, planRehome.Report.Findings)
	}
	doc, _ := mustDecodeV2Config(t, planRehome)
	if doc.Vault.DefaultStore != "off_a" {
		t.Fatalf("default_store 应联动重定向至 off_a: got=%q", doc.Vault.DefaultStore)
	}
	if _, hasPass := doc.Vault.Stores["pass_main"]; hasPass {
		t.Fatal("已迁出的 pass_main 不得残留在 v2 vault.stores")
	}
	if doc.Vault.Stores["off_a"].Path == doc.Vault.Stores["off_b"].Path ||
		doc.Vault.Stores["off_a"].KeyFile == doc.Vault.Stores["off_b"].KeyFile {
		t.Fatalf("多个离线库必须分配互异 Path/KeyFile: a=%+v b=%+v", doc.Vault.Stores["off_a"], doc.Vault.Stores["off_b"])
	}
	if strings.Contains(doc.Vault.Stores["off_a"].KeyFile, "credentials.key") || strings.Contains(doc.Vault.Stores["off_b"].KeyFile, "credentials.key") {
		t.Fatalf("严禁复用旧 credentials.key: a=%q b=%q", doc.Vault.Stores["off_a"].KeyFile, doc.Vault.Stores["off_b"].KeyFile)
	}
	ref1 := doc.Inventory.Identities["id_pass"].Auth.PasswordRef
	ref2 := doc.Inventory.Identities["id_helper"].Auth.PasswordRef
	if ref1.Store != "off_a" || ref2.Store != "off_a" || ref1.Item == ref2.Item {
		t.Fatalf("跨旧库同名条目迁入同一目标库必须消歧: ref1=%+v ref2=%+v", ref1, ref2)
	}
	if len(planRehome.SecretMigrations) != 2 {
		t.Fatalf("期望 2 条 SecretMigrations，实得 %+v", planRehome.SecretMigrations)
	}
}

func assertRehomeSynthesizesOfflineStore(t *testing.T) {
	t.Helper()
	onlyPass, err := legacyschema.DecodeLegacyConfigYAML([]byte(`
schema_version: 2
credential:
  default_store: p1
  stores:
    p1: { type: pass, prefix: xops }
hosts: { h1: { address: 10.0.0.9 } }
identities:
  u1: { user: root, auth_type: password, login_password_ref: { store_id: p1, item_id: pw1 } }
nodes: { n1: { host_ref: h1, identity_ref: u1 } }
`))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML 失败: %v", err)
	}
	planSynth, err := transform.TransformConfig(context.Background(), onlyPass, transform.ConfigTransformOptions{
		TargetOfflineVaultDir:    "/v2/vault",
		RehomeLegacyStoresTarget: "migrated_offline",
	})
	if err != nil || planSynth.Report.HasBlocking() {
		t.Fatalf("合成目标离线库迁移失败: err=%v findings=%+v", err, planSynth.Report.Findings)
	}
	docS, _ := mustDecodeV2Config(t, planSynth)
	if docS.Vault.Stores["migrated_offline"].Kind != "offline_aead" || docS.Vault.Stores["migrated_offline"].Unlock != "passphrase" {
		t.Fatalf("合成目标库配置异常: %+v", docS.Vault.Stores["migrated_offline"])
	}
	assertReportBilingual(t, planSynth.Report)
}
