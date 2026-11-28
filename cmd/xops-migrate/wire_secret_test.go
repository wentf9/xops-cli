package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/legacyvault"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
)

func TestBuildTargetPassphraseProvider_PromptsConfirmAndMatches(t *testing.T) {
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	assertTargetPassphraseMatch(t, cat.For(domi18n.LocaleEn), "new v2 offline vault store my_vault", "Confirm master passphrase for new v2 offline vault store my_vault")
	assertTargetPassphraseMatch(t, cat.For(domi18n.LocaleZh), "请为新版 v2 离线凭据库存储 my_vault 设置主口令", "请再次输入新版 v2 离线凭据库存储 my_vault 的主口令以确认")
	assertTargetPassphraseMismatchAndCancel(t, cat.For(domi18n.LocaleEn))
}

func assertTargetPassphraseMatch(t *testing.T, loc *i18n.Localizer, wantPrompt, wantConfirm string) {
	t.Helper()
	var promptOut bytes.Buffer
	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader("v2-new-secret!\nv2-new-secret!\n"),
		Out:         &promptOut,
		Interactive: true,
		Localizer:   loc,
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction: %v", err)
	}
	rt := &cliRuntime{loc: loc}
	provider := rt.buildTargetPassphraseProvider(nil, ui, true)
	if provider == nil {
		t.Fatal("交互模式下 TargetPassphraseProvider 不应为 nil")
	}
	var matched bool
	err = provider(context.Background(), "my_vault", func(box *secret.SecretBox) error {
		return secret.WithBytes([]byte("v2-new-secret!"), func(want *secret.SecretBox) error {
			matched = box.Equal(want)
			return nil
		})
	})
	if err != nil || !matched {
		t.Fatalf("一致新口令确认失败: err=%v matched=%v", err, matched)
	}
	rendered := promptOut.String()
	if !strings.Contains(rendered, wantPrompt) || !strings.Contains(rendered, wantConfirm) {
		t.Fatalf("新口令提示文案不符: rendered=%q", rendered)
	}
	if strings.Contains(rendered, "unlock legacy") || strings.Contains(rendered, "解锁旧版") {
		t.Fatalf("TargetPassphraseProvider 严禁复用旧版解锁提示: rendered=%q", rendered)
	}
}

func assertTargetPassphraseMismatchAndCancel(t *testing.T, enLoc *i18n.Localizer) {
	t.Helper()
	uiMismatch, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader("pass-one\npass-two\n"),
		Out:         &bytes.Buffer{},
		Interactive: true,
		Localizer:   enLoc,
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction(mismatch): %v", err)
	}
	rt := &cliRuntime{loc: enLoc}
	called := false
	err = rt.buildTargetPassphraseProvider(nil, uiMismatch, true)(context.Background(), "my_vault", func(_ *secret.SecretBox) error {
		called = true
		return nil
	})
	if !errors.Is(err, ports.ErrInvalidArgument) || called || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("新口令二次确认失配应返回错误且不调回调: err=%v called=%v", err, called)
	}

	uiCancel, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader("pass-one\n"),
		Out:         &bytes.Buffer{},
		Interactive: true,
		Localizer:   enLoc,
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction(cancel): %v", err)
	}
	err = rt.buildTargetPassphraseProvider(nil, uiCancel, true)(context.Background(), "my_vault", func(_ *secret.SecretBox) error {
		return nil
	})
	if !errors.Is(err, ports.ErrInteractionCanceled) {
		t.Fatalf("二次确认遇 EOF 应返回 ErrInteractionCanceled: got=%v", err)
	}
}

func TestEncryptedKeyFingerprintResolver_CachesPublicFPAndPropagatesErrors(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	srcDir := filepath.Join(t.TempDir(), "prompt-fp-case")
	copyDirTree(t, migrateTestdataDir(t, "offline_vault_dual", "prompt_case"), srcDir)

	// 在临时目录生成受 "xops-test-db-login-01"（即 prompt_case 中 db_login_pw 明文）加密的测试私钥。
	wantFP := writeEncryptedTestEd25519Key(t, filepath.Join(srcDir, "enc_id_ed25519"), "xops-test-db-login-01")
	rawCfg, err := os.ReadFile(filepath.Join(srcDir, "xops_config.yaml"))
	if err != nil {
		t.Fatalf("读 prompt_case 配置失败: %v", err)
	}
	legacyCfg, err := legacyschema.DecodeLegacyConfigYAML(rawCfg)
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML: %v", err)
	}

	const legacyPass = "xops-test-legacy-passphrase"
	rt := &cliRuntime{deps: cliDeps{Clock: fixedClock{now: now}}}
	scopedFS := osfs.NewScopedRootFS()
	sDir := mustParseLocalDir(t, srcDir)
	homeDir := mustParseLocalDir(t, t.TempDir())
	ref := legacyschema.LegacySecretRef{StoreID: "offline", ItemID: "db_login_pw"}

	// 1. 单次会话缓存：连续调用 3 次仅调用 1 次 passProvider（避免向导多轮重问口令与重复 Argon2id）。
	passCalls := 0
	countingPass := func(_ context.Context, _ string, use apply.PassphraseUseFunc) error {
		passCalls++
		return secret.WithBytes([]byte(legacyPass), func(box *secret.SecretBox) error { return use(box) })
	}
	resolver := rt.buildEncryptedKeyFingerprintResolver(legacyCfg, scopedFS, sDir, homeDir, countingPass, false, nil)
	for i := range 3 {
		fp, ok, rErr := resolver(context.Background(), "enc_ident", "enc_id_ed25519", ref)
		if rErr != nil || !ok || !fp.Equal(wantFP) {
			t.Fatalf("第 %d 次推导加密私钥指纹失败: fp=%v ok=%v err=%v want=%v", i+1, fp, ok, rErr, wantFP)
		}
	}
	if passCalls != 1 {
		t.Fatalf("公开 KeyFingerprint 缓存应命中并避免重复索要口令: passCalls=%d want=1", passCalls)
	}

	// 2. 口令错误（ports.ErrAuthFailed）降级返回 (zero, false, nil)，不向上抛硬错。
	wrongPass := staticPassphraseProvider("definitely-wrong-pass")
	wrongResolver := rt.buildEncryptedKeyFingerprintResolver(legacyCfg, scopedFS, sDir, homeDir, wrongPass, false, nil)
	if fp, ok, rErr := wrongResolver(context.Background(), "enc_ident", "enc_id_ed25519", ref); rErr != nil || ok || fp.IsValid() {
		t.Fatalf("口令错误应降级为缺失指纹而非报错: fp=%v ok=%v err=%v", fp, ok, rErr)
	}

	// 3. 取消与非口令硬错误必须如实向上传播，绝不吞错。
	for _, wantErr := range []error{context.Canceled, wizard.ErrCanceled, ports.ErrInteractionCanceled, ports.ErrCorruptData} {
		errPass := func(_ context.Context, _ string, _ apply.PassphraseUseFunc) error { return wantErr }
		var capturedFatal error
		errResolver := rt.buildEncryptedKeyFingerprintResolver(legacyCfg, scopedFS, sDir, homeDir, errPass, false, func(e error) {
			capturedFatal = e
		})
		_, ok, gotErr := errResolver(context.Background(), "enc_ident", "enc_id_ed25519", ref)
		if ok || !errors.Is(gotErr, wantErr) || !errors.Is(capturedFatal, wantErr) {
			t.Fatalf("期望如实传播错误 %v，实际 ok=%v gotErr=%v captured=%v", wantErr, ok, gotErr, capturedFatal)
		}
	}
}

func TestCLI_TTYMultiRoundUsesCachedFPAndPropagatesCancel(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	srcDir := filepath.Join(t.TempDir(), "prompt-tty-cache")
	copyDirTree(t, migrateTestdataDir(t, "offline_vault_dual", "prompt_case"), srcDir)
	writeEncryptedTestEd25519Key(t, filepath.Join(srcDir, "enc_id_ed25519"), "xops-test-db-login-01")

	const cfgYAML = `
schema_version: 2
credential:
  default_store: offline
  stores:
    offline:
      type: encrypted-file
      path: credentials
      unlock: prompt
guardrail:
  disabled: true
ssh_options:
  canonicalize_hostname: "yes"
hosts:
  "主机 1":
    address: 192.0.2.80
identities:
  enc_id:
    user: ops
    auth_type: key
    key_path: enc_id_ed25519
    passphrase_ref: { store_id: offline, item_id: db_login_pw }
nodes:
  n1:
    host_ref: "主机 1"
    identity_ref: enc_id
`
	if err := os.WriteFile(filepath.Join(srcDir, "xops_config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("写测试配置失败: %v", err)
	}

	// 1. 多轮 TTY 交互（guardrail->y, canonicalize->y, remap->y）：旧离线库主口令仅弹窗 1 次！
	isTTY := true
	passCalls := 0
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"plan", "--source-dir", srcDir}, cliDeps{
		Stdin:  strings.NewReader("y\ny\ny\n"),
		Stdout: &out,
		Stderr: &errBuf,
		IsTTY:  &isTTY,
		Clock:  fixedClock{now: now},
		Env:    newTestEnv(t, nil),
		LegacyPassphraseProvider: func(_ context.Context, _ string, use apply.PassphraseUseFunc) error {
			passCalls++
			return secret.WithBytes([]byte("xops-test-legacy-passphrase"), func(box *secret.SecretBox) error { return use(box) })
		},
	})
	if code != exitOK || passCalls != 1 {
		t.Fatalf("多轮 TTY 向导应通过且旧主口令仅询问 1 次: code=%d passCalls=%d out=%s err=%s", code, passCalls, out.String(), errBuf.String())
	}

	// 2. 口令弹窗取消（wizard.ErrCanceled）在 CLI 层必须如实中止并返回 migration_canceled，不得退化为缺失指纹！
	var cancelOut, cancelErr bytes.Buffer
	cancelCode := runCLI(context.Background(), []string{"plan", "--source-dir", srcDir, "--json"}, cliDeps{
		Stdout: &cancelOut,
		Stderr: &cancelErr,
		Clock:  fixedClock{now: now},
		Env:    newTestEnv(t, nil),
		LegacyPassphraseProvider: func(_ context.Context, _ string, _ apply.PassphraseUseFunc) error {
			return wizard.ErrCanceled
		},
	})
	if cancelCode == exitOK || !strings.Contains(cancelOut.String(), `"migration_canceled"`) {
		t.Fatalf("口令取消必须返回 migration_canceled: code=%d out=%s err=%s", cancelCode, cancelOut.String(), cancelErr.String())
	}
}

func writeEncryptedTestEd25519Key(t *testing.T, keyPath, passphrase string) inventory.KeyFingerprint {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "xops-migrate-test", []byte(passphrase))
	if err != nil {
		t.Fatalf("ssh.MarshalPrivateKeyWithPassphrase: %v", err)
	}
	pemBytes := pem.EncodeToMemory(block)
	if err := os.WriteFile(keyPath, pemBytes, 0o600); err != nil {
		t.Fatalf("WriteFile encrypted key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	fp, err := inventory.ParseKeyFingerprint(ssh.FingerprintSHA256(sshPub))
	if err != nil {
		t.Fatalf("ParseKeyFingerprint: %v", err)
	}
	// 确认刚生成的加密私钥可被 legacyvault 正常推导指纹。
	var derived inventory.KeyFingerprint
	if err := secret.WithBytes([]byte(passphrase), func(box *secret.SecretBox) error {
		var dErr error
		derived, dErr = legacyvault.DeriveEncryptedPrivateKeyFingerprint(pemBytes, box)
		return dErr
	}); err != nil || !derived.Equal(fp) {
		t.Fatalf("自检加密私钥指纹失败: err=%v got=%v want=%v", err, derived, fp)
	}
	return fp
}
