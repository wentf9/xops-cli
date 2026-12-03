package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"encoding/pem"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
)

const (
	e2eHelperModeEnv = "XOPS_MIGRATE_E2E_HELPER_MODE"
	e2eHelperFileEnv = "XOPS_MIGRATE_E2E_HELPER_FILE"
)

type e2eHelperV2Req struct {
	ProtocolVersion int    `json:"protocol_version"`
	Action          string `json:"action"`
	Store           string `json:"store"`
	Item            string `json:"item"`
}

type e2eHelperV2Resp struct {
	SecretB64 *string `json:"secret_b64,omitzero"`
	Code      string  `json:"code,omitzero"`
}

// TestE2E3HelperV2Subprocess 为跨平台真实 cmd/xops doctor 提供自托管 v2 external_helper 子进程；
// 未设置专用环境变量时立即返回零副作用。
func TestE2E3HelperV2Subprocess(t *testing.T) {
	if os.Getenv(e2eHelperModeEnv) != "serve" {
		return
	}
	rawIn, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(4)
	}
	var req e2eHelperV2Req
	if err := jsonv2.Unmarshal(rawIn, &req); err != nil || req.ProtocolVersion != 2 || req.Action != "get" {
		writeE2EHelperExit(e2eHelperV2Resp{Code: "invalid"}, 1)
	}
	data, err := os.ReadFile(os.Getenv(e2eHelperFileEnv))
	if err != nil {
		writeE2EHelperExit(e2eHelperV2Resp{Code: "unavailable"}, 1)
	}
	var table map[string]string
	if err := jsonv2.Unmarshal(data, &table); err != nil {
		writeE2EHelperExit(e2eHelperV2Resp{Code: "unavailable"}, 1)
	}
	b64Val, ok := table[req.Store+"/"+req.Item]
	if !ok {
		writeE2EHelperExit(e2eHelperV2Resp{Code: "not-found"}, 1)
	}
	writeE2EHelperExit(e2eHelperV2Resp{SecretB64: &b64Val}, 0)
}

func writeE2EHelperExit(resp e2eHelperV2Resp, code int) {
	b, _ := jsonv2.Marshal(resp)
	_, _ = os.Stdout.Write(b)
	os.Exit(code)
}

type stubLegacyExternalProcess struct {
	t            *testing.T
	allowHelper  bool
	passSecret   string
	helperSecret string
	passCalls    int
	helperCalls  int
}

func (p *stubLegacyExternalProcess) Run(_ context.Context, spec ports.ProcessSpec, _ io.Reader) (ports.ProcessResult, error) {
	if spec.Command() == "pass" {
		p.passCalls++
		wantArgs := []string{"show", "xops-test/legacy_pass/auto_login_pw"}
		if !slices.Equal(spec.Args(), wantArgs) {
			p.t.Fatalf("legacy pass 调用参数不符: got=%v want=%v", spec.Args(), wantArgs)
		}
		return ports.NewProcessResult(ports.ProcessResultSpec{
			ExitStatus: execution.NewExitCode(0),
			Stdout:     []byte(p.passSecret),
		})
	}
	if !p.allowHelper {
		p.t.Fatalf("Dry-Load 严禁在 --keep-helpers-as-v2 apply 期间探测 external_helper 子进程: cmd=%q args=%v", spec.Command(), spec.Args())
	}
	p.helperCalls++
	payload := `{"secret":"` + base64.StdEncoding.EncodeToString([]byte(p.helperSecret)) + `"}`
	return ports.NewProcessResult(ports.ProcessResultSpec{
		ExitStatus: execution.NewExitCode(0),
		Stdout:     []byte(payload),
	})
}

func (p *stubLegacyExternalProcess) DialStdio(_ context.Context, _ ports.ProcessSpec) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}

func runE2E3ComplexApplyAndRealDoctor(t *testing.T) {
	t.Helper()
	xopsBin := buildRealXopsBinary(t)

	t.Run("combo_rehome_pass_and_keep_helper", func(t *testing.T) {
		runE2E3ComboApplyCase(t, xopsBin)
	})
	t.Run("full_rehome_all_stores_scope_all_doctor", func(t *testing.T) {
		runE2E3FullRehomeApplyCase(t, xopsBin)
	})
}

func runE2E3ComboApplyCase(t *testing.T, xopsBin string) {
	srcDir := filepath.Join(t.TempDir(), "complex-v2-combo-src")
	targetDir := filepath.Join(t.TempDir(), "complex-v2-combo-dst")
	copyDirTree(t, migrateTestdataDir(t, "complex_schema_v2"), srcDir)

	const rehomedPassSecret = "xops-test-rehomed-pass-login-pw"
	helperFile := writeE2E3HelperSecretsTable(t, map[string]string{
		"legacy_helper/auto_totp": "JBSWY3DPEHPK3PXP",
	})
	augmentComplexFixtureForE2EApply(t, srcDir, rehomedPassSecret, true)
	beforeSrc := snapshotDirTree(t, srcDir)

	proc := &stubLegacyExternalProcess{t: t, allowHelper: false, passSecret: rehomedPassSecret}

	var applyOut, applyErr bytes.Buffer
	code := runCLI(context.Background(), []string{
		"apply", "--source-dir", srcDir, "--target-dir", targetDir,
		"--allow-lossy", "--rehome-legacy-stores", "main_vault", "--keep-helpers-as-v2",
		"--yes", "--json",
	}, cliDeps{Stdout: &applyOut, Stderr: &applyErr, Process: proc, Env: newTestEnv(t, nil)})
	if code != exitOK {
		t.Fatalf("complex_schema_v2 跨目录组合 apply 失败: code=%d out=%s err=%s", code, applyOut.String(), applyErr.String())
	}
	assertSourceTreeUntouched(t, srcDir, beforeSrc)
	if proc.passCalls != 1 || proc.helperCalls != 0 {
		t.Fatalf("组合模式期望仅调 1 次 legacy pass 且 0 次探测 helper: pass=%d helper=%d", proc.passCalls, proc.helperCalls)
	}

	assertComplexApplyReportAndConfig(t, srcDir, targetDir, applyOut.Bytes(), rehomedPassSecret, true, "")

	// core/v1.2.1 起凭据服务已同步配置已知存储全集，混合多库（offline_aead + external_helper）下
	// 直接执行全量 --scope all --check-vault [--check-keys]，断言 inventory 与 vault 双段均 0 error findings。
	assertComplexRealXopsDoctor(t, xopsBin, srcDir, targetDir, helperFile, "all")
}

func runE2E3FullRehomeApplyCase(t *testing.T, xopsBin string) {
	srcDir := filepath.Join(t.TempDir(), "complex-v2-rehome-src")
	targetDir := filepath.Join(t.TempDir(), "complex-v2-rehome-dst")
	copyDirTree(t, migrateTestdataDir(t, "complex_schema_v2"), srcDir)

	const (
		rehomedPassSecret   = "xops-test-rehomed-pass-login-pw"
		rehomedHelperSecret = "JBSWY3DPEHPK3PXP"
	)
	augmentComplexFixtureForE2EApply(t, srcDir, rehomedPassSecret, false)
	beforeSrc := snapshotDirTree(t, srcDir)

	proc := &stubLegacyExternalProcess{
		t:            t,
		allowHelper:  true,
		passSecret:   rehomedPassSecret,
		helperSecret: rehomedHelperSecret,
	}

	var applyOut, applyErr bytes.Buffer
	code := runCLI(context.Background(), []string{
		"apply", "--source-dir", srcDir, "--target-dir", targetDir,
		"--allow-lossy", "--rehome-legacy-stores", "main_vault",
		"--yes", "--json",
	}, cliDeps{Stdout: &applyOut, Stderr: &applyErr, Process: proc, Env: newTestEnv(t, nil)})
	if code != exitOK {
		t.Fatalf("complex_schema_v2 跨目录全重入 apply 失败: code=%d out=%s err=%s", code, applyOut.String(), applyErr.String())
	}
	assertSourceTreeUntouched(t, srcDir, beforeSrc)
	if proc.passCalls != 1 || proc.helperCalls != 1 {
		t.Fatalf("全重入模式期望各调用 1 次 pass 与 helper v1: pass=%d helper=%d", proc.passCalls, proc.helperCalls)
	}

	assertComplexApplyReportAndConfig(t, srcDir, targetDir, applyOut.Bytes(), rehomedPassSecret, false, rehomedHelperSecret)
	assertComplexRealXopsDoctor(t, xopsBin, srcDir, targetDir, "", "all")
}

func writeE2E3HelperSecretsTable(t *testing.T, secrets map[string]string) string {
	t.Helper()
	encoded := make(map[string]string, len(secrets))
	for k, v := range secrets {
		encoded[k] = base64.StdEncoding.EncodeToString([]byte(v))
	}
	raw, err := jsonv2.Marshal(encoded)
	if err != nil {
		t.Fatalf("Marshal helper secrets: %v", err)
	}
	path := filepath.Join(t.TempDir(), "e2e3-helper-secrets.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("WriteFile helper secrets: %v", err)
	}
	return path
}

func augmentComplexFixtureForE2EApply(t *testing.T, srcDir, passSecret string, useSelfHelperBinary bool) {
	t.Helper()
	cfgPath := filepath.Join(srcDir, "xops_config.yaml")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("读临时 complex xops_config.yaml 失败: %v", err)
	}
	// 将临时副本中的 keys/id_with_pub 替换为与 passSecret 匹配的真实加密私钥 + .pub，
	// 使实机 xops doctor --check-keys 校验 .pub 推导指纹与 Vault 口令解密 100% 闭环一致。
	writeEncryptedKeyWithPub(t, filepath.Join(srcDir, "keys", "id_with_pub"), passSecret)

	text := string(raw)
	const oldPubPassBlock = "  id_key_with_pub:\n    user: pub_user\n    auth_type: key\n    key_path: keys/id_with_pub\n    passphrase_ref:\n      store_id: main_vault\n      item_id: pub_key_pass"
	const newPubPassBlock = "  id_key_with_pub:\n    user: pub_user\n    auth_type: key\n    key_path: keys/id_with_pub\n    passphrase_ref:\n      store_id: legacy_pass\n      item_id: auto_login_pw"
	if !strings.Contains(text, oldPubPassBlock) {
		t.Fatalf("complex_schema_v2 未找到预期 id_key_with_pub 配置段")
	}
	text = strings.Replace(text, oldPubPassBlock, newPubPassBlock, 1)

	if useSelfHelperBinary {
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable 失败: %v", err)
		}
		yamlExe := "'" + strings.ReplaceAll(exe, "'", "''") + "'"
		const oldHelperBlock = "      command: /usr/local/bin/xops-helper-v1\n      args: [\"--mode\", \"v1\"]"
		newHelperBlock := "      command: " + yamlExe + "\n      args: [\"-test.run=^TestE2E3HelperV2Subprocess$\"]"
		if !strings.Contains(text, oldHelperBlock) {
			t.Fatalf("complex_schema_v2 未找到预期 legacy_helper 配置段")
		}
		text = strings.Replace(text, oldHelperBlock, newHelperBlock, 1)
	}

	const oldKIBlock = "  id_ki:\n    user: ki_user\n    auth_type: keyboard-interactive\n    keyboard_interactive:\n      rules:"
	const newKIBlock = "  id_ki:\n    user: ki_user\n    auth_type: keyboard-interactive\n    login_password_ref:\n      store_id: main_vault\n      item_id: sudo_pw\n    keyboard_interactive:\n      rules:\n        - name: \"login-pw\"\n          prompt_pattern: \"(?i)password:\"\n          source: login_password"
	if !strings.Contains(text, oldKIBlock) {
		t.Fatalf("complex_schema_v2 未找到预期 id_ki 配置段")
	}
	text = strings.Replace(text, oldKIBlock, newKIBlock, 1)

	const oldGuardrailBlock = "guardrail:\n  disabled: true"
	const newGuardrailBlock = "guardrail:\n  disabled: true\n  audit_log: ~/legacy-xops-audit.jsonl"
	if !strings.Contains(text, oldGuardrailBlock) {
		t.Fatalf("complex_schema_v2 未找到预期 guardrail 配置段")
	}
	text = strings.Replace(text, oldGuardrailBlock, newGuardrailBlock, 1)

	if err := os.WriteFile(cfgPath, []byte(text), 0o600); err != nil {
		t.Fatalf("回写增强版临时 xops_config.yaml 失败: %v", err)
	}
}

func writeEncryptedKeyWithPub(t *testing.T, keyPath, passphrase string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "xops-e2e3-with-pub", []byte(passphrase))
	if err != nil {
		t.Fatalf("ssh.MarshalPrivateKeyWithPassphrase: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", keyPath, err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	if err := os.WriteFile(keyPath+".pub", ssh.MarshalAuthorizedKey(sshPub), 0o600); err != nil {
		t.Fatalf("WriteFile(%s.pub): %v", keyPath, err)
	}
}

func assertComplexApplyReportAndConfig(
	t *testing.T,
	srcDir, targetDir string,
	reportJSON []byte,
	wantPassSecret string,
	expectHelperKept bool,
	wantRehomedHelperSecret string,
) {
	t.Helper()
	assertComplexApplyJSONReport(t, reportJSON)

	scopedFS := osfs.NewScopedRootFS()
	invStore, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: scopedFS,
		RootDir:  mustParseLocalDir(t, targetDir),
	})
	if err != nil {
		t.Fatalf("NewYAMLInventoryStore: %v", err)
	}
	doc, graph, err := invStore.LoadDocument(context.Background())
	if err != nil || !graph.IsValid() {
		t.Fatalf("加载目标 v2 config.yaml 失败: err=%v valid=%v", err, graph.IsValid())
	}
	assertComplexConfigInvariants(t, srcDir, doc, expectHelperKept)
	assertComplexMigratedVaultSecrets(t, scopedFS, targetDir, wantPassSecret, wantRehomedHelperSecret)
}

func assertComplexApplyJSONReport(t *testing.T, reportJSON []byte) {
	t.Helper()
	var rep wizard.ConfigReportJSON
	if err := jsonv2.Unmarshal(reportJSON, &rep); err != nil {
		t.Fatalf("解码 complex apply JSON 报告失败: %v\nraw=%s", err, string(reportJSON))
	}
	if !rep.OK || rep.HasBlocking || rep.ApplySummary == nil || !rep.ApplySummary.DryLoadPassed {
		t.Fatalf("complex apply 摘要异常: %+v", rep)
	}
	if !slices.ContainsFunc(rep.Findings, func(f wizard.FindingJSON) bool {
		return f.Severity.String() == "warning" && f.ErrorCode == "migrate.transform.ignored_audit_log"
	}) {
		t.Fatalf("期望包含 guardrail.audit_log 忽略告警: %+v", rep.Findings)
	}
	canonWarnings := 0
	for _, f := range rep.Findings {
		if f.Severity.String() == "warning" && f.Category.String() == "ignored_field" &&
			f.ErrorCode == "migrate.transform.ignored_canonicalize" {
			canonWarnings++
		}
	}
	if canonWarnings != 5 {
		t.Fatalf("期望 5 条 canonicalize_* 非阻塞忽略告警，实得 %d: %+v", canonWarnings, rep.Findings)
	}
}

func assertComplexConfigInvariants(t *testing.T, srcDir string, doc store.ConfigDocument, expectHelperKept bool) {
	t.Helper()
	if doc.Policy == nil || doc.Policy.Guardrail == nil || doc.Policy.Guardrail.AuditLog != "" {
		t.Fatalf("旧 guardrail.audit_log 不得带入 v2 config.yaml: %+v", doc.Policy)
	}
	helperDTO, hasHelper := doc.Vault.Stores["legacy_helper"]
	if expectHelperKept && (!hasHelper || helperDTO.Kind != "external_helper") {
		t.Fatalf("组合模式下 legacy_helper 应保留为 v2 external_helper: %+v", doc.Vault)
	}
	if !expectHelperKept && hasHelper {
		t.Fatalf("全重入模式下不应保留 legacy_helper 声明: %+v", doc.Vault)
	}
	srcNorm := strings.ReplaceAll(srcDir, `\`, "/")
	for _, idName := range []string{"id_key_with_pub", "id_key_enc_nopub"} {
		ident := doc.Inventory.Identities[idName]
		if len(ident.Auth.KeyPaths) != 1 || !strings.HasPrefix(ident.Auth.KeyPaths[0], srcNorm+"/keys/") {
			t.Fatalf("身份 %s 的相对 key_path 未按 SourceDir 锚定: %+v", idName, ident.Auth.KeyPaths)
		}
	}
	ki := doc.Inventory.Identities["id_ki"]
	if ki.Auth.Kind != "keyboard_interactive" || len(ki.Auth.Rules) != 2 ||
		ki.Auth.Rules[0].Kind != "secret_ref" || ki.Auth.Rules[0].SecretRef == nil ||
		ki.Auth.Rules[0].SecretRef.Store != "main_vault" || ki.Auth.Rules[0].SecretRef.Item != "sudo_pw" {
		t.Fatalf("keyboard-interactive login_password_ref 迁移结果异常: %+v", ki.Auth)
	}
}

func assertComplexMigratedVaultSecrets(t *testing.T, scopedFS ports.ScopedRootFS, targetDir, wantPassSecret, wantHelperSecret string) {
	t.Helper()
	v2Vault, err := offline.NewVault(offline.Spec{
		ScopedFS:   scopedFS,
		RootDir:    mustParseLocalDir(t, filepath.Join(targetDir, "vault")),
		Entropy:    sys.NewCryptoEntropy(),
		Clock:      sys.NewSystemClock(),
		StoreNames: []string{"main_vault"},
		UnlockMode: offline.UnlockModeKeyFile,
		KeyFile: offline.KeyFileSpec{
			ScopedFS: scopedFS,
			RootDir:  mustParseLocalDir(t, targetDir),
			FileName: mustParseLocalDest(t, "vault.key"),
		},
		ReadOnly: true,
	})
	if err != nil {
		t.Fatalf("打开目标 v2 main_vault 失败: %v", err)
	}
	defer func() { _ = v2Vault.Lock(context.Background()) }()
	assertVaultSecretEquals(t, v2Vault, "main_vault", "auto_login_pw", wantPassSecret)
	if wantHelperSecret != "" {
		assertVaultSecretEquals(t, v2Vault, "main_vault", "auto_totp", wantHelperSecret)
	}
}

func assertComplexRealXopsDoctor(t *testing.T, xopsBin, srcDir, targetDir, helperFile, scope string) {
	t.Helper()

	runDoctor := func(extraArgs ...string) {
		args := []string{"doctor", "--scope", scope, "--check-vault", "--json"}
		args = append(args, extraArgs...)
		out, err := execRealDoctorFromUnrelatedDir(t, xopsBin, targetDir, helperFile, args)
		if err != nil {
			t.Fatalf("真实 xops %v 失败: %v\noutput=%s", args, err, string(out))
		}
		assertDoctorJSONZeroErrors(t, scope, out)
	}

	// 1. 立即执行真实 cmd/xops doctor，断言 0 error findings。
	runDoctor()

	// 2. 为此前故意缺失的 keys/nonexistent_key 补放有效无口令私钥后，从无关 CWD 实机跑 --check-keys 验证全部锚定私钥可读且指纹一致。
	keyBytes, err := os.ReadFile(migrateTestdataDir(t, "complex_schema_v2", "keys", "id_with_pub"))
	if err != nil {
		t.Fatalf("读原始无口令 id_with_pub 失败: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "keys", "nonexistent_key"), keyBytes, 0o600); err != nil {
		t.Fatalf("补写 nonexistent_key 失败: %v", err)
	}
	runDoctor("--check-keys")
}

func execRealDoctorFromUnrelatedDir(t *testing.T, xopsBin, targetDir, helperFile string, args []string) ([]byte, error) {
	t.Helper()
	isolatedHome := t.TempDir()
	cmd := exec.Command(xopsBin, args...)
	cmd.Dir = t.TempDir()
	env := append(os.Environ(),
		"HOME="+isolatedHome,
		"USERPROFILE="+isolatedHome,
		"XOPS_HOME="+targetDir,
		"XOPS_CONFIG_DIR=",
		"XOPS_LANG=en",
	)
	if helperFile != "" {
		env = append(env, e2eHelperModeEnv+"=serve", e2eHelperFileEnv+"="+helperFile)
	}
	cmd.Env = env
	return cmd.CombinedOutput()
}

func assertDoctorJSONZeroErrors(t *testing.T, scope string, raw []byte) {
	t.Helper()
	type doctorFindingView struct {
		Severity string `json:"severity"`
	}
	var docView struct {
		OK        bool `json:"ok"`
		Healthy   bool `json:"healthy"`
		Inventory struct {
			Healthy    bool `json:"healthy"`
			ErrorCount int  `json:"error_count"`
		} `json:"inventory"`
		Vault struct {
			Healthy  bool                `json:"healthy"`
			Findings []doctorFindingView `json:"findings"`
		} `json:"vault"`
	}
	if err := jsonv2.Unmarshal(raw, &docView); err != nil {
		t.Fatalf("解码 xops doctor JSON 失败: %v\nraw=%s", err, string(raw))
	}
	if !docView.OK || !docView.Healthy || !docView.Inventory.Healthy || docView.Inventory.ErrorCount != 0 {
		t.Fatalf("真实 xops doctor(scope=%s) inventory 未达 0 error findings: %+v\nraw=%s", scope, docView, string(raw))
	}
	if scope == "all" && (!docView.Vault.Healthy || slices.ContainsFunc(docView.Vault.Findings, func(f doctorFindingView) bool {
		return f.Severity == "error"
	})) {
		t.Fatalf("真实 xops doctor(scope=all) vault 未达 0 error findings: %+v\nraw=%s", docView, string(raw))
	}
}
