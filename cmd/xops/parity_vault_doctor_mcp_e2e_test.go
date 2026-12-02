package main_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
)

func assertDirectKDFHelperZeroDiskTouch(t *testing.T, ctx context.Context, binPath string) {
	t.Helper()
	untouched := filepath.Join(t.TempDir(), "must-not-exist-xops-home")
	spec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command: binPath, Args: []string{"--kdf-helper"},
		Env: map[string]string{"XOPS_HOME": untouched}, MaxOutputBytes: algebraic.Some(uint64(256)),
	})
	if err != nil {
		t.Fatalf("NewProcessSpec: %v", err)
	}
	params, err := helper.NewArgon2idParams(1, 1024, 1)
	if err != nil {
		t.Fatalf("NewArgon2idParams: %v", err)
	}
	var salt [16]byte
	copy(salt[:], "parity-s7-salt16")
	var dk [32]byte
	if err := secret.WithBytes([]byte("s7-master-pass"), func(box *secret.SecretBox) error {
		var dErr error
		dk, dErr = helper.DeriveArgon2idSubprocess(ctx, sys.NewSystemProcess(), spec, params, salt, box)
		return dErr
	}); err != nil {
		t.Fatalf("S7 DeriveArgon2idSubprocess 失败: %v", err)
	}
	if dk == ([32]byte{}) {
		t.Fatal("S7 派生密钥不应全零")
	}
	assertMustNotExist(t, "S7 --kdf-helper XOPS_HOME", untouched)
}

// TestParity_CompiledKDFHelperAndOfflineVaultIsolation 验证 S7：
//  1. 真实编译非 *.test 的 xops --kdf-helper 子进程零触盘（不创建 XOPS_HOME）；
//  2. offline_aead Vault 通过编译二进制 --kdf-helper 完成 Init/Lock/Unlock 闭环并报告 kdf_isolation=subprocess。
func TestParity_CompiledKDFHelperAndOfflineVaultIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-p5'")
	assertDirectKDFHelperZeroDiskTouch(t, ctx, binPath)

	// 2. 真实 offline_aead Vault 绑定编译二进制 --kdf-helper 执行 Init -> Put -> Lock -> Unlock -> Inspect。
	iso := newIsolatedOwnerOnlyEnv(t)
	vDir, err := iso.xopsHome.JoinComponent("vault")
	if err != nil {
		t.Fatalf("JoinComponent(vault): %v", err)
	}
	rootFS := osfs.NewScopedRootFS()
	if err := rootFS.EnsureRoot(vDir, 0o700); err != nil {
		t.Fatalf("EnsureRoot(vault): %v", err)
	}
	kdfSpec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command: binPath, Args: []string{"--kdf-helper"}, MaxOutputBytes: algebraic.Some(uint64(256)),
	})
	if err != nil {
		t.Fatalf("NewProcessSpec(vault): %v", err)
	}
	v, err := offline.NewVault(offline.Spec{
		ScopedFS: rootFS, RootDir: vDir, Entropy: sys.NewCryptoEntropy(), Clock: sys.NewSystemClock(),
		StoreNames: []string{"offline"}, UnlockMode: offline.UnlockModePassphrase,
		KDFProcess: sys.NewSystemProcess(), KDFSpec: kdfSpec,
	})
	if err != nil {
		t.Fatalf("offline.NewVault: %v", err)
	}
	defer func() { _ = v.Lock(context.Background()) }()
	const master = "S7Vault!Passphrase#2026"
	if err := secret.WithBytes([]byte(master), func(p *secret.SecretBox) error { return v.Init(ctx, p) }); err != nil {
		t.Fatalf("S7 Init: %v", err)
	}
	ref, _ := secret.NewRef("offline", "api_key")
	if err := secret.WithBytes([]byte("s7-secret-token"), func(b *secret.SecretBox) error { return v.PutAndVerify(ctx, ref, b) }); err != nil {
		t.Fatalf("S7 PutAndVerify: %v", err)
	}
	if err := v.Lock(ctx); err != nil {
		t.Fatalf("S7 Lock: %v", err)
	}
	if err := secret.WithBytes([]byte(master), func(p *secret.SecretBox) error { return v.Unlock(ctx, p) }); err != nil {
		t.Fatalf("S7 Unlock via --kdf-helper 失败: %v", err)
	}
	var eq bool
	if err := v.WithSecret(ctx, ref, func(got *secret.SecretBox) error {
		return secret.WithBytes([]byte("s7-secret-token"), func(want *secret.SecretBox) error {
			eq = got.Equal(want)
			return nil
		})
	}); err != nil || !eq {
		t.Fatalf("S7 解锁后回读凭据失配: eq=%v err=%v", eq, err)
	}
	// 3. 用真实编译二进制 `xops creds inspect --json` 验证默认离线库自检报告 kdf_isolation=subprocess。
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil, "creds", "inspect", "--json")
	if err != nil || code != 0 || !strings.Contains(stdout, `"kdf_isolation":"subprocess"`) || !strings.Contains(stdout, `"item_count":1`) {
		t.Fatalf("S7 编译二进制 creds inspect 失配: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertNoRemainingLocks(t, iso.xopsHome)
}

// TestParity_OfflineVaultMaintUpgradeAndCrashRecovery 验证 S8：
// 编译二进制 `xops creds {inspect,rewrap,reencrypt,clone,restore,prune} --json`、
// `generation == 0` 升代至 gen 1、`passphrase <-> key_file` CAS `config.yaml` 同步、
// 中断 `reencrypt` 崩溃恢复以及 `prune` 保留活跃 `.lock` 文件。
func TestParity_OfflineVaultMaintUpgradeAndCrashRecovery(t *testing.T) {
	defer goleak.VerifyNone(t)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-p5'")
	iso := newIsolatedOwnerOnlyEnv(t)

	kf1 := seedCrossKeyFileVault(t, iso, "vault_s8", "s8_store", "s8-k1.key", map[string]string{"db_pass": "s8-initial-secret"})
	cfgYAML := fmt.Sprintf(`version: 2
vault:
  default_store: s8_store
  stores:
    s8_store:
      kind: offline_aead
      path: vault_s8
      unlock: key_file
      key_file: %q
inventory:
  known_stores:
    - s8_store
`, filepath.ToSlash(kf1))
	writeRootFile(t, iso.xopsHome, "config.yaml", []byte(cfgYAML))

	// 1. inspect 确认 legacy generation == 0 + reencrypt 升级至 generation == 1。
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil, "creds", "inspect", "--store", "s8_store", "--json")
	if err != nil || code != 0 || !strings.Contains(stdout, `"generation":0`) {
		t.Fatalf("S8 inspect(gen0) 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil, "creds", "reencrypt", "--store", "s8_store", "--expected-generation", "0", "--json")
	if err != nil || code != 0 || !strings.Contains(stdout, `"new_generation":1`) {
		t.Fatalf("S8 reencrypt(0->1) 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	// 2. 编译二进制 rewrap 轮换 key_file 并 CAS 同步 config.yaml。
	kf2 := filepath.Join(filepath.FromSlash(iso.xopsHome.String()), "s8-k2.key")
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil,
		"creds", "rewrap", "--store", "s8_store", "--mode", "key_file", "--key-file", kf2, "--json",
	)
	if err != nil || code != 0 || !strings.Contains(stdout, `"config_synced":true`) {
		t.Fatalf("S8 rewrap(key_file rotate) 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	// 3. 跨平台验证 key_file -> passphrase -> key_file CAS config.yaml 往返同步（经编译 --kdf-helper）。
	assertCrossPassphraseKeyFileRoundTrip(t, iso, binPath, "s8_store", "vault_s8", "s8-k2.key", "s8-k3.key")

	// 4. 模拟 mid-reencrypt 崩溃残余目录与孤儿暂存文件，验证 inspect / clone / prune（保活 .lock） / restore。
	vaultDiskDir := filepath.Join(filepath.FromSlash(iso.xopsHome.String()), "vault_s8")
	staleDir := filepath.Join(vaultDiskDir, ".reencrypt-deadbeef")
	if err := os.MkdirAll(staleDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(staleDir): %v", err)
	}
	if err := os.WriteFile(filepath.Join(staleDir, "partial.enc"), []byte("partial"), 0o600); err != nil {
		t.Fatalf("WriteFile(partial.enc): %v", err)
	}
	orphanFile := filepath.Join(vaultDiskDir, ".xops-tmp-cafe01")
	if err := os.WriteFile(orphanFile, []byte("orphan"), 0o600); err != nil {
		t.Fatalf("WriteFile(orphan): %v", err)
	}
	assertVaultClonePruneRestore(t, binPath, iso, vaultDiskDir, staleDir, orphanFile)
	assertNoRemainingLocks(t, iso.xopsHome)
}

func assertCrossPassphraseKeyFileRoundTrip(t *testing.T, iso isolatedTestEnv, binPath, storeName, vaultDir, curKeyName, nextKeyName string) {
	t.Helper()
	ctx := context.Background()
	const pass = "S8RoundTrip!Pass#2026"

	// key_file -> passphrase（自动 CAS 更新 config.yaml unlock: passphrase）。
	eng1, close1 := buildInteractiveCrossEngine(t, iso, binPath, storeName, vaultDir, offline.UnlockModeKeyFile, curKeyName, pass+"\n"+pass+"\n")
	defer close1()
	lowKDF, _ := engine.NewVaultKDFParams(engine.VaultKDFParamsSpec{Time: 1, MemoryKiB: 1024, Threads: 1})
	toPassReq, err := engine.NewVaultRewrapRequest(engine.VaultRewrapRequestSpec{
		TargetUnlockMode: engine.VaultUnlockModePassphrase, KDFParams: algebraic.Some(lowKDF),
	})
	if err != nil {
		t.Fatalf("NewVaultRewrapRequest(passphrase): %v", err)
	}
	np, _ := engine.NewSecretPromptRequest(engine.SecretPromptRequestSpec{Title: "new", Prompt: "new:"})
	cp, _ := engine.NewSecretPromptRequest(engine.SecretPromptRequestSpec{Title: "confirm", Prompt: "confirm:"})
	res1, err := eng1.RewrapVaultInteractive(ctx, engine.InteractiveVaultRewrapRequest{
		Store: storeName, Request: toPassReq, NewPrompt: algebraic.Some(np), ConfirmNewPrompt: algebraic.Some(cp),
	})
	if err != nil || !res1.ConfigSynced || res1.Report.UnlockMode() != engine.VaultUnlockModePassphrase {
		t.Fatalf("S8 key_file->passphrase 失败: res=%+v err=%v", res1, err)
	}
	close1()

	// passphrase -> key_file（自动 CAS 写回 config.yaml unlock: key_file + key_file 路径）。
	eng2, close2 := buildInteractiveCrossEngine(t, iso, binPath, storeName, vaultDir, offline.UnlockModePassphrase, "", pass+"\n")
	defer close2()
	nextDest, _ := pathalg.ParseLocalRootedDest(nextKeyName)
	toKFReq, err := engine.NewVaultRewrapRequest(engine.VaultRewrapRequestSpec{
		TargetUnlockMode: engine.VaultUnlockModeKeyFile,
		NewKeyFileDir:    algebraic.Some(iso.xopsHome),
		NewKeyFileDest:   algebraic.Some(nextDest),
	})
	if err != nil {
		t.Fatalf("NewVaultRewrapRequest(key_file): %v", err)
	}
	curP, _ := engine.NewSecretPromptRequest(engine.SecretPromptRequestSpec{Title: "cur", Prompt: "cur:"})
	res2, err := eng2.RewrapVaultInteractive(ctx, engine.InteractiveVaultRewrapRequest{
		Store: storeName, Request: toKFReq, CurrentPrompt: algebraic.Some(curP),
	})
	if err != nil || !res2.ConfigSynced || res2.Report.UnlockMode() != engine.VaultUnlockModeKeyFile {
		t.Fatalf("S8 passphrase->key_file 失败: res=%+v err=%v", res2, err)
	}
	cfgRaw, err := os.ReadFile(filepath.Join(filepath.FromSlash(iso.xopsHome.String()), "config.yaml"))
	if err != nil || !strings.Contains(string(cfgRaw), nextKeyName) {
		t.Fatalf("S8 config.yaml 未同步新 key_file %s: err=%v raw=%q", nextKeyName, err, string(cfgRaw))
	}
}

// TestParity_DoctorFixHostsProbeVerifyRememberAndTOTP 验证 S9：
//  1. 默认 `doctor` 严格只读 vs `doctor --fix --dry-run` vs `doctor --fix --yes --json`（权限收敛 + 崩溃锁对账 + vault prune）；
//  2. `hosts probe`、`hosts add-node --verify`、`ssh --remember --alias` 与 `creds enroll-totp`。
func TestParity_DoctorFixHostsProbeVerifyRememberAndTOTP(t *testing.T) {
	defer goleak.VerifyNone(t)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-p5'")
	clientSigner, keyPEM := generateE2EEd25519Key(t)
	srv := startFullE2ESSHServer(t, clientSigner.PublicKey())
	srv.setTestHandlers(buildProbeAndBigExecHandler(), "")
	defer srv.Close()

	iso := newIsolatedOwnerOnlyEnv(t)
	keyPath := writeRootFile(t, iso.sshDir, "id_s9", keyPEM)
	portStr := srv.portString(t)

	kf := seedCrossKeyFileVault(t, iso, "vault_s9", "s9_vault", "s9.key", map[string]string{"seed": "val"})
	cfgYAML := fmt.Sprintf(`version: 2
vault:
  default_store: s9_vault
  stores:
    s9_vault:
      kind: offline_aead
      path: vault_s9
      unlock: key_file
      key_file: %q
policy:
  cli_default: direct_operator
options:
  strict_host_key_checking: accept-new
  identities_only: true
`, filepath.ToSlash(kf))
	cfgPath := writeRootFile(t, iso.xopsHome, "config.yaml", []byte(cfgYAML))

	// 1. doctor 只读 vs --fix --dry-run vs --fix --yes --json（含 Unix 权限收敛、vault 孤儿清理与崩溃审计锁对账）。
	assertDoctorFixReadOnlyAndApply(t, binPath, iso, cfgPath)

	// 2. hosts add-node --verify + hosts probe + ssh --remember --alias。
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil,
		"hosts", "add-node", "--id", "verified-1", "--address", "127.0.0.1:"+portStr,
		"--user", "deploy", "--auth-kind", "private_key", "--key-path", keyPath,
		"--verify", "--json",
	)
	if err != nil || code != 0 || !strings.Contains(stdout, `"ok":true`) {
		t.Fatalf("S9 hosts add-node --verify 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil, "hosts", "probe", "verified-1", "--json")
	if err != nil || code != 0 || !strings.Contains(stdout, `"dialect":"posix"`) || !strings.Contains(stdout, `"interpreter":"bash"`) {
		t.Fatalf("S9 hosts probe 失配: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	// 已保存节点 verified-1 使用 user@host:port 直连（不传 -i）时自动命中托管节点并复用其持久化私钥认证。
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil,
		"ssh", "-F", "none", "deploy@127.0.0.1:"+portStr, "echo saved-ok",
	)
	if err != nil || code != 0 || !strings.Contains(stdout, "exec:echo saved-ok") {
		t.Fatalf("S9 已保存节点 user@host:port 直连失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	// 同主机未建档的新用户 ops@127.0.0.1:<port> 仍走 AdHoc，经 --remember --alias rem-s9 建档为新托管节点。
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil,
		"ssh", "-F", "none", "-p", portStr, "-l", "ops", "-i", keyPath,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=accept-new",
		"--remember", "--alias", "rem-s9", "127.0.0.1", "echo rem-ok",
	)
	if err != nil || code != 0 || !strings.Contains(stdout, "exec:echo rem-ok") {
		t.Fatalf("S9 ssh --remember 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil, "hosts", "list", "--kind", "nodes", "--json")
	if err != nil || code != 0 || !strings.Contains(stdout, "rem-s9") || !strings.Contains(stdout, "verified-1") {
		t.Fatalf("S9 hosts list 缺少记住或验证节点: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	// 3. creds enroll-totp 挂载至已验证身份 id-verified-1。
	eng, closeEng := buildInteractiveCrossEngine(t, iso, binPath, "s9_vault", "vault_s9", offline.UnlockModeKeyFile, "s9.key", "")
	defer closeEng()
	identID, _ := inventory.ParseIdentityID("id-verified-1")
	var totpRes engine.EnrollTOTPResult
	if err := secret.WithBytes([]byte("JBSWY3DPEHPK3PXP"), func(seed *secret.SecretBox) error {
		var eErr error
		totpRes, eErr = eng.EnrollTOTP(context.Background(), engine.EnrollTOTPRequest{
			IdentityID:  identID,
			TargetStore: "s9_vault",
			OTPAuthSpec: secret.OTPAuthSpec{Issuer: "xops-e2e", Account: "deploy"},
		}, seed)
		return eErr
	}); err != nil || !totpRes.SecretRef().IsValid() {
		t.Fatalf("S9 EnrollTOTP 失败: res=%+v err=%v", totpRes, err)
	}
	closeEng()
	assertNoRemainingLocks(t, iso.xopsHome)
}

func assertDoctorFixReadOnlyAndApply(t *testing.T, binPath string, iso isolatedTestEnv, cfgPath string) {
	t.Helper()
	orphan := filepath.Join(filepath.FromSlash(iso.xopsHome.String()), "vault_s9", ".xops-tmp-docfix")
	if err := os.WriteFile(orphan, []byte("orphan-doc"), 0o600); err != nil {
		t.Fatalf("WriteFile(orphan): %v", err)
	}
	assertDoctorFixPermsAndPrune(t, binPath, iso, cfgPath, orphan)
	assertDoctorFixAuditReconcile(t, binPath, iso)
}

func assertUnixOwnerOnlyOrExactPerm(t *testing.T, label, path string, wantExact os.FileMode, ownerOnly bool) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("%s Stat 失败: %v", label, err)
	}
	if ownerOnly && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("%s 应收敛为 0600，实际=%o", label, info.Mode().Perm())
	}
	if !ownerOnly && info.Mode().Perm() != wantExact {
		t.Fatalf("%s 权限失配: got=%o want=%o", label, info.Mode().Perm(), wantExact)
	}
}

func assertDoctorFixPermsAndPrune(t *testing.T, binPath string, iso isolatedTestEnv, cfgPath, orphan string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		if err := os.Chmod(cfgPath, 0o644); err != nil {
			t.Fatalf("Chmod(config.yaml, 0644): %v", err)
		}
	}
	_, stderr, code, err := runCompiledXops(binPath, iso.env, nil, "doctor", "--json")
	if err != nil || (code != 0 && code != 1) {
		t.Fatalf("S9 默认 doctor 执行异常: code=%d err=%v stderr=%q", code, err, stderr)
	}
	if _, oErr := os.Stat(orphan); oErr != nil {
		t.Fatalf("S9 默认 doctor 必须只读，不得删除孤儿文件: %v", oErr)
	}
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil, "doctor", "--fix", "--dry-run", "--json")
	if err != nil || code != 0 || !strings.Contains(stdout, `"dry_run":true`) {
		t.Fatalf("S9 doctor --fix --dry-run 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertUnixOwnerOnlyOrExactPerm(t, "S9 dry-run config.yaml", cfgPath, 0o644, false)
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil, "doctor", "--fix", "--yes", "--json")
	if err != nil || code != 0 || !strings.Contains(stdout, `"ok":true`) {
		t.Fatalf("S9 doctor --fix --yes 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertMustNotExist(t, "S9 doctor --fix vault 孤儿", orphan)
	assertUnixOwnerOnlyOrExactPerm(t, "S9 doctor --fix --yes config.yaml", cfgPath, 0, true)
}

func assertDoctorFixAuditReconcile(t *testing.T, binPath string, iso isolatedTestEnv) {
	t.Helper()
	deadOpID := seedCrashedProcessAuditState(t, iso.xopsHome)
	eng, closeEng := buildInteractiveCrossEngine(t, iso, binPath, "s9_vault", "vault_s9", offline.UnlockModeKeyFile, "s9.key", "")
	defer closeEng()
	dryRep, err := eng.DoctorFix(context.Background(), engine.DoctorFixRequest{
		DryRun: true, Classes: []engine.DoctorFixClass{engine.DoctorFixClassAuditReconcile},
	})
	if err != nil || dryRep.PlannedCount < 1 {
		t.Fatalf("S9 DoctorFix(audit_reconcile dry-run) 失败: rep=%+v err=%v", dryRep, err)
	}
	liveRep, err := eng.DoctorFix(context.Background(), engine.DoctorFixRequest{
		DryRun: false, Classes: []engine.DoctorFixClass{engine.DoctorFixClassAuditReconcile},
	})
	if err != nil || liveRep.AppliedCount < 1 {
		t.Fatalf("S9 DoctorFix(audit_reconcile live) 失败: rep=%+v err=%v", liveRep, err)
	}
	for _, e := range readValidAuditEntries(t, iso.xopsHome) {
		if e.OperationID().String() == deadOpID.String() && e.Outcome() == ports.AuditOutcomeAbortedByCrash {
			return
		}
	}
	t.Fatalf("S9 DoctorFix 未补写 AbortedByCrash 审计记录: op=%s", deadOpID)
}

// TestParity_MCPFourEnhancementsStdio 验证 S10：编译后 `xops mcp --transport stdio` 对接回环 SSH/SFTP 服务端，
// 端到端实测 terminal_exec 输出折叠落盘（local_artifact + remote_cache）、file（行号切片/tree_depth:2/fuzzy_indent+.json lint）、
// transfer（沙箱内递归 upload/download）以及 tunnel（list + request_id 幂等 + ttl_seconds 自动回收）。
func TestParity_MCPFourEnhancementsStdio(t *testing.T) {
	defer goleak.VerifyNone(t)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-p5'")
	clientSigner, _ := generateE2EEd25519Key(t)
	srv := startFullE2ESSHServer(t, clientSigner.PublicKey())
	const mcpPass = "MCPVaultAuth!2026"
	srv.setTestHandlers(buildProbeAndBigExecHandler(), mcpPass)
	defer srv.Close()

	iso := newIsolatedOwnerOnlyEnv(t)
	mcpKeyPath := seedCrossKeyFileVault(t, iso, "vault_mcp", "mcp_v", "mcp.key", map[string]string{
		"ssh_pw": mcpPass,
	})
	transferRoot := filepath.Join(t.TempDir(), "mcp-xfer")
	artifactRoot := filepath.Join(t.TempDir(), "mcp-art")
	scopedFS := osfs.NewScopedRootFS()
	for _, d := range []string{transferRoot, artifactRoot} {
		ld, pErr := pathalg.ParseLocalDir(d)
		if pErr != nil {
			t.Fatalf("ParseLocalDir(%s): %v", d, pErr)
		}
		if err := scopedFS.EnsureRoot(ld, 0o700); err != nil {
			t.Fatalf("EnsureRoot(%s): %v", d, err)
		}
	}
	cfgYAML := fmt.Sprintf(`version: 2
vault:
  default_store: mcp_v
  stores:
    mcp_v:
      kind: offline_aead
      path: vault_mcp
      unlock: key_file
      key_file: %q
policy:
  mcp_default: strict_agent
  guardrail:
    approval_threshold: dangerous
options:
  strict_host_key_checking: accept-new
inventory:
  known_stores:
    - mcp_v
  hosts:
    h-mcp:
      address: 127.0.0.1
      port: %s
  identities:
    id-mcp:
      user: deploy
      auth:
        kind: password
        password_ref:
          store: mcp_v
          item: ssh_pw
  nodes:
    mcp-node:
      host: h-mcp
      identity: id-mcp
`, filepath.ToSlash(mcpKeyPath), srv.portString(t))
	writeRootFile(t, iso.xopsHome, "config.yaml", []byte(cfgYAML))

	sess := startMCPStdioSession(t, binPath, iso.env,
		"--transfer-root", transferRoot,
		"--artifact-root", artifactRoot,
	)
	defer sess.Close()
	_ = sess.callRPC("initialize", map[string]any{
		"protocolVersion": "2025-03-26", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "parity-s10", "version": "1.0"},
	})

	assertMCPTerminalExecSpill(t, sess, artifactRoot)
	assertMCPFileEnhancements(t, sess)
	assertMCPTransferSandboxRecursive(t, sess, transferRoot)
	assertMCPTunnelIdempotencyAndTTL(t, sess)
	sess.Close()
	assertNoRemainingLocks(t, iso.xopsHome)
}
