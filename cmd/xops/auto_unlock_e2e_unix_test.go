//go:build unix && e2e

package main_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"
)

type autoUnlockE2EFixture struct {
	binPath    string
	python3Bin string
	srv        *fullE2ESSHServer
	iso        isolatedTestEnv
	env        []string
	runDirPath string
	vaSockPath string
	masterPass string
	sshPass    string
}

func TestAutoUnlockE2E_CompiledBinaryLoopbackSSH(t *testing.T) {
	defer goleak.VerifyNone(t)

	python3Bin := lookupBinary("python3", "/usr/bin/python3")
	if python3Bin == "" {
		t.Skip("本机缺少 python3，跳过真实编译二进制 Phase 2 自动解锁 E2E 测试")
	}

	srv := startFullE2ESSHServer(t)
	defer srv.Close()

	fx := newAutoUnlockE2EFixture(t, python3Bin, srv)
	setupAutoUnlockVaultAndNode(t, fx)
	assertExecAutoUnlockAndAgentReuse(t, fx)
	assertLockedFailClosedBatchModeAndJSON(t, fx)
	assertCredsUnlockUXAndAgentReuse(t, fx)
	assertCredentialMutationsAutoUnlock(t, fx)
	assertDoctorLockedZeroPrompt(t, fx)
}

func newAutoUnlockE2EFixture(t *testing.T, python3Bin string, srv *fullE2ESSHServer) *autoUnlockE2EFixture {
	t.Helper()
	const (
		masterPass = "Phase2AutoUnlock!Master#2026"
		sshPass    = "LoopbackSSH!Login#2026"
	)

	binPath := buildCompiledXops(t, "")
	srv.setTestHandlers(func(cmd string) string {
		if rest, ok := strings.CutPrefix(cmd, "echo "); ok {
			return rest + "\n"
		}
		return "exec:" + cmd + "\n"
	}, sshPass)

	iso := newShortIsolatedEnv(t)
	env := mergeEnv(iso.env, map[string]string{"NO_COLOR": "1"})
	runDirPath := filepath.Join(filepath.FromSlash(iso.xopsHome.String()), "run")
	vaSockPath := filepath.Join(runDirPath, "va.sock")

	fx := &autoUnlockE2EFixture{
		binPath:    binPath,
		python3Bin: python3Bin,
		srv:        srv,
		iso:        iso,
		env:        env,
		runDirPath: runDirPath,
		vaSockPath: vaSockPath,
		masterPass: masterPass,
		sshPass:    sshPass,
	}

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, _, _, _ = runCompiledXopsNoTTY(ctx, fx.binPath, fx.env, nil, "creds", "lock", "--store", "offline")
		assertAutoUnlockCleanupClean(t, fx)
	})

	port := srv.portString(t)
	hostPub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(srv.hostSigner.PublicKey())))
	knownHosts := writeRootFile(t, iso.sshDir, "known_hosts", []byte(fmt.Sprintf("[127.0.0.1]:%s %s\n", port, hostPub)))

	cfg := fmt.Sprintf(`version: 2
vault:
  default_store: offline
  remember_prompted: ask
  stores:
    offline:
      kind: offline_aead
      path: vault
      unlock: passphrase
      unlock_idle_ttl: 5m
      prompt_timeout: 15s
      unlock_timeout: 15s
policy:
  cli_default: direct_operator
  mcp_default: strict_agent
options:
  strict_host_key_checking: "yes"
  user_known_hosts_files:
    state: set
    items:
      - %q
inventory:
  known_stores:
    - offline
  hosts:
    h-loop:
      address: 127.0.0.1
      port: %s
`, filepath.ToSlash(knownHosts), port)
	writeXopsConfigYAML(t, iso, cfg)
	return fx
}

func setupAutoUnlockVaultAndNode(t *testing.T, fx *autoUnlockE2EFixture) {
	t.Helper()

	out, code := runScriptedPTY(t, fx.python3Bin, fx.env, [][2]string{
		{"Master passphrase:", fx.masterPass + "\n"},
		{"Confirm master passphrase:", fx.masterPass + "\n"},
	}, []string{fx.binPath, "creds", "init", "--store", "offline"})
	if code != 0 {
		t.Fatalf("creds init 失败: code=%d output=%q", code, out)
	}
	waitAutoUnlockPath(t, fx.vaSockPath, true, 5*time.Second)
	assertAutoUnlockVaultState(t, fx, "unlocked")

	out, code = runScriptedPTY(t, fx.python3Bin, fx.env, [][2]string{
		{"Enter SSH login password:", fx.sshPass + "\n"},
	}, []string{fx.binPath, "creds", "enroll-password", "--id", "id-loop", "--user", "ops", "--ref", "offline/loop_pw"})
	if code != 0 {
		t.Fatalf("creds enroll-password 失败: code=%d output=%q", code, out)
	}
	if strings.Contains(out, "master passphrase") || strings.Contains(out, "Master passphrase") {
		t.Fatalf("代理已解锁时 enroll-password 不应重复询问主口令: output=%q", out)
	}

	stdout, stderr, code := runAutoUnlockNoTTY(t, fx, nil,
		"hosts", "node", "add", "--id", "node-loop", "--host", "h-loop", "--identity", "id-loop",
	)
	if code != 0 {
		t.Fatalf("hosts node add 失败: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	lockAutoUnlockVault(t, fx)
}

func assertExecAutoUnlockAndAgentReuse(t *testing.T, fx *autoUnlockE2EFixture) {
	t.Helper()

	const unlockPrompt = "Enter master passphrase for vault offline:"
	out, code := runScriptedPTY(t, fx.python3Bin, fx.env, [][2]string{
		{unlockPrompt, fx.masterPass + "\n"},
	}, []string{fx.binPath, "exec", "node-loop", "--", "echo", "ok"})
	if code != 0 {
		t.Fatalf("锁定库交互 exec 自动解锁失败: code=%d output=%q", code, out)
	}
	if !strings.Contains(out, unlockPrompt) || !strings.Contains(out, "ok") {
		t.Fatalf("交互 exec 应先提示解锁离线库再输出 ok: output=%q", out)
	}
	waitAutoUnlockPath(t, fx.vaSockPath, true, 5*time.Second)
	assertAutoUnlockVaultState(t, fx, "unlocked")
	if got := fx.srv.dialCount.Load(); got != 1 {
		t.Fatalf("首次 exec 期望回环 SSH 拨号 1 次，实际=%d", got)
	}

	stdout, stderr, code := runAutoUnlockNoTTY(t, fx, strings.NewReader(""),
		"exec", "node-loop", "--", "echo", "reused",
	)
	if code != 0 {
		t.Fatalf("无 PTY 跨进程复用代理 exec 失败: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.TrimSpace(stdout) != "reused" {
		t.Fatalf("跨进程 exec stdout 失配: got=%q want=%q stderr=%q", stdout, "reused", stderr)
	}
	if strings.Contains(stderr, "passphrase") {
		t.Fatalf("跨进程复用代理不应提示主口令: stderr=%q", stderr)
	}
	if got := fx.srv.dialCount.Load(); got != 2 {
		t.Fatalf("复用代理 exec 后期望回环 SSH 拨号 2 次，实际=%d", got)
	}
}

func assertLockedFailClosedBatchModeAndJSON(t *testing.T, fx *autoUnlockE2EFixture) {
	t.Helper()
	lockAutoUnlockVault(t, fx)

	// 1. BatchMode=yes even on a real PTY must fail closed without prompting and emit KeyCLIHintVaultLocked.
	ptyOut, ptyCode := runScriptedPTY(t, fx.python3Bin, fx.env, nil, []string{
		fx.binPath, "exec", "-o", "BatchMode=yes", "node-loop", "--", "echo", "nope",
	})
	if ptyCode == 0 {
		t.Fatalf("锁定库下 BatchMode=yes (PTY) 必须失败，实际 code=0 output=%q", ptyOut)
	}
	if strings.Contains(ptyOut, "Enter master passphrase") {
		t.Fatalf("BatchMode=yes (PTY) 严禁提示输入主口令: output=%q", ptyOut)
	}
	assertVaultLockedHumanHint(t, "BatchMode=yes PTY", ptyOut)

	// 2. BatchMode=yes non-PTY must emit error and KeyCLIHintVaultLocked on stderr with empty stdout.
	stdout, stderr, code := runAutoUnlockNoTTY(t, fx, strings.NewReader(""),
		"exec", "-o", "BatchMode=yes", "node-loop", "--", "echo", "nope",
	)
	if code == 0 {
		t.Fatalf("锁定库下 BatchMode=yes (no-PTY) 必须失败，实际 code=0 stdout=%q stderr=%q", stdout, stderr)
	}
	if stdout != "" {
		t.Fatalf("BatchMode=yes 失败时 stdout 应为空，实际=%q", stdout)
	}
	assertVaultLockedHumanHint(t, "BatchMode=yes stderr", stderr)

	// 3. --json non-PTY must emit pure JSON error_code="vault_locked" with zero stderr hint pollution.
	stdout, stderr, code = runAutoUnlockNoTTY(t, fx, strings.NewReader(""),
		"exec", "--json", "node-loop", "--", "echo", "nope",
	)
	if code == 0 {
		t.Fatalf("锁定库下 exec --json (no-PTY) 必须失败，实际 code=0 stdout=%q stderr=%q", stdout, stderr)
	}
	if stderr != "" {
		t.Fatalf("exec --json stderr 必须为零污染，实际=%q", stderr)
	}
	assertVaultLockedJSONOutput(t, "exec --json no-PTY", stdout)

	// 4. --json on a real PTY must also never prompt and emit pure valid JSON without hint pollution.
	jsonPTYOut, jsonPTYCode := runScriptedPTY(t, fx.python3Bin, fx.env, nil, []string{
		fx.binPath, "exec", "--json", "node-loop", "--", "echo", "nope",
	})
	if jsonPTYCode == 0 {
		t.Fatalf("锁定库下 exec --json (PTY) 必须失败，实际 code=0 output=%q", jsonPTYOut)
	}
	if strings.Contains(jsonPTYOut, "Enter master passphrase") {
		t.Fatalf("exec --json (PTY) 严禁提示输入主口令: output=%q", jsonPTYOut)
	}
	assertVaultLockedJSONOutput(t, "exec --json PTY", jsonPTYOut)

	if got := fx.srv.dialCount.Load(); got != 2 {
		t.Fatalf("锁定库失败关闭场景严禁拨号 SSH，期望 dialCount=2，实际=%d", got)
	}
}

func assertCredsUnlockUXAndAgentReuse(t *testing.T, fx *autoUnlockE2EFixture) {
	t.Helper()

	out, code := runScriptedPTY(t, fx.python3Bin, fx.env, [][2]string{
		{"Master passphrase:", fx.masterPass + "\n"},
	}, []string{fx.binPath, "creds", "unlock"})
	if code != 0 {
		t.Fatalf("creds unlock 失败: code=%d output=%q", code, out)
	}
	for _, want := range []string{"Vault unlocked", "unlock agent", "xops creds lock"} {
		if !strings.Contains(out, want) {
			t.Fatalf("creds unlock 输出缺少 %q: output=%q", want, out)
		}
	}
	waitAutoUnlockPath(t, fx.vaSockPath, true, 5*time.Second)
	assertAutoUnlockVaultState(t, fx, "unlocked")

	stdout, stderr, code := runAutoUnlockNoTTY(t, fx, strings.NewReader(""),
		"exec", "node-loop", "--", "echo", "after-unlock",
	)
	if code != 0 {
		t.Fatalf("creds unlock 后无 PTY exec 失败: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.TrimSpace(stdout) != "after-unlock" {
		t.Fatalf("creds unlock 后 exec stdout 失配: got=%q want=%q stderr=%q", stdout, "after-unlock", stderr)
	}
	if got := fx.srv.dialCount.Load(); got != 3 {
		t.Fatalf("creds unlock 后 exec 期望回环 SSH 拨号 3 次，实际=%d", got)
	}
}

func assertCredentialMutationsAutoUnlock(t *testing.T, fx *autoUnlockE2EFixture) {
	t.Helper()
	const unlockPrompt = "Enter master passphrase for vault offline:"

	// 1. creds enroll-password against locked vault: unlock prompt FIRST, then SSH login password.
	lockAutoUnlockVault(t, fx)
	out, code := runScriptedPTY(t, fx.python3Bin, fx.env, [][2]string{
		{unlockPrompt, fx.masterPass + "\n"},
		{"Enter SSH login password:", "MutSecret!V1\n"},
	}, []string{fx.binPath, "creds", "enroll-password", "--id", "id-mut", "--user", "ops", "--ref", "offline/mut_pw_v1"})
	if code != 0 {
		t.Fatalf("锁定库 creds enroll-password 自动解锁失败: code=%d output=%q", code, out)
	}
	assertPromptOrder(t, "enroll-password", out, unlockPrompt, "Enter SSH login password:")
	waitAutoUnlockPath(t, fx.vaSockPath, true, 5*time.Second)

	// 2. creds enroll-totp against locked vault: unlock prompt FIRST, then TOTP seed prompt.
	lockAutoUnlockVault(t, fx)
	out, code = runScriptedPTY(t, fx.python3Bin, fx.env, [][2]string{
		{unlockPrompt, fx.masterPass + "\n"},
		{"Enter RFC 4648 Base32 TOTP secret seed:", "JBSWY3DPEHPK3PXP\n"},
	}, []string{fx.binPath, "creds", "enroll-totp", "id-mut", "--ref", "offline/mut_totp"})
	if code != 0 {
		t.Fatalf("锁定库 creds enroll-totp 自动解锁失败: code=%d output=%q", code, out)
	}
	assertPromptOrder(t, "enroll-totp", out, unlockPrompt, "Enter RFC 4648 Base32 TOTP secret seed:")
	waitAutoUnlockPath(t, fx.vaSockPath, true, 5*time.Second)

	// 3. creds rotate against locked vault: unlock prompt FIRST, then new secret prompt.
	lockAutoUnlockVault(t, fx)
	out, code = runScriptedPTY(t, fx.python3Bin, fx.env, [][2]string{
		{unlockPrompt, fx.masterPass + "\n"},
		{"Enter new secret value:", "MutSecret!V2\n"},
	}, []string{fx.binPath, "creds", "rotate", "offline/mut_pw_v1", "--new-ref", "offline/mut_pw_v2"})
	if code != 0 {
		t.Fatalf("锁定库 creds rotate 自动解锁失败: code=%d output=%q", code, out)
	}
	assertPromptOrder(t, "rotate", out, unlockPrompt, "Enter new secret value:")
	waitAutoUnlockPath(t, fx.vaSockPath, true, 5*time.Second)

	// 4. creds delete against locked vault (detach identity first without --delete-unused-secrets).
	stdout, stderr, code := runAutoUnlockNoTTY(t, fx, nil, "hosts", "identity", "delete", "id-mut")
	if code != 0 {
		t.Fatalf("hosts identity delete id-mut 失败: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	lockAutoUnlockVault(t, fx)
	out, code = runScriptedPTY(t, fx.python3Bin, fx.env, [][2]string{
		{unlockPrompt, fx.masterPass + "\n"},
	}, []string{fx.binPath, "creds", "delete", "offline/mut_pw_v2"})
	if code != 0 {
		t.Fatalf("锁定库 creds delete 自动解锁失败: code=%d output=%q", code, out)
	}
	if !strings.Contains(out, unlockPrompt) {
		t.Fatalf("锁定库 creds delete 期望触发主口令解锁提示: output=%q", out)
	}
	waitAutoUnlockPath(t, fx.vaSockPath, true, 5*time.Second)
}

func assertDoctorLockedZeroPrompt(t *testing.T, fx *autoUnlockE2EFixture) {
	t.Helper()
	lockAutoUnlockVault(t, fx)

	ptyOut, _ := runScriptedPTY(t, fx.python3Bin, fx.env, nil, []string{
		fx.binPath, "doctor", "--check-vault", "--json",
	})
	if strings.Contains(ptyOut, "Enter master passphrase") || strings.Contains(ptyOut, "Master passphrase") {
		t.Fatalf("只读 doctor (PTY) 严禁弹出解锁提示: output=%q", ptyOut)
	}
	assertDoctorLockedJSON(t, "doctor --check-vault --json PTY", ptyOut)
	if _, err := os.Lstat(fx.vaSockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("只读 doctor 后严禁拉起解锁代理: lstat(%s)=%v", fx.vaSockPath, err)
	}

	stdout, stderr, _ := runAutoUnlockNoTTY(t, fx, nil, "doctor", "--check-vault", "--json")
	if stderr != "" {
		t.Fatalf("doctor --check-vault --json stderr 必须为空，实际=%q", stderr)
	}
	assertDoctorLockedJSON(t, "doctor --check-vault --json no-PTY", stdout)
}

func assertVaultLockedHumanHint(t *testing.T, label, text string) {
	t.Helper()
	for _, want := range []string{"secret vault is locked", "xops creds unlock", "rewrap --mode key_file"} {
		if !strings.Contains(text, want) {
			t.Fatalf("%s 缺少 %q: got=%q", label, want, text)
		}
	}
}

func assertVaultLockedJSONOutput(t *testing.T, label, raw string) {
	t.Helper()
	if strings.Contains(raw, "rewrap --mode key_file") || strings.Contains(raw, "Hint:") {
		t.Fatalf("%s 不得污染人类提示文案: raw=%q", label, raw)
	}
	var parsed struct {
		OK        bool   `json:"ok"`
		ErrorCode string `json:"error_code"`
	}
	if err := jsonv2.Unmarshal([]byte(strings.TrimSpace(raw)), &parsed); err != nil {
		t.Fatalf("%s 输出非合法 JSON: err=%v raw=%q", label, err, raw)
	}
	if parsed.OK || parsed.ErrorCode != "vault_locked" {
		t.Fatalf("%s JSON 字段失配: ok=%v error_code=%q raw=%q", label, parsed.OK, parsed.ErrorCode, raw)
	}
}

func assertDoctorLockedJSON(t *testing.T, label, raw string) {
	t.Helper()
	var doc struct {
		Vault *struct {
			StoreStatuses map[string]struct {
				State string `json:"state"`
			} `json:"store_statuses"`
		} `json:"vault"`
	}
	if err := jsonv2.Unmarshal([]byte(strings.TrimSpace(raw)), &doc); err != nil {
		t.Fatalf("%s JSON 解析失败: err=%v raw=%q", label, err, raw)
	}
	if doc.Vault == nil {
		t.Fatalf("%s 缺少 vault 字段: raw=%q", label, raw)
	}
	st, ok := doc.Vault.StoreStatuses["offline"]
	if !ok || st.State != "locked" {
		t.Fatalf("%s 期望 offline=locked，实际 ok=%v state=%q raw=%q", label, ok, st.State, raw)
	}
}

func assertPromptOrder(t *testing.T, label, output, firstPrompt, secondPrompt string) {
	t.Helper()
	i1 := strings.Index(output, firstPrompt)
	i2 := strings.Index(output, secondPrompt)
	if i1 < 0 || i2 < 0 || i1 >= i2 {
		t.Fatalf("%s 提示顺序异常 (first=%d second=%d): output=%q", label, i1, i2, output)
	}
}

func lockAutoUnlockVault(t *testing.T, fx *autoUnlockE2EFixture) {
	t.Helper()
	stdout, stderr, code := runAutoUnlockNoTTY(t, fx, nil, "creds", "lock", "--store", "offline", "--json")
	if code != 0 {
		t.Fatalf("creds lock 失败: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	waitAutoUnlockPath(t, fx.vaSockPath, false, 5*time.Second)
	assertAutoUnlockVaultState(t, fx, "locked")
}

func assertAutoUnlockVaultState(t *testing.T, fx *autoUnlockE2EFixture, wantState string) {
	t.Helper()
	stdout, stderr, code := runAutoUnlockNoTTY(t, fx, nil, "creds", "status", "--store", "offline", "--json")
	if code != 0 {
		t.Fatalf("creds status 失败: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var parsed struct {
		State string `json:"state"`
	}
	if err := jsonv2.Unmarshal([]byte(stdout), &parsed); err != nil || parsed.State != wantState {
		t.Fatalf("creds status 失配: err=%v state=%q want=%q raw=%q", err, parsed.State, wantState, stdout)
	}
}

func runAutoUnlockNoTTY(t *testing.T, fx *autoUnlockE2EFixture, stdin *strings.Reader, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var err error
	if stdin == nil {
		stdout, stderr, code, err = runCompiledXopsNoTTY(ctx, fx.binPath, fx.env, nil, args...)
	} else {
		stdout, stderr, code, err = runCompiledXopsNoTTY(ctx, fx.binPath, fx.env, stdin, args...)
	}
	if err != nil {
		t.Fatalf("执行 xops %v 异常: %v (stdout=%q stderr=%q)", args, err, stdout, stderr)
	}
	return stdout, stderr, code
}

func waitAutoUnlockPath(t *testing.T, path string, wantExist bool, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		_, err := os.Lstat(path)
		if (wantExist && err == nil) || (!wantExist && errors.Is(err, os.ErrNotExist)) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待路径 %s (wantExist=%v) 超时: lastErr=%v", path, wantExist, err)
		}
		<-ticker.C
	}
}

func assertAutoUnlockCleanupClean(t *testing.T, fx *autoUnlockE2EFixture) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Lstat(fx.vaSockPath); errors.Is(err, os.ErrNotExist) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := os.Lstat(fx.vaSockPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("清理后仍残留解锁代理套接字: %s (err=%v)", fx.vaSockPath, err)
	}
	if entries, err := os.ReadDir(fx.runDirPath); err == nil {
		for _, ent := range entries {
			if name := ent.Name(); strings.HasSuffix(name, ".lock") || strings.HasSuffix(name, ".sock") {
				t.Errorf("清理后仍残留锁或套接字文件: %s", filepath.Join(fx.runDirPath, name))
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("ReadDir(%s): %v", fx.runDirPath, err)
	}
	assertNoStrayVaultAgentProcess(t, fx.binPath)
}

func assertNoStrayVaultAgentProcess(t *testing.T, binPath string) {
	t.Helper()
	psBin := lookupBinary("ps", "/bin/ps", "/usr/bin/ps")
	if psBin == "" {
		return
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		stray := findStrayVaultAgentLines(psBin, binPath)
		if len(stray) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("清理后仍检测到残留 vault-agent-handshake 进程: %v", stray)
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func findStrayVaultAgentLines(psBin, binPath string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, psBin, "-ax", "-o", "args=")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil
	}
	var matches []string
	for line := range strings.SplitSeq(out.String(), "\n") {
		if trimmed := strings.TrimSpace(line); strings.Contains(trimmed, binPath) && strings.Contains(trimmed, "vault-agent-handshake") {
			matches = append(matches, trimmed)
		}
	}
	return matches
}
