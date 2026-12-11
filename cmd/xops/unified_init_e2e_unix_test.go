//go:build unix && e2e

package main_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/host/vault/offline"
)

func TestUnifiedInitE2E_OriginalUserJourneyPTY(t *testing.T) {
	defer goleak.VerifyNone(t)
	python3Bin := lookupBinary("python3", "/usr/bin/python3")
	if python3Bin == "" {
		t.Skip("本机缺少 python3，跳过真实编译二进制 Phase 3 PTY E2E 测试")
	}

	binPath := buildCompiledXops(t, "")
	srv := startFullE2ESSHServer(t)
	defer srv.Close()

	const sshPass = "UnifiedInit!SSHPass#2026"
	srv.setTestHandlers(func(cmd string) string {
		if rest, ok := strings.CutPrefix(cmd, "echo "); ok {
			return rest + "\n"
		}
		return "exec:" + cmd + "\n"
	}, sshPass)

	t.Run("branch_a_passphrase_full_journey", func(t *testing.T) {
		runUnifiedInitBranchAPassphrase(t, binPath, python3Bin, srv, sshPass)
	})
	t.Run("branch_b_key_file_headless_journey", func(t *testing.T) {
		runUnifiedInitBranchBKeyFile(t, binPath, python3Bin, srv, sshPass)
	})
	t.Run("branch_c_cancel_mid_prompt_rollback", func(t *testing.T) {
		runUnifiedInitBranchCCancelRollback(t, binPath, python3Bin)
	})
}

func runUnifiedInitBranchAPassphrase(
	t *testing.T,
	binPath, python3Bin string,
	srv *fullE2ESSHServer,
	sshPass string,
) {
	t.Helper()
	const masterPass = "UnifiedInit!Master#2026"
	iso := newBlankShortIsolatedEnv(t)
	env := mergeEnv(iso.env, map[string]string{
		"NO_COLOR":                 "1",
		"DBUS_SESSION_BUS_ADDRESS": "",
	})
	xopsNative := filepath.FromSlash(iso.xopsHome.String())
	vaSockPath := filepath.Join(xopsNative, "run", "va.sock")

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, _, _, _ = runCompiledXopsNoTTY(ctx, binPath, env, nil, "creds", "lock", "--store", "offline")
		waitUnifiedInitPath(t, vaSockPath, false, 5*time.Second)
		assertNoStrayVaultAgentProcess(t, binPath)
	})

	assertBranchABlankSSHBlockedAndInitPassphrase(t, binPath, python3Bin, env, masterPass, vaSockPath)
	assertBranchARememberAndLockAutoUnlockJourney(t, binPath, python3Bin, env, srv, masterPass, sshPass, vaSockPath)
}

func assertBranchABlankSSHBlockedAndInitPassphrase(
	t *testing.T,
	binPath, python3Bin string,
	env []string,
	masterPass, vaSockPath string,
) {
	t.Helper()
	stdout, stderr, code, err := runCompiledXopsNoTTY(context.Background(), binPath, env, strings.NewReader(""), "ssh", "user@127.0.0.1")
	if err != nil || code != 1 || !strings.Contains(stderr, "xops init") {
		t.Fatalf("空白 XOPS_HOME ssh 必须硬拦截并提示 xops init: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	initOut, initCode := runScriptedPTY(t, python3Bin, env, [][2]string{
		{"Select unlock mode [1=passphrase, 2=key_file]:", "1\n"},
		{"Master passphrase:", masterPass + "\n"},
		{"Confirm master passphrase:", masterPass + "\n"},
	}, []string{binPath, "init"})
	if initCode != 0 {
		t.Fatalf("PTY xops init (passphrase) 失败: code=%d output=%q", initCode, initOut)
	}
	for _, want := range []string{
		"OS keychain is unavailable",
		"[1] passphrase",
		"[2] key_file",
		"SECURITY RISK",
		"Offline vault initialized (unlock mode: passphrase)",
		"Vault session unlocked",
	} {
		if !strings.Contains(initOut, want) {
			t.Fatalf("PTY xops init 输出缺少 %q: output=%q", want, initOut)
		}
	}
	if strings.Contains(initOut, "xops creds init") {
		t.Fatalf("一步初始化后不得再提示运行 xops creds init: output=%q", initOut)
	}
	waitUnifiedInitPath(t, vaSockPath, true, 5*time.Second)
	assertUnifiedInitVaultState(t, binPath, env, "unlocked")
}

func assertBranchARememberAndLockAutoUnlockJourney(
	t *testing.T,
	binPath, python3Bin string,
	env []string,
	srv *fullE2ESSHServer,
	masterPass, sshPass, vaSockPath string,
) {
	t.Helper()
	port := srv.portString(t)
	dialsBefore := srv.dialCount.Load()
	remOut, remCode := runScriptedPTY(t, python3Bin, env, [][2]string{
		{"Response:", sshPass + "\n"},
	}, []string{
		binPath, "exec",
		"--remember", "--alias", "saved-pass",
		"-p", port, "-l", "ops",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "PubkeyAuthentication=no",
		"-o", "PreferredAuthentications=password",
		"127.0.0.1", "--", "echo", "first-saved",
	})
	if remCode != 0 || !strings.Contains(remOut, "first-saved") {
		t.Fatalf("首次 --remember exec 失败: code=%d output=%q", remCode, remOut)
	}
	if strings.Contains(remOut, "master passphrase") || strings.Contains(remOut, "Master passphrase") {
		t.Fatalf("init 后代理已解锁，首次保存密码不应重复问主口令: output=%q", remOut)
	}

	stdout, stderr, code, err := runCompiledXopsNoTTY(context.Background(), binPath, env, strings.NewReader(""),
		"exec", "saved-pass", "--", "echo", "cached-second",
	)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "cached-second" {
		t.Fatalf("第二次无 PTY 复用代理 exec 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	lockUnifiedInitVault(t, binPath, env, vaSockPath)
	unlockExecOut, unlockExecCode := runScriptedPTY(t, python3Bin, env, [][2]string{
		{"Enter master passphrase for vault offline:", masterPass + "\n"},
	}, []string{binPath, "exec", "saved-pass", "--", "echo", "auto-unlocked"})
	if unlockExecCode != 0 || !strings.Contains(unlockExecOut, "auto-unlocked") {
		t.Fatalf("lock 后 PTY exec 自动解锁失败: code=%d output=%q", unlockExecCode, unlockExecOut)
	}
	waitUnifiedInitPath(t, vaSockPath, true, 5*time.Second)
	assertUnifiedInitVaultState(t, binPath, env, "unlocked")

	lockUnifiedInitVault(t, binPath, env, vaSockPath)
	cuOut, cuCode := runScriptedPTY(t, python3Bin, env, [][2]string{
		{"Master passphrase:", masterPass + "\n"},
	}, []string{binPath, "creds", "unlock"})
	if cuCode != 0 || !strings.Contains(cuOut, "Vault unlocked") {
		t.Fatalf("PTY creds unlock 失败: code=%d output=%q", cuCode, cuOut)
	}
	waitUnifiedInitPath(t, vaSockPath, true, 5*time.Second)

	stdout, stderr, code, err = runCompiledXopsNoTTY(context.Background(), binPath, env, strings.NewReader(""),
		"exec", "saved-pass", "--", "echo", "after-creds-unlock",
	)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "after-creds-unlock" {
		t.Fatalf("creds unlock 后无 PTY exec 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	if got := srv.dialCount.Load() - dialsBefore; got != 4 {
		t.Fatalf("Branch A 期望回环 SSH 拨号 4 次，实际=%d", got)
	}
}

func runUnifiedInitBranchBKeyFile(
	t *testing.T,
	binPath, python3Bin string,
	srv *fullE2ESSHServer,
	sshPass string,
) {
	t.Helper()
	iso := newBlankShortIsolatedEnv(t)
	env := mergeEnv(iso.env, map[string]string{
		"NO_COLOR":                 "1",
		"DBUS_SESSION_BUS_ADDRESS": "",
	})
	xopsNative := filepath.FromSlash(iso.xopsHome.String())
	keyPath := filepath.Join(xopsNative, "vault.key")
	metaPath := filepath.Join(xopsNative, "vault", "vault.meta.json")
	cfgPath := filepath.Join(xopsNative, "config.yaml")

	initOut, initCode := runScriptedPTY(t, python3Bin, env, [][2]string{
		{"Select unlock mode [1=passphrase, 2=key_file]:", "2\n"},
	}, []string{binPath, "init"})
	if initCode != 0 {
		t.Fatalf("PTY xops init (key_file) 失败: code=%d output=%q", initCode, initOut)
	}
	for _, want := range []string{"[1] passphrase", "[2] key_file", "SECURITY RISK", "unlock mode: key_file", "Key file created"} {
		if !strings.Contains(initOut, want) {
			t.Fatalf("PTY key_file init 缺少 %q: output=%q", want, initOut)
		}
	}
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0o600 || info.Size() != offline.KeyFileBytes {
		t.Fatalf("vault.key 元信息失配: err=%v mode=%o size=%d", err, info.Mode().Perm(), info.Size())
	}
	if _, err := os.Stat(metaPath); err != nil {
		t.Fatalf("vault.meta.json 缺失: %v", err)
	}
	cfgBytes, err := os.ReadFile(cfgPath)
	if err != nil || !strings.Contains(string(cfgBytes), "unlock: key_file") {
		t.Fatalf("config.yaml 未记录 unlock: key_file: err=%v raw=%q", err, string(cfgBytes))
	}

	port := srv.portString(t)
	remOut, remCode := runScriptedPTY(t, python3Bin, env, [][2]string{
		{"Response:", sshPass + "\n"},
	}, []string{
		binPath, "exec",
		"--remember", "--alias", "saved-kf",
		"-p", port, "-l", "ops",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "PubkeyAuthentication=no",
		"-o", "PreferredAuthentications=password",
		"127.0.0.1", "--", "echo", "kf-first",
	})
	if remCode != 0 || !strings.Contains(remOut, "kf-first") {
		t.Fatalf("key_file 首次 --remember exec 失败: code=%d output=%q", remCode, remOut)
	}

	stdout, stderr, code, err := runCompiledXopsNoTTY(context.Background(), binPath, env, strings.NewReader(""),
		"exec", "saved-kf", "--", "echo", "kf-headless",
	)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "kf-headless" {
		t.Fatalf("key_file 后续无头无 PTY exec 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertOptionalRunDirClean(t, iso.xopsHome.String())
}

func runUnifiedInitBranchCCancelRollback(t *testing.T, binPath, python3Bin string) {
	t.Helper()
	cases := []struct {
		name  string
		steps [][2]string
	}{
		{
			name: "ctrl_c_during_mode_selection",
			steps: [][2]string{
				{"Select unlock mode [1=passphrase, 2=key_file]:", "\x03"},
			},
		},
		{
			name: "eof_during_mode_selection",
			steps: [][2]string{
				{"Select unlock mode [1=passphrase, 2=key_file]:", "\x04"},
			},
		},
		{
			name: "ctrl_c_during_passphrase_confirm",
			steps: [][2]string{
				{"Select unlock mode [1=passphrase, 2=key_file]:", "1\n"},
				{"Master passphrase:", "CancelMid!2026\n"},
				{"Confirm master passphrase:", "\x03"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			iso := newBlankShortIsolatedEnv(t)
			env := mergeEnv(iso.env, map[string]string{
				"NO_COLOR":                 "1",
				"DBUS_SESSION_BUS_ADDRESS": "",
			})
			out, code := runScriptedPTY(t, python3Bin, env, tc.steps, []string{binPath, "init"})
			if code == 0 {
				t.Fatalf("%s 取消后不应返回 0: output=%q", tc.name, out)
			}
			xopsNative := filepath.FromSlash(iso.xopsHome.String())
			assertFilesAbsent(t, tc.name,
				filepath.Join(xopsNative, "config.yaml"),
				filepath.Join(xopsNative, "vault", "vault.meta.json"),
				filepath.Join(xopsNative, "vault.key"),
			)
		})
	}
}

func lockUnifiedInitVault(t *testing.T, binPath string, env []string, vaSockPath string) {
	t.Helper()
	stdout, stderr, code, err := runCompiledXopsNoTTY(context.Background(), binPath, env, nil, "creds", "lock", "--store", "offline", "--json")
	if err != nil || code != 0 {
		t.Fatalf("creds lock 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	waitUnifiedInitPath(t, vaSockPath, false, 5*time.Second)
	assertUnifiedInitVaultState(t, binPath, env, "locked")
}

func assertUnifiedInitVaultState(t *testing.T, binPath string, env []string, wantState string) {
	t.Helper()
	stdout, stderr, code, err := runCompiledXopsNoTTY(context.Background(), binPath, env, nil, "creds", "status", "--store", "offline", "--json")
	if err != nil || code != 0 {
		t.Fatalf("creds status 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	var parsed struct {
		State string `json:"state"`
	}
	if uErr := jsonv2.Unmarshal([]byte(stdout), &parsed); uErr != nil || parsed.State != wantState {
		t.Fatalf("creds status 失配: err=%v state=%q want=%q raw=%q", uErr, parsed.State, wantState, stdout)
	}
}

func waitUnifiedInitPath(t *testing.T, path string, wantExist bool, timeout time.Duration) {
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
