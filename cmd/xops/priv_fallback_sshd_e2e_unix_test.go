//go:build unix

package main_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"
)

// TestParity_SSHDSudoLoginFallbackAndAutoPrompt 验证真实 sshd + 真实编译 xops 二进制 + 真实 PTY + fake sudo：
//  1. 节点仅配置登录密码（无 privilege_password_ref）：`exec --sudo`、`ssh --sudo`、`scp --sudo` 均无需 --password-ref/--prompt-password，自动复用登录密码静默提权；
//  2. 公钥节点（无登录密码、无 privilege_password_ref）：交互 PTY 下 `ssh --sudo` 与 `exec --sudo` 自动弹出交互式密码提示并提权成功；非 TTY 下严格 fail-closed 退出；
//  3. 登录密码与 sudo 密码不同的节点：交互 PTY 下自动尝试登录密码被拒后降级询问 sudo 密码并成功；
//  4. 策略级 `ssh -o RequestTTY=yes`、提权单命令 `exec -t --sudo` Raw-TTY 交互、`ssh -n -t --sudo` 远端立即 EOF 且零抢占 PTY stdin 及 `exec --json -t --sudo` 明确拒绝（ExitUsage=2 + 合法 JSON 错误）；
//  5. `stdin=PTY, stdout=pipe` 下 `Terminal.WrapCancelableStdin` 远端退出零挂死收敛；
//  6. 写端全程保持打开的 OS 管道 stdin（模拟 `sleep 60 | xops ...`）在普通 exec、提权 exec 与 headless `-tt` 提权 ssh 下均零挂死收敛；
//  7. `not in the sudoers` 策略/权限硬拒绝在交互 PTY 下 0 密码重弹窗立即失败关闭。
func TestParity_SSHDSudoLoginFallbackAndAutoPrompt(t *testing.T) {
	defer goleak.VerifyNone(t)
	tools := requireRealOpenSSHTools(t)
	sb := startParitySSHDSandbox(t, tools)
	installFakeSudo(t, sb.fakeBinDir, paritySudoPass)
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-privfb'")

	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	keyPath := seedParityKeyFileVault(t, iso, "vault_priv", "off_priv", "priv.key", map[string]string{
		"login_same": paritySudoPass,
		"login_diff": "DifferentLoginPass!999",
	})
	writeParityPrivFallbackConfig(t, iso, sb, knownHosts, keyPath)

	// 1. 节点带登录密码（无 privilege_password_ref）：exec --sudo / ssh --sudo / scp --sudo 全部 0 弹窗自动复用登录密码成功。
	assertParityLoginFallbackSudo(t, tools, sb, iso, binPath)
	// 2-3. 公钥节点自动交互询问、无控制终端/BatchMode 严格 fail-closed、以及登录密码与 sudo 密码不同时交互降级询问。
	assertParityAutoPromptAndDiffFallback(t, tools, iso, binPath)
	// 4. 策略级 RequestTTY=yes 与提权单命令 Raw-TTY 双向交互。
	assertParityPolicyRequestTTYAndPrivRawCommand(t, tools, iso, binPath)
	// 5. stdin=PTY、stdout=pipe 下 WrapCancelableStdin 零挂死退出。
	assertParityPTYStdinPipedStdoutNoHang(t, tools, iso, binPath)
	// 6. 写端全程保持打开的 OS 管道 stdin（sleep 60 | xops ...）零挂死退出。
	assertParityOpenPipeStdinNoHang(t, iso, binPath)
	// 7. sudo 策略/权限硬拒绝（not in the sudoers）在交互 PTY 下 0 密码重弹窗直接失败关闭。
	assertParitySudoPolicyDeniedFailClosed(t, tools, sb, iso, binPath)
	assertNoRemainingLocks(t, iso.xopsHome)
}

func assertParityLoginFallbackSudo(t *testing.T, tools realOpenSSHTools, sb *paritySSHDSandbox, iso isolatedTestEnv, binPath string) {
	t.Helper()
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil,
		"exec", "--sudo", "node-login", "--", `printf 'FB_EXEC=%s' "$XOPS_FAKE_SUDO_USER"`,
	)
	if err != nil || code != 0 || stdout != "FB_EXEC=root" {
		t.Fatalf("exec --sudo 自动复用登录密码失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	outSSH, codeSSH := runScriptedPTY(t, tools.python3Bin, iso.env, [][2]string{
		{"XOPS_PRIV_READY>", "echo FB_SSH=$XOPS_FAKE_SUDO_USER; exit\n"},
	}, []string{
		binPath, "ssh", "--sudo", "node-login",
	})
	if codeSSH != 0 || !strings.Contains(outSSH, "FB_SSH=root") {
		t.Fatalf("ssh --sudo 自动复用登录密码失败: code=%d out=%q", codeSSH, outSSH)
	}
	t.Run("SCP_SudoLoginFallback", func(t *testing.T) {
		sftpServer := lookupHostSFTPServer()
		if sftpServer == "" {
			t.Skip("host sftp-server binary unavailable")
		}
		upLocal := filepath.Join(t.TempDir(), "fb_scp.txt")
		if wErr := os.WriteFile(upLocal, []byte("fb-scp-body"), 0o600); wErr != nil {
			t.Fatalf("WriteFile: %v", wErr)
		}
		remoteFile := filepath.Join(sb.workDir, "fb_scp_remote.txt")
		outSCP, errSCP, codeSCP, runErr := runCompiledXops(binPath, iso.env, nil,
			"scp", "--no-progress", "--sudo", "--sftp-server", sftpServer, upLocal, "node-login:"+remoteFile,
		)
		if runErr != nil || codeSCP != 0 {
			t.Fatalf("scp --sudo 自动复用登录密码失败: code=%d err=%v stdout=%q stderr=%q", codeSCP, runErr, outSCP, errSCP)
		}
		if got, rErr := os.ReadFile(remoteFile); rErr != nil || string(got) != "fb-scp-body" {
			t.Fatalf("scp --sudo 远端文件内容失配: got=%q err=%v", string(got), rErr)
		}
	})
}

func assertParityAutoPromptAndDiffFallback(t *testing.T, tools realOpenSSHTools, iso isolatedTestEnv, binPath string) {
	t.Helper()
	outAutoExec, codeAutoExec := runScriptedPTY(t, tools.python3Bin, iso.env, [][2]string{
		{"Enter sudo password", paritySudoPass + "\n"},
	}, []string{
		binPath, "exec", "--sudo", "node-keyonly", "--", `printf 'AUTO_PROMPT_EXEC=%s\n' "$XOPS_FAKE_SUDO_USER"`,
	})
	if codeAutoExec != 0 || !strings.Contains(outAutoExec, "AUTO_PROMPT_EXEC=root") {
		t.Fatalf("exec --sudo 无密码自动交互询问失败: code=%d out=%q", codeAutoExec, outAutoExec)
	}
	outAutoSSH, codeAutoSSH := runScriptedPTY(t, tools.python3Bin, iso.env, [][2]string{
		{"Enter sudo password", paritySudoPass + "\n"},
		{"XOPS_PRIV_READY>", "echo AUTO_PROMPT_SSH=$XOPS_FAKE_SUDO_USER; exit\n"},
	}, []string{
		binPath, "ssh", "--sudo", "node-keyonly",
	})
	if codeAutoSSH != 0 || !strings.Contains(outAutoSSH, "AUTO_PROMPT_SSH=root") {
		t.Fatalf("ssh --sudo 无密码自动交互询问失败: code=%d out=%q", codeAutoSSH, outAutoSSH)
	}

	niCtx, niCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer niCancel()
	_, stderrNI, codeNI, errNI := runCompiledXopsNoTTY(niCtx, binPath, iso.env, nil,
		"exec", "--sudo", "node-keyonly", "--", "id",
	)
	assertPrivNoPromptFailClosed(t, "无控制终端无密码 exec --sudo", codeNI, errNI, stderrNI)
	_, stderrBM, codeBM, errBM := runCompiledXops(binPath, iso.env, nil,
		"exec", "-o", "BatchMode=yes", "--sudo", "node-keyonly", "--", "id",
	)
	assertPrivNoPromptFailClosed(t, "BatchMode=yes 无密码 exec --sudo", codeBM, errBM, stderrBM)

	outDiff, codeDiff := runScriptedPTY(t, tools.python3Bin, iso.env, [][2]string{
		{"Enter sudo password", paritySudoPass + "\n"},
	}, []string{
		binPath, "exec", "--sudo", "node-login-diff", "--", `printf 'DIFF_FALLBACK=%s\n' "$XOPS_FAKE_SUDO_USER"`,
	})
	if codeDiff != 0 || !strings.Contains(outDiff, "DIFF_FALLBACK=root") {
		t.Fatalf("登录密码与 sudo 密码不同时交互降级询问失败: code=%d out=%q", codeDiff, outDiff)
	}
}

func assertPrivNoPromptFailClosed(t *testing.T, label string, code int, err error, stderr string) {
	t.Helper()
	if err != nil || code == 0 {
		t.Fatalf("%s 必须 fail-closed 非零退出: code=%d err=%v stderr=%q", label, code, err, stderr)
	}
	if !strings.Contains(stderr, "remote privilege escalation requires a password") {
		t.Fatalf("%s 期望包含缺密错误，实际 stderr=%q", label, stderr)
	}
	if strings.Contains(strings.ToLower(stderr), "enter sudo password") {
		t.Fatalf("%s 严禁输出交互密码提示，实际 stderr=%q", label, stderr)
	}
}

func assertParityPolicyRequestTTYAndPrivRawCommand(t *testing.T, tools realOpenSSHTools, iso isolatedTestEnv, binPath string) {
	t.Helper()
	// a) 策略级 ssh -o RequestTTY=yes <host> <interactive_cmd> 必须保留 rt.Stdin 并启用完整 Raw-TTY 键盘输入。
	reqTTYCmd := `if [ -t 0 ]; then printf 'REQTTY_PROMPT>'; IFS= read -r line; printf 'REQTTY_GOT=%s\n' "$line"; else echo REQTTY_NO_TTY; exit 9; fi`
	outReqTTY, codeReqTTY := runScriptedPTY(t, tools.python3Bin, iso.env, [][2]string{
		{"REQTTY_PROMPT>", "policy-tty-input\n"},
	}, []string{
		binPath, "ssh", "-o", "RequestTTY=yes", "node-keyonly", reqTTYCmd,
	})
	if codeReqTTY != 0 || !strings.Contains(outReqTTY, "REQTTY_GOT=policy-tty-input") {
		t.Fatalf("ssh -o RequestTTY=yes Raw-TTY 交互命令失败: code=%d out=%q", codeReqTTY, outReqTTY)
	}

	// b) 提权单命令 exec -t --sudo <host> -- <interactive_cmd> 经 PrivilegeStreamModeCommand + RelayPreparedStream 完成双向交互且零挂死。
	privRawCmd := `if [ -t 0 ]; then printf 'PRIV_RAW_PROMPT>'; IFS= read -r line; printf 'PRIV_RAW_GOT=%s:%s\n' "$XOPS_FAKE_SUDO_USER" "$line"; else echo PRIV_RAW_NO_TTY; exit 9; fi`
	outPrivRaw, codePrivRaw := runScriptedPTY(t, tools.python3Bin, iso.env, [][2]string{
		{"PRIV_RAW_PROMPT>", "priv-raw-input\n"},
	}, []string{
		binPath, "exec", "-t", "--sudo", "node-login", "--", privRawCmd,
	})
	if codePrivRaw != 0 || !strings.Contains(outPrivRaw, "PRIV_RAW_GOT=root:priv-raw-input") {
		t.Fatalf("exec -t --sudo Raw-TTY 单命令交互失败: code=%d out=%q", codePrivRaw, outPrivRaw)
	}

	// c) 真实交互 PTY（预排队输入且主端保持打开）下 ssh -n -t --sudo <host> <cmd> 必须向远端呈现立即 EOF、
	// 不分配远端 PTY（! -t 0）且绝不消费本机 PTY 缓冲中的预排队字节。
	nFlagCmd := `if [ -t 0 ]; then printf 'N_STOLE_TTY\n'; exit 8; fi; if IFS= read -r line; then printf 'STOLE=%s\n' "$line"; exit 9; else printf 'N_EOF_OK:%s\n' "$XOPS_FAKE_SUDO_USER"; fi`
	nFlagRes := runPTYPrequeuedInput(t, tools.python3Bin, iso.env, "SHOULD_NOT_BE_READ\n", []string{
		binPath, "ssh", "-n", "-t", "--sudo", "node-login", nFlagCmd,
	})
	if nFlagRes.TimedOut || nFlagRes.Code != 0 ||
		!strings.Contains(nFlagRes.Output, "N_EOF_OK:root") ||
		strings.Contains(nFlagRes.Output, "STOLE=") ||
		strings.Contains(nFlagRes.Output, "N_STOLE_TTY") ||
		!strings.Contains(nFlagRes.RemainingInput, "SHOULD_NOT_BE_READ") {
		t.Fatalf("ssh -n -t --sudo 必须交付远端立即 EOF 且绝不抢占本机 PTY stdin: timedOut=%v code=%d out=%q remaining=%q",
			nFlagRes.TimedOut, nFlagRes.Code, nFlagRes.Output, nFlagRes.RemainingInput)
	}

	// d) exec --json -t --sudo 必须在入口期以 ExitUsage(2) 与合法 JSON 错误信封拒绝，防止 Raw-TTY 污染 JSON stdout。
	outJSONTTY, errJSONTTY, codeJSONTTY, runJSONErr := runCompiledXops(binPath, iso.env, nil,
		"exec", "--json", "-t", "--sudo", "node-login", "--", "id",
	)
	var errEnv struct {
		OK        bool   `json:"ok"`
		ErrorCode string `json:"error_code"`
		Error     string `json:"error"`
	}
	if runJSONErr != nil || codeJSONTTY != 2 || errJSONTTY != "" ||
		jsonv2.Unmarshal([]byte(outJSONTTY), &errEnv) != nil || errEnv.OK || errEnv.ErrorCode != "usage_error" {
		t.Fatalf("exec --json -t --sudo 期望 ExitUsage(2) 且输出合法 JSON usage_error: code=%d err=%v stdout=%q stderr=%q env=%+v",
			codeJSONTTY, runJSONErr, outJSONTTY, errJSONTTY, errEnv)
	}
}

func assertParityPTYStdinPipedStdoutNoHang(t *testing.T, tools realOpenSSHTools, iso isolatedTestEnv, binPath string) {
	t.Helper()
	// c) stdin=真实 PTY（主端全程保持打开不写 EOF）且 stdout=管道：WrapCancelableStdin 在非 TTY stdout 下仍精准唤醒并秒退。
	cases := []struct {
		name string
		argv []string
	}{
		{"priv_exec_id", []string{binPath, "exec", "--sudo", "node-login", "--", "id"}},
		{"plain_exec_id", []string{binPath, "exec", "node-keyonly", "--", "id"}},
	}
	for _, tc := range cases {
		res := runPTYStdinPipedStdout(t, tools.python3Bin, iso.env, tc.argv)
		if res.TimedOut || res.Code != 0 || !strings.Contains(res.Stdout, "uid=") {
			t.Fatalf("%s (stdin=PTY, stdout=pipe) 失败或挂死: timedOut=%v code=%d stdout=%q stderr=%q",
				tc.name, res.TimedOut, res.Code, res.Stdout, res.Stderr)
		}
	}
}

func assertParityOpenPipeStdinNoHang(t *testing.T, iso isolatedTestEnv, binPath string) {
	t.Helper()
	// 模拟 `sleep 60 | xops ...` 与 `(echo exit; sleep 60) | xops ssh -tt --sudo ...`：
	// 保持 OS 管道写端 pipeW 直至子进程完全退出后才关闭，验证非 TTY 管道 stdin 零挂死收敛。
	cases := []struct {
		name       string
		prewrite   string
		wantStdout string
		args       []string
	}{
		{
			name: "plain_exec_open_pipe",
			args: []string{"exec", "node-keyonly", "--", "true"},
		},
		{
			name: "priv_exec_open_pipe",
			args: []string{"exec", "--sudo", "node-login", "--", "true"},
		},
		{
			name:       "priv_ssh_tt_open_pipe",
			prewrite:   "echo OPEN_PIPE_SSH_OK; exit\n",
			wantStdout: "OPEN_PIPE_SSH_OK",
			args:       []string{"ssh", "-tt", "--sudo", "node-login"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertSingleOpenPipeStdinCase(t, iso, binPath, tc.name, tc.prewrite, tc.wantStdout, tc.args)
		})
	}
}

func assertSingleOpenPipeStdinCase(t *testing.T, iso isolatedTestEnv, binPath, name, prewrite, wantStdout string, args []string) {
	t.Helper()
	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() { _ = pipeR.Close() }()
	// 刻意保持写端 pipeW 打开直至子进程退出，模拟上游 `sleep 60` 持续占用管道。
	defer func() { _ = pipeW.Close() }()
	if prewrite != "" {
		if _, wErr := io.WriteString(pipeW, prewrite); wErr != nil {
			t.Fatalf("WriteString(pipeW): %v", wErr)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stdout, stderr, code, runErr := runCompiledXopsNoTTY(ctx, binPath, iso.env, pipeR, args...)
	if runErr != nil || code != 0 {
		t.Fatalf("%s 在写端未关闭的 OS 管道 stdin 下失败或超时挂死: code=%d err=%v ctxErr=%v stdout=%q stderr=%q",
			name, code, runErr, ctx.Err(), stdout, stderr)
	}
	if wantStdout != "" && !strings.Contains(stdout, wantStdout) {
		t.Fatalf("%s 输出缺失预期标记 %q: stdout=%q stderr=%q", name, wantStdout, stdout, stderr)
	}
}

func assertParitySudoPolicyDeniedFailClosed(t *testing.T, tools realOpenSSHTools, sb *paritySSHDSandbox, iso isolatedTestEnv, binPath string) {
	t.Helper()
	installFakeSudoPolicyDenied(t, sb.fakeBinDir)
	cases := []struct {
		name string
		argv []string
	}{
		{"stream_after_login_pass", []string{binPath, "exec", "--sudo", "node-login", "--", "id"}},
		{"raw_cmd_after_login_pass", []string{binPath, "exec", "-t", "--sudo", "node-login", "--", "id"}},
		{"immediate_deny_keyonly", []string{binPath, "exec", "--sudo", "--privilege-user", "denied", "node-keyonly", "--", "id"}},
	}
	for _, tc := range cases {
		out, code := runScriptedPTY(t, tools.python3Bin, iso.env, nil, tc.argv)
		lower := strings.ToLower(out)
		if code == 0 || code == 137 {
			t.Fatalf("%s 应立即非零失败关闭（不得成功或因等待密码提示被超时强杀）: code=%d out=%q", tc.name, code, out)
		}
		if strings.Contains(lower, "enter sudo password") {
			t.Fatalf("%s 命中 not in the sudoers 后绝不可弹出交互密码提示: code=%d out=%q", tc.name, code, out)
		}
		if !strings.Contains(out, "remote privilege escalation denied by policy or permissions") {
			t.Fatalf("%s 期望返回权限硬拒绝错误，实际: code=%d out=%q", tc.name, code, out)
		}
	}
}

type ptyStdinPipedResult struct {
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	Code     int    `json:"code"`
	TimedOut bool   `json:"timed_out"`
}

// runPTYStdinPipedStdout 将子进程 stdin 绑定至真实 PTY 从端（主端全程保持打开），
// 同时将 stdout/stderr 重定向至非 TTY 管道，用于验证 WrapCancelableStdin 在半 TTY 环境下不挂死。
func runPTYStdinPipedStdout(t *testing.T, python3Bin string, env, argv []string) ptyStdinPipedResult {
	t.Helper()
	if python3Bin == "" {
		t.Skip("本机缺少 python3，跳过真实 PTY 驱动测试")
	}
	script := `
import fcntl, json, os, pty, struct, subprocess, sys, termios

cmd = sys.argv[1:]
master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 120, 0, 0))

def preexec():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

proc = subprocess.Popen(
    cmd,
    stdin=slave,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    preexec_fn=preexec,
    close_fds=True,
)
os.close(slave)

timed_out = False
try:
    out, err = proc.communicate(timeout=15.0)
except subprocess.TimeoutExpired:
    timed_out = True
    proc.kill()
    out, err = proc.communicate(timeout=5.0)
finally:
    os.close(master)

payload = {
    "stdout": out.decode("utf-8", errors="replace"),
    "stderr": err.decode("utf-8", errors="replace"),
    "code": proc.returncode if proc.returncode >= 0 else 128 - proc.returncode,
    "timed_out": timed_out,
}
sys.stdout.write(json.dumps(payload))
sys.stdout.flush()
`
	pyArgs := append([]string{"-c", script}, argv...)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	out, errOut, code, runErr := runCmdWithEnv(ctx, env, nil, python3Bin, pyArgs...)
	if runErr != nil || code != 0 {
		t.Fatalf("python3 PTY-stdin/piped-stdout 驱动失败: code=%d err=%v stdout=%q stderr=%q", code, runErr, out, errOut)
	}
	var res ptyStdinPipedResult
	if uErr := jsonv2.Unmarshal([]byte(out), &res); uErr != nil {
		t.Fatalf("解码 PTY-stdin/piped-stdout 结果失败: err=%v raw=%q", uErr, out)
	}
	return res
}

// installFakeSudoPolicyDenied 写入模拟策略/权限硬拒绝（not in the sudoers）的 fake sudo：
// 当目标用户为 denied 时零提示直接拒绝；其余场景按真实 sudo 行为读入口令后再输出 sudoers 拒绝并退出 1。
func installFakeSudoPolicyDenied(t *testing.T, fakeBinDir string) {
	t.Helper()
	script := `#!/bin/sh
set -eu
READ_STDIN=0
PROMPT=""
TARGET_USER="root"
while [ "$#" -gt 0 ]; do
  case "$1" in
    -S) READ_STDIN=1; shift ;;
    -n) shift ;;
    -p) PROMPT="$2"; shift 2 ;;
    -u) TARGET_USER="$2"; shift 2 ;;
    --) shift; break ;;
    *) break ;;
  esac
done
if [ "$TARGET_USER" != "denied" ] && [ "$READ_STDIN" -eq 1 ]; then
  printf '%s' "$PROMPT" >&2
  IFS= read -r _ || exit 1
fi
printf 'ops is not in the sudoers file.  This incident will be reported.\n' >&2
exit 1
`
	sudoPath := filepath.Join(fakeBinDir, "sudo")
	if err := os.WriteFile(sudoPath, []byte(script), 0o700); err != nil {
		t.Fatalf("写入策略拒绝 fake sudo 失败: %v", err)
	}
}

func writeParityPrivFallbackConfig(t *testing.T, iso isolatedTestEnv, sb *paritySSHDSandbox, knownHosts, keyFilePath string) {
	t.Helper()
	cfg := fmt.Sprintf(`version: 2
vault:
  default_store: off_priv
  stores:
    off_priv:
      kind: offline_aead
      path: vault_priv
      unlock: key_file
      key_file: %q
policy:
  cli_default: direct_operator
options:
  strict_host_key_checking: "yes"
  user_known_hosts_files:
    state: set
    items:
      - %q
  identities_only: true
inventory:
  known_stores:
    - off_priv
  hosts:
    h-a:
      address: 127.0.0.1
      port: %s
  identities:
    id-keyonly:
      user: %s
      auth:
        kind: private_key
        key_paths:
          - %q
    id-login-same:
      user: %s
      auth:
        kind: composite
        methods:
          - kind: private_key
            key_paths:
              - %q
          - kind: password
            password_ref:
              store: off_priv
              item: login_same
    id-login-diff:
      user: %s
      auth:
        kind: composite
        methods:
          - kind: private_key
            key_paths:
              - %q
          - kind: password
            password_ref:
              store: off_priv
              item: login_diff
  nodes:
    node-keyonly:
      host: h-a
      identity: id-keyonly
    node-login:
      host: h-a
      identity: id-login-same
    node-login-diff:
      host: h-a
      identity: id-login-diff
`, filepath.ToSlash(keyFilePath), filepath.ToSlash(knownHosts), sb.port,
		sb.tools.username, filepath.ToSlash(sb.userKey),
		sb.tools.username, filepath.ToSlash(sb.userKey),
		sb.tools.username, filepath.ToSlash(sb.userKey),
	)
	writeXopsConfigYAML(t, iso, cfg)
}
