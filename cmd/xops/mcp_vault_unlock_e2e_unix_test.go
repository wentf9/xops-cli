//go:build unix && e2e

package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
)

func TestMCPVaultUnlock_UnixCompiledBinaryPTYAndStdioTTY(t *testing.T) {
	defer goleak.VerifyNone(t)

	python3Bin := lookupUnixBinary("python3", "/usr/bin/python3")
	if python3Bin == "" {
		t.Skip("本机缺少 python3，跳过真实 PTY MCP 启动解锁 E2E 测试")
	}
	binPath := buildVaultAgentTestBinary(t)

	t.Run("HTTPAutoPTYUnlockTokenRefAndLoopbackSSH", func(t *testing.T) {
		assertMCPHTTPAutoPTYUnlockE2E(t, binPath, python3Bin)
	})
	t.Run("HTTPAutoPTYWrongPassphraseFailsFastWithoutBinding", func(t *testing.T) {
		assertMCPHTTPPTYWrongPassFailsFast(t, binPath, python3Bin)
	})
	t.Run("StdioExplicitUnlockVaultViaControllingTTYAndPurePipe", func(t *testing.T) {
		assertMCPStdioControllingTTYUnlockE2E(t, binPath, python3Bin)
	})
}

func assertMCPHTTPAutoPTYUnlockE2E(t *testing.T, binPath, python3Bin string) {
	t.Helper()
	ctx := context.Background()
	iso := newVaultAgentIsolatedEnv(t, binPath)

	const (
		masterPass = "PTYAutoUnlock!Master#2026"
		mcpToken   = "PTYBearer!Token#7781"
		sshPass    = "PTYLoopSSH!Pass#3391"
	)
	srv := startMCPUnlockLoopbackSSH(t, "deploy", sshPass)
	defer srv.Close()

	vaultDir, _ := iso.xopsHome.JoinComponent("vault")
	seedPassphraseVault(t, ctx, vaultDir, "offline", masterPass, map[string]string{
		"mcp-tok": mcpToken,
		"ssh-pw":  sshPass,
	})
	writeMCPPassphraseSSHConfig(t, iso.homeDir, iso.xopsHome, srv, "5m")

	listenAddr := reserveVaultAgentLoopbackAddr(t)
	baseURL := "http://" + listenAddr

	const pyScript = `
import fcntl, os, pty, select, signal, struct, subprocess, sys, termios, time

master_pass = sys.argv[1]
cmd = sys.argv[2:]

master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 120, 0, 0))

def preexec():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, preexec_fn=preexec, close_fds=True)
os.close(slave)

buf = bytearray()
sent = False
signaled_ready = False
deadline = time.monotonic() + 25.0

while True:
    rem = deadline - time.monotonic()
    if rem <= 0:
        proc.kill()
        break
    rlist = [master]
    if signaled_ready:
        rlist.append(sys.stdin.fileno())
    r, _, _ = select.select(rlist, [], [], min(0.05, rem))
    if master in r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf.extend(chunk)
        text = buf.decode("utf-8", errors="replace")
        if not sent and "Enter master passphrase for vault offline:" in text:
            os.write(master, (master_pass + "\n").encode("utf-8"))
            sent = True
        if sent and not signaled_ready and "xops-mcp: ready transport=http" in text:
            sys.stdout.write("READY\n")
            sys.stdout.flush()
            signaled_ready = True
    if signaled_ready and sys.stdin.fileno() in r:
        data = os.read(sys.stdin.fileno(), 64)
        if not data or b"STOP" in data:
            proc.send_signal(signal.SIGINT)
            break
    if proc.poll() is not None:
        break

# Drain remaining PTY output until exit.
end_deadline = time.monotonic() + 5.0
while time.monotonic() < end_deadline:
    r, _, _ = select.select([master], [], [], 0.05)
    if master in r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf.extend(chunk)
    elif proc.poll() is not None:
        break

os.close(master)
rc = proc.wait(timeout=5)
sys.stderr.buffer.write(buf)
sys.stderr.flush()
sys.exit(rc if rc >= 0 else 128 - rc)
`

	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, python3Bin, "-c", pyScript,
		masterPass, binPath, "mcp", "--transport", "http", "--listen", listenAddr, "--token-ref", "offline/mcp-tok",
	)
	cmd.Env = iso.env
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	var ptyOut bytes.Buffer
	cmd.Stderr = &ptyOut
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start PTY driver: %v", err)
	}

	var runErr error
	var verifyErr error
	_ = conc.RunWait(runCtx, func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			readyBuf := make([]byte, 64)
			nr, rErr := stdoutPipe.Read(readyBuf)
			if rErr != nil || !strings.Contains(string(readyBuf[:nr]), "READY") {
				_ = stdinPipe.Close()
				verifyErr = fmt.Errorf("PTY MCP 未输出 READY: n=%d out=%q err=%w", nr, string(readyBuf[:nr]), rErr)
				return nil
			}
			verifyErr = verifyMCPHTTPUnlockedAuthAndExec(baseURL, mcpToken, "n-loop", "echo pty-http-ok")
			_, _ = stdinPipe.Write([]byte("STOP\n"))
			_ = stdinPipe.Close()
			return nil
		}); err != nil {
			return err
		}
		runErr = cmd.Wait()
		return nil
	})
	if verifyErr != nil || runErr != nil {
		t.Fatalf("HTTP PTY 自动解锁 E2E 失败: verifyErr=%v runErr=%v ptyOut=%q", verifyErr, runErr, ptyOut.String())
	}
	outStr := ptyOut.String()
	if !strings.Contains(outStr, "Enter master passphrase for vault offline:") || !strings.Contains(outStr, "xops-mcp: unlocked vault store=offline") {
		t.Fatalf("PTY 输出缺少提示或解锁成功摘要: %q", outStr)
	}
	if strings.Contains(outStr, masterPass) {
		t.Fatalf("PTY 密码提示严禁回显明文主口令: %q", outStr)
	}
	assertNoVaultAgentSock(t, iso.xopsHome)
	assertCleanVaultAgentRunDir(t, iso.runDirPath)
}

func assertMCPHTTPPTYWrongPassFailsFast(t *testing.T, binPath, python3Bin string) {
	t.Helper()
	ctx := context.Background()
	iso := newVaultAgentIsolatedEnv(t, binPath)

	vaultDir, _ := iso.xopsHome.JoinComponent("vault")
	seedPassphraseVault(t, ctx, vaultDir, "offline", "RealPTYPass!2026", map[string]string{"mcp-tok": "tok"})
	writeConfigYAML(t, iso.xopsHome, `version: 2
vault:
  default_store: offline
  stores:
    offline:
      kind: offline_aead
      path: vault
      unlock: passphrase
`)

	listenAddr := reserveVaultAgentLoopbackAddr(t)
	out, code := runInPTYSteps(t, python3Bin, iso.env, []ptyPromptStep{
		{Wait: "Enter master passphrase for vault offline:", Send: "wrong-pty-passphrase\n"},
	}, binPath, "mcp", "--transport", "http", "--listen", listenAddr, "--token-ref", "offline/mcp-tok")
	if code == 0 {
		t.Fatalf("PTY 错误口令必须非零退出: code=%d output=%q", code, out)
	}
	if strings.Contains(out, "xops-mcp: ready transport=http") {
		t.Fatalf("PTY 错误口令严禁继续绑定监听: output=%q", out)
	}
	assertNoVaultAgentSock(t, iso.xopsHome)
}

func assertMCPStdioControllingTTYUnlockE2E(t *testing.T, binPath, python3Bin string) {
	t.Helper()
	ctx := context.Background()
	iso := newVaultAgentIsolatedEnv(t, binPath)

	const (
		masterPass = "StdioDevTTY!Master#2026"
		sshPass    = "StdioDevTTY!SSH#6612"
	)
	srv := startMCPUnlockLoopbackSSH(t, "deploy", sshPass)
	defer srv.Close()

	vaultDir, _ := iso.xopsHome.JoinComponent("vault")
	seedPassphraseVault(t, ctx, vaultDir, "offline", masterPass, map[string]string{"ssh-pw": sshPass})
	writeMCPPassphraseSSHConfig(t, iso.homeDir, iso.xopsHome, srv, "")

	const pyScript = `
import fcntl, json, os, pty, select, struct, subprocess, sys, termios, threading, time

master_pass = sys.argv[1]
rpc_payload = sys.argv[2]
cmd = sys.argv[3:]

master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 120, 0, 0))

def preexec():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

proc = subprocess.Popen(
    cmd,
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    preexec_fn=preexec,
    close_fds=True,
)

tty_buf = bytearray()
prompt_sent = threading.Event()
stop_drain = threading.Event()

# Keep draining PTY master while proc.communicate runs: BSD kernels (macOS/FreeBSD)
# block in TIOCSETAW (ttydrain) when restoring termios until master reads the trailing newline.
def drain_master():
    sent = False
    while not stop_drain.is_set():
        r, _, _ = select.select([master], [], [], 0.05)
        if master in r:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            tty_buf.extend(chunk)
            if not sent and "Enter master passphrase for vault offline:" in tty_buf.decode("utf-8", errors="replace"):
                os.write(master, (master_pass + "\n").encode("utf-8"))
                sent = True
                prompt_sent.set()

drainer = threading.Thread(target=drain_master, daemon=True)
drainer.start()

deadline = time.monotonic() + 20.0
while not prompt_sent.is_set() and proc.poll() is None and time.monotonic() < deadline:
    prompt_sent.wait(0.05)

out_bytes, err_bytes = proc.communicate(input=rpc_payload.encode("utf-8"), timeout=20)
stop_drain.set()
drainer.join(timeout=2.0)
os.close(slave)
os.close(master)
res = {
    "rc": proc.returncode,
    "stdout": out_bytes.decode("utf-8", errors="replace"),
    "stderr": err_bytes.decode("utf-8", errors="replace"),
    "tty": tty_buf.decode("utf-8", errors="replace"),
}
sys.stdout.write(json.dumps(res))
sys.stdout.flush()
`
	rpcPayload := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"stdio-tty","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"terminal_exec","arguments":{"action":"exec","target":"n-loop","command":"echo stdio-devtty-ok"}}}`,
	}, "\n") + "\n"

	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, python3Bin, "-c", pyScript,
		masterPass, rpcPayload, binPath, "mcp", "--transport", "stdio", "--unlock-vault",
	)
	cmd.Env = iso.env
	rawOut, err := cmd.CombinedOutput()
	if err != nil {
		if _, ok := errors.AsType[*exec.ExitError](err); !ok {
			t.Fatalf("stdio /dev/tty 驱动失败: err=%v raw=%q", err, string(rawOut))
		}
	}
	var res struct {
		RC     int    `json:"rc"`
		Stdout string `json:"stdout"`
		Stderr string `json:"stderr"`
		TTY    string `json:"tty"`
	}
	if uErr := jsonv2.Unmarshal(rawOut, &res); uErr != nil {
		t.Fatalf("Unmarshal python 结果失败: err=%v raw=%q", uErr, string(rawOut))
	}
	if res.RC != 0 {
		t.Fatalf("stdio --unlock-vault (/dev/tty) 退出失败: rc=%d stdout=%q stderr=%q tty=%q", res.RC, res.Stdout, res.Stderr, res.TTY)
	}
	if !strings.Contains(res.TTY, "Enter master passphrase for vault offline:") {
		t.Fatalf("stdio --unlock-vault 未经 /dev/tty 提示口令: tty=%q", res.TTY)
	}
	if !strings.Contains(res.Stderr, "xops-mcp: unlocked vault store=offline") {
		t.Fatalf("stdio --unlock-vault stderr 缺少解锁摘要: stderr=%q", res.Stderr)
	}
	assertPureJSONRPCStdoutAndExecOK(t, []byte(res.Stdout), "exec:echo stdio-devtty-ok")
	assertNoVaultAgentSock(t, iso.xopsHome)
}
