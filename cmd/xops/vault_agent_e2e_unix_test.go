//go:build unix && e2e

package main

import (
	"bufio"
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/host/sys"
	sysvaultagent "github.com/wentf9/xops-cli/internal/host/sys/vaultagent"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
)

type ptyPromptStep struct {
	Wait string `json:"wait"`
	Send string `json:"send"`
}

type vaultAgentTestEnv struct {
	homeDir    pathalg.LocalDir
	xopsHome   pathalg.LocalDir
	vaSockPath string
	runDirPath string
	env        []string
}

func TestVaultAgentE2E_CompiledBinaryLifecycle(t *testing.T) {
	defer goleak.VerifyNone(t)

	python3Bin := lookupUnixBinary("python3", "/usr/bin/python3")
	if python3Bin == "" {
		t.Skip("本机缺少 python3，跳过真实 PTY 离线库解锁代理 E2E 测试")
	}
	binPath := buildVaultAgentTestBinary(t)

	t.Run("InitEnrollLockUnlockDoctorMCPIsolationReencryptRestore", func(t *testing.T) {
		assertVaultAgentFullLifecycle(t, binPath, python3Bin)
	})
	t.Run("ShortIdleTTLAutoExpiresAndExitsAgent", func(t *testing.T) {
		assertVaultAgentShortIdleTTLExpiry(t, binPath, python3Bin)
	})
	t.Run("RealProcessSIGTERMUnlinksSocket", func(t *testing.T) {
		assertVaultAgentRealProcessSIGTERM(t, binPath)
	})
}

func assertVaultAgentFullLifecycle(t *testing.T, binPath, python3Bin string) {
	t.Helper()
	iso := newVaultAgentIsolatedEnv(t, binPath)
	writeVaultAgentConfig(t, iso.xopsHome, "5m")

	const (
		masterPass   = "VaultAgentE2E!Master#2026"
		enrolledPass = "EnrolledSSH!Secret#9988"
		secretRefRaw = "offline/mcp_demo_secret"
	)

	// 1. creds init via PTY -> spawns vault agent -> cross-process status=unlocked & enroll without re-unlock.
	out, code := runInPTYSteps(t, python3Bin, iso.env, []ptyPromptStep{
		{Wait: "Master passphrase:", Send: masterPass + "\n"},
		{Wait: "Confirm master passphrase:", Send: masterPass + "\n"},
	}, binPath, "creds", "init", "--store", "offline")
	if code != 0 {
		t.Fatalf("creds init 失败: code=%d output=%q", code, out)
	}
	waitForPathExists(t, iso.vaSockPath, 5*time.Second)
	assertVaultStatusJSON(t, binPath, iso.env, "offline", "unlocked")

	out, code = runInPTYSteps(t, python3Bin, iso.env, []ptyPromptStep{
		{Wait: "Enter SSH login password:", Send: enrolledPass + "\n"},
	}, binPath, "creds", "enroll-password", "--id", "id_demo", "--user", "ops", "--ref", secretRefRaw)
	if code != 0 {
		t.Fatalf("creds enroll-password (代理已解锁不应重问主口令) 失败: code=%d output=%q", code, out)
	}
	if strings.Contains(out, "Master passphrase") {
		t.Fatalf("enroll-password 在代理已解锁时不应再次提示输入主口令: output=%q", out)
	}
	assertVaultStatusJSON(t, binPath, iso.env, "offline", "unlocked")
	waitForPathExists(t, iso.vaSockPath, 2*time.Second)

	// 2. creds lock -> status=locked -> agent exits and unlinks va.sock.
	stdout, stderr, code, err := runVaultAgentXops(binPath, iso.env, nil, "creds", "lock", "--store", "offline", "--json")
	if err != nil || code != 0 {
		t.Fatalf("creds lock 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertVaultStatusJSON(t, binPath, iso.env, "offline", "locked")
	waitForPathRemoved(t, iso.vaSockPath, 5*time.Second)

	// 3. creds unlock via PTY -> status=unlocked & creds doctor probes secret as healthy.
	out, code = runInPTYSteps(t, python3Bin, iso.env, []ptyPromptStep{
		{Wait: "Master passphrase:", Send: masterPass + "\n"},
	}, binPath, "creds", "unlock", "--store", "offline")
	if code != 0 {
		t.Fatalf("creds unlock 失败: code=%d output=%q", code, out)
	}
	waitForPathExists(t, iso.vaSockPath, 5*time.Second)
	assertVaultStatusJSON(t, binPath, iso.env, "offline", "unlocked")
	assertVaultDoctorHealthyJSON(t, binPath, iso.env, 1)

	// 4. MCP isolation while CLI agent is live & unlocked.
	assertMCPIsolatedFromUnlockedAgent(t, binPath, iso, secretRefRaw, enrolledPass)
	assertVaultStatusJSON(t, binPath, iso.env, "offline", "unlocked")

	// 5. creds reencrypt and creds restore both evict cached DEK and exit agent.
	backupDir := filepath.Join(t.TempDir(), "vault-backup")
	stdout, stderr, code, err = runVaultAgentXops(binPath, iso.env, nil,
		"creds", "clone", "--store", "offline", "--dest", backupDir, "--json",
	)
	if err != nil || code != 0 {
		t.Fatalf("creds clone 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	out, code = runInPTYSteps(t, python3Bin, iso.env, []ptyPromptStep{
		{Wait: "Enter vault master passphrase", Send: masterPass + "\n"},
	}, binPath, "creds", "reencrypt", "--store", "offline")
	if code != 0 {
		t.Fatalf("creds reencrypt 失败: code=%d output=%q", code, out)
	}
	assertVaultStatusJSON(t, binPath, iso.env, "offline", "locked")
	waitForPathRemoved(t, iso.vaSockPath, 5*time.Second)

	out, code = runInPTYSteps(t, python3Bin, iso.env, []ptyPromptStep{
		{Wait: "Master passphrase:", Send: masterPass + "\n"},
	}, binPath, "creds", "unlock", "--store", "offline")
	if code != 0 {
		t.Fatalf("reencrypt 后 creds unlock 失败: code=%d output=%q", code, out)
	}
	waitForPathExists(t, iso.vaSockPath, 5*time.Second)
	assertVaultStatusJSON(t, binPath, iso.env, "offline", "unlocked")

	stdout, stderr, code, err = runVaultAgentXops(binPath, iso.env, nil,
		"creds", "restore", "--store", "offline", "--src", backupDir, "--force", "--json",
	)
	if err != nil || code != 0 {
		t.Fatalf("creds restore 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertVaultStatusJSON(t, binPath, iso.env, "offline", "locked")
	waitForPathRemoved(t, iso.vaSockPath, 5*time.Second)

	assertCleanVaultAgentRunDir(t, iso.runDirPath)
}

func assertVaultAgentShortIdleTTLExpiry(t *testing.T, binPath, python3Bin string) {
	t.Helper()
	iso := newVaultAgentIsolatedEnv(t, binPath)
	writeVaultAgentConfig(t, iso.xopsHome, "2s")

	const masterPass = "ShortTTL!VaultAgent#2026"
	out, code := runInPTYSteps(t, python3Bin, iso.env, []ptyPromptStep{
		{Wait: "Master passphrase:", Send: masterPass + "\n"},
		{Wait: "Confirm master passphrase:", Send: masterPass + "\n"},
	}, binPath, "creds", "init", "--store", "offline")
	if code != 0 {
		t.Fatalf("短 TTL creds init 失败: code=%d output=%q", code, out)
	}
	waitForPathExists(t, iso.vaSockPath, 5*time.Second)
	assertVaultStatusJSON(t, binPath, iso.env, "offline", "unlocked")

	// Wait past 2s idle TTL + 1s sweeper interval; agent must wipe DEK, unlink va.sock, and auto-exit.
	waitForPathRemoved(t, iso.vaSockPath, 10*time.Second)
	assertVaultStatusJSON(t, binPath, iso.env, "offline", "locked")
	assertCleanVaultAgentRunDir(t, iso.runDirPath)
}

func assertVaultAgentRealProcessSIGTERM(t *testing.T, binPath string) {
	t.Helper()
	runDir := shortTempVaultAgentDir(t)
	vaSock := makeControlSocketPath(t, runDir, "va.sock")

	spawner, err := sys.NewDetachedMuxSpawner(sys.DetachedMuxSpawnerSpec{
		RunDir:     runDir,
		Entropy:    sys.NewCryptoEntropy(),
		Executable: binPath,
	})
	if err != nil {
		t.Fatalf("NewDetachedMuxSpawner: %v", err)
	}
	defer func() { _ = spawner.Close() }()

	payload, err := sysvaultagent.MarshalHandshakeSpec(sysvaultagent.HandshakeSpec{
		Version:     sysvaultagent.HandshakeVersion,
		SocketPath:  vaSock.NativePath(),
		IdleSweepMs: 1000,
	})
	if err != nil {
		t.Fatalf("MarshalHandshakeSpec: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	spawnRes, err := spawner.Spawn(ctx, sys.DetachedSpawnRequest{
		ArgsSpec: &sys.DetachedFixedArgs{HandshakeFlag: sysvaultagent.DefaultHandshakeFlag},
		Payload:  payload,
	})
	if err != nil {
		t.Fatalf("Spawner.Spawn(vault-agent): %v", err)
	}
	rec, err := sysvaultagent.UnmarshalHandshakeReceipt(spawnRes.Receipt)
	if err != nil || !rec.Ready || rec.PID == 0 {
		t.Fatalf("vault-agent 握手回执异常: rec=%+v err=%v", rec, err)
	}
	pid := int(rec.PID)
	t.Cleanup(func() {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	})

	waitForPathExists(t, vaSock.NativePath(), 5*time.Second)
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		t.Fatalf("向 vault-agent (pid=%d) 发送 SIGTERM 失败: %v", pid, err)
	}
	waitForPathRemoved(t, vaSock.NativePath(), 5*time.Second)
	assertCleanVaultAgentRunDir(t, filepath.FromSlash(runDir.String()))
}

func assertMCPIsolatedFromUnlockedAgent(t *testing.T, binPath string, iso vaultAgentTestEnv, refRaw, enrolledSecret string) {
	t.Helper()
	assertMCPWireRuntimeIsolated(t, iso, refRaw)
	assertMCPHTTPBinaryTokenRefIsolated(t, binPath, iso, refRaw, enrolledSecret)
}

func assertMCPWireRuntimeIsolated(t *testing.T, iso vaultAgentTestEnv, refRaw string) {
	t.Helper()
	ctx := context.Background()
	t.Setenv("HOME", filepath.FromSlash(iso.homeDir.String()))
	t.Setenv("USERPROFILE", filepath.FromSlash(iso.homeDir.String()))
	t.Setenv("XOPS_HOME", filepath.FromSlash(iso.xopsHome.String()))
	t.Setenv("XOPS_LANG", "en")

	mcpRT, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeMCP, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(MCP): %v", err)
	}
	defer func() {
		if cErr := mcpRT.Close(ctx); cErr != nil {
			t.Errorf("mcpRT.Close: %v", cErr)
		}
	}()

	ctrl, err := mcpRT.engineCfg.Vault.ControlRouter.ControlFor("offline")
	if err != nil {
		t.Fatalf("MCP ControlFor(offline): %v", err)
	}
	offV, ok := ctrl.(*offline.Vault)
	if !ok {
		t.Fatalf("MCP offline 控制器期望 *offline.Vault，实际=%T", ctrl)
	}
	if offV.HasSessionCache() {
		t.Fatal("MCP 离线库严禁挂载 CLI SessionCache")
	}
	st, err := mcpRT.engine.Vault().VaultStatus(ctx, engine.VaultOpRequest{Store: "offline"})
	if err != nil {
		t.Fatalf("MCP VaultStatus: %v", err)
	}
	if st.State() != ports.VaultStateLocked {
		t.Fatalf("CLI 代理已解锁时 MCP 仍必须看到 VaultStateLocked，实际=%s", st.State())
	}
	ref, err := secret.ParseRef(refRaw)
	if err != nil {
		t.Fatalf("ParseRef(%q): %v", refRaw, err)
	}
	readErr := mcpRT.vaultRouter.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil })
	if !errors.Is(readErr, ports.ErrVaultLocked) {
		t.Fatalf("MCP WithSecret 必须返回 ErrVaultLocked，实际=%v", readErr)
	}
}

func assertMCPHTTPBinaryTokenRefIsolated(t *testing.T, binPath string, iso vaultAgentTestEnv, refRaw, enrolledSecret string) {
	t.Helper()
	mcpCtx, mcpCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer mcpCancel()
	cmd := exec.CommandContext(mcpCtx, binPath,
		"mcp", "--transport", "http", "--listen", "127.0.0.1:0", "--token-ref", refRaw,
	)
	cmd.Env = iso.env
	errPipe, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("StderrPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start xops mcp: %v", err)
	}
	defer func() {
		_ = cmd.Process.Signal(os.Interrupt)
		_ = cmd.Wait()
	}()

	errReader := bufio.NewReader(errPipe)
	var stderrLines strings.Builder
	var listenAddr string
	for {
		line, readErr := errReader.ReadString('\n')
		if line != "" {
			stderrLines.WriteString(line)
			addr, parseErr := parseMCPHTTPReadyAddr(line)
			if parseErr != nil {
				t.Fatalf("解析 xops mcp http 就绪地址失败: %v (stderr=%q)", parseErr, stderrLines.String())
			}
			if addr != "" {
				listenAddr = addr
				break
			}
		}
		if readErr != nil {
			break
		}
	}
	if listenAddr == "" {
		t.Fatalf("xops mcp http 未就绪或未报告真实监听端口: stderr=%q", stderrLines.String())
	}

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"va-e2e","version":"1.0"}}}`
	req, err := http.NewRequestWithContext(mcpCtx, http.MethodPost, "http://"+listenAddr+"/mcp", strings.NewReader(initBody))
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+enrolledSecret)

	httpClient := &http.Client{Timeout: 3 * time.Second}
	defer httpClient.CloseIdleConnections()
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("POST /mcp 请求失败: %v (stderr=%q)", err, stderrLines.String())
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(bodyBytes), "auth_unavailable") {
		t.Fatalf("CLI 代理已解锁时 MCP --token-ref 必须因离线库锁定返回 503 auth_unavailable，实际 status=%d body=%q", resp.StatusCode, string(bodyBytes))
	}
}

func parseMCPHTTPReadyAddr(line string) (string, error) {
	const prefix = "xops-mcp: ready transport=http ("
	_, rest, ok := strings.Cut(line, prefix)
	if !ok {
		return "", nil
	}
	addr, _, ok := strings.Cut(rest, ")")
	if !ok {
		return "", fmt.Errorf("ready line missing closing paren: %q", line)
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", fmt.Errorf("invalid bound address %q: %w", addr, err)
	}
	if host == "" || port == "" || port == "0" {
		return "", fmt.Errorf("expected non-zero bound host:port, got %q", addr)
	}
	return net.JoinHostPort(host, port), nil
}

func buildVaultAgentTestBinary(t *testing.T) string {
	t.Helper()
	binPath := filepath.Join(t.TempDir(), "xops")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-o", binPath, ".")
	cmd.Env = mergeVaultAgentEnv(os.Environ(), map[string]string{"CGO_ENABLED": "0"})
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("编译真实 xops 二进制失败: %v\n%s", err, string(out))
	}
	return binPath
}

func newVaultAgentIsolatedEnv(t *testing.T, binPath string) vaultAgentTestEnv {
	t.Helper()
	parent := os.TempDir()
	if len(parent) >= 40 {
		parent = "/tmp"
	}
	rawRoot, err := os.MkdirTemp(parent, "xva-")
	if err != nil {
		t.Fatalf("MkdirTemp(xva-): %v", err)
	}
	rootDir, err := pathalg.ParseLocalDir(rawRoot)
	if err != nil {
		_ = os.RemoveAll(rawRoot)
		t.Fatalf("ParseLocalDir(%s): %v", rawRoot, err)
	}
	homeDir, err := rootDir.JoinComponent("h")
	if err != nil {
		_ = os.RemoveAll(rawRoot)
		t.Fatalf("JoinComponent(h): %v", err)
	}
	xopsHome, err := rootDir.JoinComponent("x")
	if err != nil {
		_ = os.RemoveAll(rawRoot)
		t.Fatalf("JoinComponent(x): %v", err)
	}
	rootFS := osfs.NewScopedRootFS()
	for _, d := range []pathalg.LocalDir{homeDir, xopsHome} {
		if err := rootFS.EnsureRoot(d, 0o700); err != nil {
			_ = os.RemoveAll(rawRoot)
			t.Fatalf("EnsureRoot(%s): %v", d, err)
		}
	}
	nativeHome := filepath.FromSlash(homeDir.String())
	nativeXops := filepath.FromSlash(xopsHome.String())
	runDirPath := filepath.Join(nativeXops, "run")
	vaSockPath := filepath.Join(runDirPath, "va.sock")
	env := mergeVaultAgentEnv(os.Environ(), map[string]string{
		"HOME":                nativeHome,
		"USERPROFILE":         nativeHome,
		"XOPS_HOME":           nativeXops,
		"XOPS_LANG":           "en",
		"NO_COLOR":            "1",
		"TERM":                "xterm-256color",
		"SSH_AUTH_SOCK":       "",
		"SSH_ASKPASS":         "",
		"SSH_ASKPASS_REQUIRE": "",
	})
	t.Cleanup(func() {
		_, _, _, _ = runVaultAgentXops(binPath, env, nil, "creds", "lock", "--store", "offline")
		_ = os.RemoveAll(rawRoot)
	})
	return vaultAgentTestEnv{
		homeDir:    homeDir,
		xopsHome:   xopsHome,
		vaSockPath: vaSockPath,
		runDirPath: runDirPath,
		env:        env,
	}
}

func writeVaultAgentConfig(t *testing.T, xopsHome pathalg.LocalDir, idleTTL string) {
	t.Helper()
	cfg := fmt.Sprintf(`version: 2
vault:
  default_store: offline
  stores:
    offline:
      kind: offline_aead
      path: vault
      unlock: passphrase
      unlock_idle_ttl: %s
      prompt_timeout: 15s
      unlock_timeout: 15s
policy:
  cli_default: direct_operator
  mcp_default: strict_agent
`, idleTTL)
	writeConfigYAML(t, xopsHome, cfg)
}

func assertVaultStatusJSON(t *testing.T, binPath string, env []string, storeName, wantState string) {
	t.Helper()
	stdout, stderr, code, err := runVaultAgentXops(binPath, env, nil, "creds", "status", "--store", storeName, "--json")
	if err != nil || code != 0 {
		t.Fatalf("creds status 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	var parsed struct {
		State string `json:"state"`
	}
	if err := jsonv2.Unmarshal([]byte(stdout), &parsed); err != nil {
		t.Fatalf("Unmarshal creds status JSON 失败: %v raw=%q", err, stdout)
	}
	if parsed.State != wantState {
		t.Fatalf("creds status state=%q，期望 %q (raw=%q)", parsed.State, wantState, stdout)
	}
}

func assertVaultDoctorHealthyJSON(t *testing.T, binPath string, env []string, wantRefs int) {
	t.Helper()
	stdout, stderr, code, err := runVaultAgentXops(binPath, env, nil, "creds", "doctor", "--json")
	if err != nil || code != 0 {
		t.Fatalf("creds doctor 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	var parsed struct {
		Healthy         bool `json:"healthy"`
		ReferencedCount int  `json:"referenced_count"`
	}
	if err := jsonv2.Unmarshal([]byte(stdout), &parsed); err != nil {
		t.Fatalf("Unmarshal creds doctor JSON 失败: %v raw=%q", err, stdout)
	}
	if !parsed.Healthy || parsed.ReferencedCount != wantRefs {
		t.Fatalf("creds doctor 失配: healthy=%v refs=%d wantRefs=%d raw=%q", parsed.Healthy, parsed.ReferencedCount, wantRefs, stdout)
	}
}

func assertCleanVaultAgentRunDir(t *testing.T, runDirPath string) {
	t.Helper()
	entries, err := os.ReadDir(runDirPath)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", runDirPath, err)
	}
	for _, ent := range entries {
		name := ent.Name()
		if strings.HasSuffix(name, ".lock") || strings.HasSuffix(name, ".sock") {
			t.Fatalf("检测到残留锁或套接字文件: %s", filepath.Join(runDirPath, name))
		}
	}
}

func runVaultAgentXops(binPath string, env []string, stdin io.Reader, args ...string) (stdout, stderr string, exitCode int, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, args...)
	cmd.Env = env
	cmd.Stdin = stdin
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	runErr := cmd.Run()
	if runErr == nil {
		return outBuf.String(), errBuf.String(), 0, nil
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](runErr); ok {
		return outBuf.String(), errBuf.String(), exitErr.ExitCode(), nil
	}
	return outBuf.String(), errBuf.String(), -1, runErr
}

func runInPTYSteps(t *testing.T, python3Bin string, env []string, steps []ptyPromptStep, argv ...string) (string, int) {
	t.Helper()
	stepsJSON, err := jsonv2.Marshal(steps)
	if err != nil {
		t.Fatalf("Marshal pty steps: %v", err)
	}
	const script = `
import fcntl, json, os, pty, select, struct, subprocess, sys, termios, time

steps = json.loads(sys.argv[1])
cmd = sys.argv[2:]

master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))

def preexec():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, preexec_fn=preexec, close_fds=True)
os.close(slave)

buf = bytearray()
step_idx = 0
cursor = 0
deadline = time.monotonic() + 25.0

while True:
    rem = deadline - time.monotonic()
    if rem <= 0:
        proc.kill()
        break
    r, _, _ = select.select([master], [], [], min(0.05, rem))
    if master in r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf.extend(chunk)
        while step_idx < len(steps):
            text = buf.decode("utf-8", errors="replace")
            wait_for = steps[step_idx]["wait"]
            pos = text.find(wait_for, cursor)
            if pos < 0:
                break
            cursor = pos + len(wait_for)
            os.write(master, steps[step_idx]["send"].encode("utf-8"))
            step_idx += 1
    elif proc.poll() is not None:
        break

os.close(master)
rc = proc.wait(timeout=5)
sys.stdout.buffer.write(buf)
sys.stdout.flush()
sys.exit(rc if rc >= 0 else 128 - rc)
`
	pyArgs := make([]string, 0, 3+len(argv))
	pyArgs = append(pyArgs, "-c", script, string(stepsJSON))
	pyArgs = append(pyArgs, argv...)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python3Bin, pyArgs...)
	cmd.Env = env
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	runErr := cmd.Run()
	if runErr == nil {
		return outBuf.String(), 0
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](runErr); ok {
		return outBuf.String(), exitErr.ExitCode()
	}
	t.Fatalf("python3 PTY 驱动异常: err=%v stdout=%q stderr=%q", runErr, outBuf.String(), errBuf.String())
	return "", -1
}

func waitForPathExists(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Lstat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待路径 %s 出现超时", path)
		}
		<-ticker.C
	}
}

func waitForPathRemoved(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待路径 %s 移除超时", path)
		}
		<-ticker.C
	}
}

func reserveVaultAgentLoopbackAddr(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen 127.0.0.1:0: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func lookupUnixBinary(name string, fallbacks ...string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, cand := range fallbacks {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand
		}
	}
	return ""
}

func mergeVaultAgentEnv(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		skip := false
		for okKey := range overrides {
			if strings.EqualFold(k, okKey) {
				skip = true
				break
			}
		}
		if !skip {
			out = append(out, kv)
		}
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}
