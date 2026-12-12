//go:build unix && e2e

package main_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
)

type realOpenSSHTools struct {
	sshdBin    string
	sshBin     string
	keygenBin  string
	agentBin   string
	addBin     string
	xauthBin   string
	python3Bin string
	username   string
}

type realSSHDSandbox struct {
	tools            realOpenSSHTools
	rootDir          string
	port             string
	addr             string
	hostKeyPub       string
	userKey          string
	encKey           string
	encPass          string
	certKey          string
	caPub            string
	authKeys         string
	sftpDir          string
	remoteXAuthority string
	cmd              *exec.Cmd
	logFile          *os.File
	logPath          string
	closeOnce        sync.Once
}

func (sb *realSSHDSandbox) Close() {
	sb.closeOnce.Do(func() {
		stopProcessCleanly(sb.cmd)
		if sb.logFile != nil {
			_ = sb.logFile.Close()
		}
	})
}

func (sb *realSSHDSandbox) readLogs() string {
	b, _ := os.ReadFile(sb.logPath)
	return string(b)
}

type lockedBytesBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBytesBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBytesBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func requireRealOpenSSHTools(t *testing.T) realOpenSSHTools {
	t.Helper()
	sshdBin := lookupBinary("sshd", "/usr/sbin/sshd", "/usr/bin/sshd")
	sshBin := lookupBinary("ssh", "/usr/bin/ssh")
	keygenBin := lookupBinary("ssh-keygen", "/usr/bin/ssh-keygen")
	agentBin := lookupBinary("ssh-agent", "/usr/bin/ssh-agent")
	addBin := lookupBinary("ssh-add", "/usr/bin/ssh-add")
	if sshdBin == "" || sshBin == "" || keygenBin == "" || agentBin == "" || addBin == "" {
		t.Skipf("本机缺少完整 OpenSSH 工具链 (sshd=%q ssh=%q keygen=%q agent=%q add=%q)，跳过真实 sshd 沙箱 E2E",
			sshdBin, sshBin, keygenBin, agentBin, addBin)
	}
	u, err := user.Current()
	if err != nil || strings.TrimSpace(u.Username) == "" {
		t.Fatalf("获取当前系统用户失败: %v", err)
	}
	return realOpenSSHTools{
		sshdBin:    sshdBin,
		sshBin:     sshBin,
		keygenBin:  keygenBin,
		agentBin:   agentBin,
		addBin:     addBin,
		xauthBin:   lookupBinary("xauth", "/usr/bin/xauth", "/usr/local/bin/xauth", "/opt/X11/bin/xauth"),
		python3Bin: lookupBinary("python3", "/usr/bin/python3"),
		username:   u.Username,
	}
}

func lookupBinary(name string, fallbacks ...string) string {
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

func startRealSSHDSandbox(t *testing.T, tools realOpenSSHTools) *realSSHDSandbox {
	t.Helper()
	return startRealSSHDSandboxWithX11(t, tools, true)
}

func startRealSSHDSandboxWithX11(t *testing.T, tools realOpenSSHTools, enableX11 bool) *realSSHDSandbox {
	t.Helper()
	rootDir := t.TempDir()
	sftpDir := filepath.Join(rootDir, "sftp-data")
	if err := os.MkdirAll(sftpDir, 0o700); err != nil {
		t.Fatalf("创建 sftp 测试目录失败: %v", err)
	}

	hostKey := filepath.Join(rootDir, "ssh_host_ed25519_key")
	userKey := filepath.Join(rootDir, "id_ed25519")
	encKey := filepath.Join(rootDir, "id_enc_ed25519")
	certKey := filepath.Join(rootDir, "id_cert_ed25519")
	caKey := filepath.Join(rootDir, "user_ca_ed25519")
	const encPass = "Pass!RealSshd#2026"

	runToolChecked(t, tools.keygenBin, "-q", "-t", "ed25519", "-N", "", "-f", hostKey)
	runToolChecked(t, tools.keygenBin, "-q", "-t", "ed25519", "-N", "", "-f", userKey)
	runToolChecked(t, tools.keygenBin, "-q", "-t", "ed25519", "-N", encPass, "-f", encKey)
	runToolChecked(t, tools.keygenBin, "-q", "-t", "ed25519", "-N", "", "-f", certKey)
	runToolChecked(t, tools.keygenBin, "-q", "-t", "ed25519", "-N", "", "-f", caKey)
	runToolChecked(t, tools.keygenBin, "-q", "-s", caKey, "-I", "xops-e2e-cert", "-n", tools.username, certKey+".pub")

	userPub := mustReadTrimmedFile(t, userKey+".pub")
	encPub := mustReadTrimmedFile(t, encKey+".pub")
	hostKeyPub := mustReadTrimmedFile(t, hostKey+".pub")
	authKeys := filepath.Join(rootDir, "authorized_keys")
	if err := os.WriteFile(authKeys, []byte(userPub+"\n"+encPub+"\n"), 0o600); err != nil {
		t.Fatalf("写入 authorized_keys 失败: %v", err)
	}

	addr := reserveFreeLoopbackAddr(t)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("拆分临时端口失败: %v", err)
	}
	cfgPath := filepath.Join(rootDir, "sshd_config")
	pidPath := filepath.Join(rootDir, "sshd.pid")
	remoteXAuthority := filepath.Join(rootDir, "remote.Xauthority")
	x11Block := "X11Forwarding no\n"
	if enableX11 {
		var x11Lines strings.Builder
		x11Lines.WriteString("X11Forwarding yes\nX11UseLocalhost yes\n")
		if tools.xauthBin != "" {
			fmt.Fprintf(&x11Lines, "XAuthLocation %s\n", tools.xauthBin)
			fmt.Fprintf(&x11Lines, "SetEnv XAUTHORITY=%s\n", remoteXAuthority)
		}
		x11Block = x11Lines.String()
	}
	cfgContent := fmt.Sprintf(`Port %s
ListenAddress 127.0.0.1
HostKey %s
AuthorizedKeysFile %s
TrustedUserCAKeys %s
PidFile %s
StrictModes no
UsePAM no
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowTcpForwarding yes
AllowAgentForwarding yes
AllowStreamLocalForwarding yes
GatewayPorts no
StreamLocalBindUnlink yes
%sSubsystem sftp internal-sftp
LogLevel INFO
`, port, hostKey, authKeys, caKey+".pub", pidPath, x11Block)
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o600); err != nil {
		t.Fatalf("写入 sshd_config 失败: %v", err)
	}

	logPath := filepath.Join(rootDir, "sshd.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("打开 sshd.log 失败: %v", err)
	}
	cmd := exec.Command(tools.sshdBin, "-D", "-e", "-f", cfgPath)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("启动临时 sshd 失败: %v", err)
	}
	sb := &realSSHDSandbox{
		tools:            tools,
		rootDir:          rootDir,
		port:             port,
		addr:             addr,
		hostKeyPub:       hostKeyPub,
		userKey:          userKey,
		encKey:           encKey,
		encPass:          encPass,
		certKey:          certKey,
		caPub:            caKey + ".pub",
		authKeys:         authKeys,
		sftpDir:          sftpDir,
		remoteXAuthority: remoteXAuthority,
		cmd:              cmd,
		logFile:          logFile,
		logPath:          logPath,
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("sshd.log:\n%s", sb.readLogs())
		}
	})
	t.Cleanup(sb.Close)
	waitForSSHBanner(t, addr, 10*time.Second, sb.readLogs)
	return sb
}

func stopProcessCleanly(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	_ = conc.RunWait(context.Background(), func(ctx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			_ = cmd.Wait()
			close(done)
			return nil
		}); err != nil {
			return err
		}
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			_ = cmd.Process.Kill()
			<-done
		}
		return nil
	})
}

func waitForSSHBanner(t *testing.T, addr string, timeout time.Duration, readLogs func() string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	var d net.Dialer
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		conn, err := d.DialContext(ctx, "tcp", addr)
		cancel()
		if err == nil {
			_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			line, rErr := bufio.NewReader(conn).ReadString('\n')
			_ = conn.Close()
			if rErr == nil && strings.HasPrefix(line, "SSH-2.0-") {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待本地 sshd %s 就绪超时，日志:\n%s", addr, readLogs())
		}
		<-ticker.C
	}
}

func waitForUnixSocket(t *testing.T, sockPath string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		if info, err := os.Stat(sockPath); err == nil && info.Mode()&os.ModeSocket != 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待 Unix 套接字 %s 就绪超时", sockPath)
		}
		<-ticker.C
	}
}

func waitForFileContains(t *testing.T, path, substr string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(30 * time.Millisecond)
	defer ticker.Stop()
	for {
		if data, err := os.ReadFile(path); err == nil && strings.Contains(string(data), substr) {
			return string(data)
		}
		if time.Now().After(deadline) {
			data, _ := os.ReadFile(path)
			t.Fatalf("等待文件 %s 包含 %q 超时，当前内容=%q", path, substr, string(data))
		}
		<-ticker.C
	}
}

func waitForTCPReady(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	var d net.Dialer
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		conn, err := d.DialContext(ctx, "tcp", addr)
		cancel()
		if err == nil {
			_ = conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待 TCP 端口 %s 就绪超时", addr)
		}
		<-ticker.C
	}
}

func runToolChecked(t *testing.T, bin string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("执行 %s %v 失败: %v\n%s", bin, args, err, string(out))
	}
	return string(out)
}

func runCmdWithEnv(ctx context.Context, env []string, stdin io.Reader, bin string, args ...string) (stdout, stderr string, code int, err error) {
	cmd := exec.CommandContext(ctx, bin, args...)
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

func mustReadTrimmedFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", path, err)
	}
	return strings.TrimSpace(string(b))
}

func (sb *realSSHDSandbox) writeKnownHostLine(t *testing.T, iso isolatedTestEnv) string {
	t.Helper()
	line := fmt.Sprintf("[127.0.0.1]:%s %s\n", sb.port, sb.hostKeyPub)
	return writeRootFile(t, iso.sshDir, "known_hosts", []byte(line))
}

func startRealSSHAgent(t *testing.T, tools realOpenSSHTools, loadKeys ...string) string {
	t.Helper()
	sockPath := shortE2EMuxSocketPath(t, "ag.sock")
	cmd := exec.Command(tools.agentBin, "-D", "-a", sockPath)
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动真实 ssh-agent 失败: %v", err)
	}
	t.Cleanup(func() {
		stopProcessCleanly(cmd)
	})
	waitForUnixSocket(t, sockPath, 5*time.Second)

	agentEnv := mergeEnv(os.Environ(), map[string]string{"SSH_AUTH_SOCK": sockPath})
	for _, keyPath := range loadKeys {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		addCmd := exec.CommandContext(ctx, tools.addBin, keyPath)
		addCmd.Env = agentEnv
		out, err := addCmd.CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("ssh-add %s 失败: %v\n%s", keyPath, err, string(out))
		}
	}
	return sockPath
}

func startTCPEchoServer(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听回显 TCP 端口失败: %v", err)
	}
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("NewNursery(echo): %v", err)
	}
	if err := n.Go(func(context.Context) error {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return nil
			}
			_ = n.Go(func(context.Context) error {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
				return nil
			})
		}
	}); err != nil {
		_ = ln.Close()
		_ = n.Close()
		t.Fatalf("启动回显服务循环失败: %v", err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		_ = n.Close()
	})
	return ln.Addr().String()
}

func writeXopsConfigYAML(t *testing.T, iso isolatedTestEnv, content string) {
	t.Helper()
	writeRootFile(t, iso.xopsHome, "config.yaml", []byte(content))
}

func ensureNoHandshakeSocketsLeft(t *testing.T, iso isolatedTestEnv) {
	t.Helper()
	runDir := filepath.Join(filepath.FromSlash(iso.xopsHome.String()), "run")
	entries, err := os.ReadDir(runDir)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatalf("读取 run 目录失败: %v", err)
	}
	for _, ent := range entries {
		name := ent.Name()
		if name == "va.sock" {
			continue
		}
		if strings.HasSuffix(name, ".sock") || strings.Contains(name, "handshake") {
			t.Fatalf("检测到未清理的脱离握手套接字残留: %s", filepath.Join(runDir, name))
		}
	}
}
