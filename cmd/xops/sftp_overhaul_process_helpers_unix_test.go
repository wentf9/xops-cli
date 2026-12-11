//go:build unix && e2e

package main

import (
	"bufio"
	"bytes"
	"context"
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

type inProcSSHDSandbox struct {
	addr       string
	port       string
	hostKeyPub string
	userKey    string
	username   string
	cmd        *exec.Cmd
	logFile    *os.File
	logPath    string
	closeOnce  sync.Once
}

func (sb *inProcSSHDSandbox) Close() {
	sb.closeOnce.Do(func() {
		if sb.cmd != nil && sb.cmd.Process != nil {
			_ = sb.cmd.Process.Signal(os.Interrupt)
			done := make(chan struct{})
			_ = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
				if err := n.Go(func(context.Context) error {
					_ = sb.cmd.Wait()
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
					_ = sb.cmd.Process.Kill()
					<-done
				}
				return nil
			})
		}
		if sb.logFile != nil {
			_ = sb.logFile.Close()
		}
	})
}

func (sb *inProcSSHDSandbox) readLogs() string {
	b, _ := os.ReadFile(sb.logPath)
	return string(b)
}

func startInProcRealSSHD(t *testing.T) *inProcSSHDSandbox {
	t.Helper()
	sshdBin := findHostBin("sshd", "/usr/sbin/sshd", "/usr/bin/sshd")
	keygenBin := findHostBin("ssh-keygen", "/usr/bin/ssh-keygen")
	if sshdBin == "" || keygenBin == "" {
		t.Skipf("本机缺少 sshd/ssh-keygen，跳过进程内真实 sshd E2E (sshd=%q keygen=%q)", sshdBin, keygenBin)
	}
	u, err := user.Current()
	if err != nil || strings.TrimSpace(u.Username) == "" {
		t.Fatalf("user.Current: %v", err)
	}
	rootDir := t.TempDir()
	hostKey := filepath.Join(rootDir, "ssh_host_ed25519_key")
	userKey := filepath.Join(rootDir, "id_ed25519")
	runInProcKeygen(t, keygenBin, hostKey)
	runInProcKeygen(t, keygenBin, userKey)

	hostKeyPub := readTrimmedString(t, hostKey+".pub")
	userPub := readTrimmedString(t, userKey+".pub")
	authKeys := filepath.Join(rootDir, "authorized_keys")
	if err := os.WriteFile(authKeys, []byte(userPub+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(authorized_keys): %v", err)
	}

	addr, port := reserveLoopbackPort(t)
	cfgPath := filepath.Join(rootDir, "sshd_config")
	pidPath := filepath.Join(rootDir, "sshd.pid")
	cfg := fmt.Sprintf(`Port %s
ListenAddress 127.0.0.1
HostKey %s
AuthorizedKeysFile %s
PidFile %s
StrictModes no
UsePAM no
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
Subsystem sftp internal-sftp
LogLevel INFO
`, port, hostKey, authKeys, pidPath)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("WriteFile(sshd_config): %v", err)
	}

	logPath := filepath.Join(rootDir, "sshd.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("OpenFile(sshd.log): %v", err)
	}
	cmd := exec.Command(sshdBin, "-D", "-e", "-f", cfgPath)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("启动 sshd 失败: %v", err)
	}
	sb := &inProcSSHDSandbox{
		addr: addr, port: port, hostKeyPub: hostKeyPub, userKey: userKey,
		username: u.Username, cmd: cmd, logFile: logFile, logPath: logPath,
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("in-proc sshd.log:\n%s", sb.readLogs())
		}
	})
	t.Cleanup(sb.Close)
	waitInProcSSHBanner(t, addr, 10*time.Second, sb.readLogs)
	return sb
}

func findHostBin(name string, fallbacks ...string) string {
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

func runInProcKeygen(t *testing.T, keygenBin, outPath string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, keygenBin, "-q", "-t", "ed25519", "-N", "", "-f", outPath).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen(%s): %v\n%s", outPath, err, string(out))
	}
}

func readTrimmedString(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", path, err)
	}
	return strings.TrimSpace(string(b))
}

func reserveLoopbackPort(t *testing.T) (addr, port string) {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen(127.0.0.1:0): %v", err)
	}
	addr = ln.Addr().String()
	_ = ln.Close()
	_, port, err = net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort(%s): %v", addr, err)
	}
	return addr, port
}

func waitInProcSSHBanner(t *testing.T, addr string, timeout time.Duration, readLogs func() string) {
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

func setupInProcSFTPConfig(t *testing.T, sb *inProcSSHDSandbox, targetPort string) (homeDir, xopsHome string) {
	t.Helper()
	base := t.TempDir()
	homeDir = filepath.Join(base, "home")
	sshDir := filepath.Join(homeDir, ".ssh")
	xopsHome = filepath.Join(base, "xops")
	for _, d := range []string{homeDir, sshDir, xopsHome} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("MkdirAll(%s): %v", d, err)
		}
	}
	knownHosts := filepath.Join(sshDir, "known_hosts")
	khLine := fmt.Sprintf("[127.0.0.1]:%s %s\n", targetPort, sb.hostKeyPub)
	if err := os.WriteFile(knownHosts, []byte(khLine), 0o600); err != nil {
		t.Fatalf("WriteFile(known_hosts): %v", err)
	}
	cfgYAML := fmt.Sprintf(`version: 2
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
  hosts:
    h-a:
      address: 127.0.0.1
      port: %s
  identities:
    id-a:
      user: %s
      auth:
        kind: private_key
        key_paths:
          - %q
  nodes:
    node-a:
      host: h-a
      identity: id-a
`, filepath.ToSlash(knownHosts), targetPort, sb.username, filepath.ToSlash(sb.userKey))
	if err := os.WriteFile(filepath.Join(xopsHome, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("WriteFile(config.yaml): %v", err)
	}
	t.Setenv("HOME", homeDir)
	t.Setenv("XOPS_HOME", xopsHome)
	t.Setenv("XOPS_LANG", "en")
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Setenv("SSH_ASKPASS", "")
	return homeDir, xopsHome
}

type dropCapableTCPProxy struct {
	ln       net.Listener
	upstream string
	nursery  *conc.Nursery
	port     string

	mu        sync.Mutex
	conns     map[net.Conn]struct{}
	closeOnce sync.Once
}

func startDropCapableTCPProxy(t *testing.T, upstream string) *dropCapableTCPProxy {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen(proxy): %v", err)
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("SplitHostPort(proxy): %v", err)
	}
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("NewNursery(proxy): %v", err)
	}
	p := &dropCapableTCPProxy{
		ln: ln, upstream: upstream, nursery: n, port: port,
		conns: make(map[net.Conn]struct{}),
	}
	if err := n.Go(func(context.Context) error { p.acceptLoop(); return nil }); err != nil {
		_ = ln.Close()
		_ = n.Close()
		t.Fatalf("proxy.acceptLoop: %v", err)
	}
	t.Cleanup(p.Close)
	return p
}

func (p *dropCapableTCPProxy) acceptLoop() {
	for {
		cli, err := p.ln.Accept()
		if err != nil {
			return
		}
		_ = p.nursery.Go(func(context.Context) error { p.bridge(cli); return nil })
	}
}

func (p *dropCapableTCPProxy) bridge(cli net.Conn) {
	var d net.Dialer
	up, err := d.DialContext(context.Background(), "tcp", p.upstream)
	if err != nil {
		_ = cli.Close()
		return
	}
	p.track(cli, up)
	defer p.untrackAndClose(cli, up)
	_ = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(context.Context) error {
			_, _ = io.Copy(up, cli)
			_ = up.Close()
			return nil
		})
		_, _ = io.Copy(cli, up)
		_ = cli.Close()
		return nil
	})
}

func (p *dropCapableTCPProxy) track(cs ...net.Conn) {
	p.mu.Lock()
	for _, c := range cs {
		p.conns[c] = struct{}{}
	}
	p.mu.Unlock()
}

func (p *dropCapableTCPProxy) untrackAndClose(cs ...net.Conn) {
	p.mu.Lock()
	for _, c := range cs {
		delete(p.conns, c)
		_ = c.Close()
	}
	p.mu.Unlock()
}

func (p *dropCapableTCPProxy) DropAll() {
	p.mu.Lock()
	for c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
}

func (p *dropCapableTCPProxy) Close() {
	p.closeOnce.Do(func() {
		_ = p.ln.Close()
		p.DropAll()
		_ = p.nursery.Close()
	})
}

type lockedSyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedSyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedSyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
