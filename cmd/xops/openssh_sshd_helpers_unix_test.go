//go:build unix

package main_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
)

// newShortIsolatedEnv 在 /tmp 短前缀目录内创建完全隔离的 HOME / .ssh / XOPS_HOME，
// 避免长子测试名叠加 XOPS_HOME/run/detach-handshake-*.sock 触及 Unix 107B sun_path 上限。
func newShortIsolatedEnv(t *testing.T) isolatedTestEnv {
	t.Helper()
	rootFS := osfs.NewScopedRootFS()
	parent := os.TempDir()
	if len(parent) >= 40 {
		parent = "/tmp"
	}
	rawDir, err := os.MkdirTemp(parent, "xe-")
	if err != nil {
		t.Fatalf("MkdirTemp(xe-): %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rawDir) })

	tmpDir, err := pathalg.ParseLocalDir(rawDir)
	if err != nil {
		t.Fatalf("ParseLocalDir(%s): %v", rawDir, err)
	}
	homeDir, err := tmpDir.JoinComponent("h")
	if err != nil {
		t.Fatalf("JoinComponent(h): %v", err)
	}
	sshDir, err := homeDir.JoinComponent(".ssh")
	if err != nil {
		t.Fatalf("JoinComponent(.ssh): %v", err)
	}
	xopsHome, err := tmpDir.JoinComponent("x")
	if err != nil {
		t.Fatalf("JoinComponent(x): %v", err)
	}
	for _, d := range []pathalg.LocalDir{homeDir, sshDir, xopsHome} {
		if err := rootFS.EnsureRoot(d, 0o700); err != nil {
			t.Fatalf("EnsureRoot(%s, 0700): %v", d, err)
		}
	}
	nativeHome := filepath.FromSlash(homeDir.String())
	nativeXops := filepath.FromSlash(xopsHome.String())
	env := mergeEnv(os.Environ(), map[string]string{
		"HOME":                nativeHome,
		"USERPROFILE":         nativeHome,
		"XOPS_HOME":           nativeXops,
		"XOPS_E2E_ENV":        "hello-v2",
		"XOPS_LANG":           "en",
		"SSH_AUTH_SOCK":       "",
		"SSH_ASKPASS":         "",
		"SSH_ASKPASS_REQUIRE": "",
	})
	return isolatedTestEnv{
		homeDir:  homeDir,
		sshDir:   sshDir,
		xopsHome: xopsHome,
		env:      env,
	}
}

// runCompiledXopsNoTTY 在全新独立会话（Setsid=true，无控制终端 /dev/tty）中执行编译好的 xops，
// 防止测试宿主机的控制终端泄露给被测进程（用于无头 SSH_ASKPASS 与 Vault 拒绝 askpass 验证）。
func runCompiledXopsNoTTY(
	ctx context.Context,
	binPath string,
	env []string,
	stdin io.Reader,
	args ...string,
) (stdout, stderr string, exitCode int, err error) {
	cmd := exec.CommandContext(ctx, binPath, args...)
	cmd.Env = env
	cmd.Stdin = stdin
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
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

// seedPassphraseOfflineVault 在隔离 XOPS_HOME 中初始化受主口令保护的离线凭据库，
// 写入指定凭据条目并立即 Lock，使其处于真实锁定态供脱离/交互与 SSH_ASKPASS 隔离测试使用。
func seedPassphraseOfflineVault(
	t *testing.T,
	iso isolatedTestEnv,
	dirName, storeName, masterPass, itemName, itemSecret string,
) {
	t.Helper()
	ctx := context.Background()
	rootFS := osfs.NewScopedRootFS()
	vaultDir, err := iso.xopsHome.JoinComponent(dirName)
	if err != nil {
		t.Fatalf("JoinComponent(%s): %v", dirName, err)
	}
	if err := rootFS.EnsureRoot(vaultDir, 0o700); err != nil {
		t.Fatalf("EnsureRoot(%s): %v", dirName, err)
	}
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:   rootFS,
		RootDir:    vaultDir,
		Entropy:    sys.NewCryptoEntropy(),
		Clock:      sys.NewSystemClock(),
		StoreNames: []string{storeName},
		UnlockMode: offline.UnlockModePassphrase,
	})
	if err != nil {
		t.Fatalf("offline.NewVault: %v", err)
	}
	defer func() { _ = v.Lock(context.Background()) }()
	if err := secret.WithBytes([]byte(masterPass), func(passBox *secret.SecretBox) error {
		return v.Init(ctx, passBox)
	}); err != nil {
		t.Fatalf("offline.Vault.Init: %v", err)
	}
	ref, err := secret.NewRef(storeName, itemName)
	if err != nil {
		t.Fatalf("secret.NewRef: %v", err)
	}
	if err := secret.WithBytes([]byte(itemSecret), func(secBox *secret.SecretBox) error {
		return v.PutAndVerify(ctx, ref, secBox)
	}); err != nil {
		t.Fatalf("offline.Vault.PutAndVerify: %v", err)
	}
}

// runInRealPTY 借助 python3 标准库 pty 在真实控制终端中运行目标命令，支持初始窗口尺寸、
// 延迟触发 TIOCSWINSZ+SIGWINCH 变更与按触发串向 PTY 写入交互输入（如解锁口令）。
func runInRealPTY(
	t *testing.T,
	python3Bin string,
	env []string,
	initRows, initCols int,
	resizeAfter string,
	newRows, newCols int,
	sendAfter string,
	sendPayload string,
	argv []string,
) (output string, exitCode int) {
	t.Helper()
	if python3Bin == "" {
		t.Skip("本机缺少 python3，跳过真实 PTY 驱动子测试")
	}
	script := `
import fcntl, os, pty, select, signal, struct, subprocess, sys, termios, time

init_rows, init_cols = int(sys.argv[1]), int(sys.argv[2])
resize_after = sys.argv[3]
new_rows, new_cols = int(sys.argv[4]), int(sys.argv[5])
send_after = sys.argv[6]
send_payload = sys.argv[7]
cmd = sys.argv[8:]

master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", init_rows, init_cols, 0, 0))

def preexec():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, preexec_fn=preexec, close_fds=True)
os.close(slave)

buf = bytearray()
resized = False
sent = False
deadline = time.monotonic() + 20.0

while True:
    rem = deadline - time.monotonic()
    if rem <= 0:
        proc.kill()
        break
    r, _, _ = select.select([master], [], [], min(0.1, rem))
    if master in r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf.extend(chunk)
        text = buf.decode("utf-8", errors="replace")
        if resize_after and not resized and resize_after in text:
            resized = True
            fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", new_rows, new_cols, 0, 0))
            try:
                os.killpg(proc.pid, signal.SIGWINCH)
            except OSError:
                pass
        if send_after and not sent and send_after in text:
            sent = True
            os.write(master, send_payload.encode("utf-8"))
    elif proc.poll() is not None:
        break

os.close(master)
rc = proc.wait(timeout=5)
sys.stdout.buffer.write(buf)
sys.stdout.flush()
sys.exit(rc if rc >= 0 else 128 - rc)
`
	pyArgs := []string{
		"-c", script,
		strconv.Itoa(initRows), strconv.Itoa(initCols),
		resizeAfter, strconv.Itoa(newRows), strconv.Itoa(newCols),
		sendAfter, sendPayload,
	}
	pyArgs = append(pyArgs, argv...)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	out, errOut, code, err := runCmdWithEnv(ctx, env, nil, python3Bin, pyArgs...)
	if err != nil {
		t.Fatalf("python3 PTY 驱动执行异常: err=%v stdout=%q stderr=%q", err, out, errOut)
	}
	return out, code
}

// dialSOCKS5Connect 完成 SOCKS5 无认证握手 + IPv4 CONNECT；若 verifyEcho 为 true 则收发回显载荷校验数据面。
func dialSOCKS5Connect(t *testing.T, network, proxyAddr, targetAddr string, verifyEcho bool) byte {
	t.Helper()
	ip4, portNum := parseIPv4HostPort(t, targetAddr)
	var d net.Dialer
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, network, proxyAddr)
	if err != nil {
		t.Fatalf("连接 SOCKS5 代理 %s://%s 失败: %v", network, proxyAddr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))

	socks5NoAuthHandshake(t, conn)
	req := []byte{0x05, 0x01, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(portNum >> 8), byte(portNum)}
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("写入 SOCKS5 CONNECT 失败: %v", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		t.Fatalf("读取 SOCKS5 应答头失败: %v", err)
	}
	discardSOCKS5BoundAddr(t, conn, head[3])
	if verifyEcho && head[1] == 0x00 {
		verifySOCKS5Echo(t, conn)
	}
	return head[1]
}

func parseIPv4HostPort(t *testing.T, targetAddr string) (net.IP, uint16) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		t.Fatalf("SplitHostPort(%s): %v", targetAddr, err)
	}
	ip4 := net.ParseIP(host).To4()
	if ip4 == nil {
		t.Fatalf("期望 IPv4 目标地址，实际=%s", targetAddr)
	}
	var portNum uint16
	if _, err := fmt.Sscanf(portStr, "%d", &portNum); err != nil {
		t.Fatalf("解析端口 %s 失败: %v", portStr, err)
	}
	return ip4, portNum
}

func socks5NoAuthHandshake(t *testing.T, conn net.Conn) {
	t.Helper()
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("写入 SOCKS5 greeting 失败: %v", err)
	}
	greetResp := make([]byte, 2)
	if _, err := io.ReadFull(conn, greetResp); err != nil || greetResp[0] != 0x05 || greetResp[1] != 0x00 {
		t.Fatalf("SOCKS5 greeting 失败: resp=%x err=%v", greetResp, err)
	}
}

func verifySOCKS5Echo(t *testing.T, conn net.Conn) {
	t.Helper()
	const msg = "unix-socks5-echo-ok\n"
	if _, err := io.WriteString(conn, msg); err != nil {
		t.Fatalf("写入 SOCKS5 回显载荷失败: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != msg {
		t.Fatalf("SOCKS5 回显失配: got=%q want=%q err=%v", string(got), msg, err)
	}
}

func discardSOCKS5BoundAddr(t *testing.T, r io.Reader, atyp byte) {
	t.Helper()
	var n int
	switch atyp {
	case 0x01:
		n = 4 + 2
	case 0x04:
		n = 16 + 2
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			t.Fatalf("读取 SOCKS5 域名长度失败: %v", err)
		}
		n = int(lb[0]) + 2
	default:
		t.Fatalf("未知 SOCKS5 ATYP: 0x%02x", atyp)
	}
	if _, err := io.ReadFull(r, make([]byte, n)); err != nil {
		t.Fatalf("读取 SOCKS5 绑定地址失败: %v", err)
	}
}

// waitForBufferContains 轮询并发安全日志缓冲区直至出现目标子串或超时失败。
func waitForBufferContains(t *testing.T, buf *lockedBytesBuffer, substr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		if strings.Contains(buf.String(), substr) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待进程日志包含 %q 超时，当前日志:\n%s", substr, buf.String())
		}
		<-ticker.C
	}
}

// normalizeSSHGDumpVal 归一化 ssh -G 输出中的布尔值别名以便与原生 OpenSSH 文本差分。
func normalizeSSHGDumpVal(key, val string) string {
	if key == "stricthostkeychecking" {
		switch val {
		case "true":
			return "yes"
		case "false":
			return "no"
		}
	}
	return val
}

// parseSSHConfigDump 将 OpenSSH 风格全小写 `key value` 文本解析为键到首个值的映射。
func parseSSHConfigDump(raw string) map[string]string {
	m := make(map[string]string)
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		if _, exists := m[k]; !exists {
			m[k] = strings.TrimSpace(v)
		}
	}
	return m
}

// assertSSHConfigDump52Options 校验文本 ssh -G 精确包含 ADR-021 全部 52 项选项且剔除 5 项 canonicalize*。
func assertSSHConfigDump52Options(t *testing.T, refMap, gotMap map[string]string) {
	t.Helper()
	if len(gotMap) != 52 {
		t.Fatalf("ADR-021 xops ssh -G 期望精确输出 52 项选项，实际=%d", len(gotMap))
	}
	for _, key := range []string{
		"hostname", "port", "user", "forwardagent", "identitiesonly",
		"stricthostkeychecking", "serveraliveinterval", "serveralivecountmax",
	} {
		wantVal := normalizeSSHGDumpVal(key, refMap[key])
		gotVal := normalizeSSHGDumpVal(key, gotMap[key])
		if wantVal != gotVal {
			t.Fatalf("ssh -G 字段 %q 与真实 OpenSSH 失配: got=%q want=%q (raw got=%q ref=%q)",
				key, gotVal, wantVal, gotMap[key], refMap[key])
		}
	}
	for _, dropped := range []string{
		"canonicalizehostname", "canonicaldomains", "canonicalizemaxdots",
		"canonicalizefallbacklocal", "canonicalizepermittedcnames",
	} {
		if _, exists := gotMap[dropped]; exists {
			t.Fatalf("ADR-021 ssh -G 不应再输出已删除字段 %q", dropped)
		}
	}
}

// assertSSHConfigDumpJSON52 校验 `ssh -G --json` 精确输出 52 项选项、origin=ad_hoc 且零 canonicalize* 残留。
func assertSSHConfigDumpJSON52(t *testing.T, raw string) {
	t.Helper()
	var parsed struct {
		OK          bool                `json:"ok"`
		Origin      string              `json:"origin"`
		OptionCount int                 `json:"option_count"`
		Entries     []map[string]any    `json:"entries"`
		Options     map[string][]string `json:"options"`
	}
	if err := jsonv2.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("Unmarshal ssh -G --json 失败: %v raw=%q", err, raw)
	}
	if !parsed.OK || parsed.Origin != "ad_hoc" || parsed.OptionCount != 52 || len(parsed.Entries) != 52 || len(parsed.Options) != 52 {
		t.Fatalf("ssh -G --json 52 项契约失配: ok=%v origin=%q count=%d entries=%d options=%d",
			parsed.OK, parsed.Origin, parsed.OptionCount, len(parsed.Entries), len(parsed.Options))
	}
	for _, dropped := range []string{
		"canonicalizehostname", "canonicaldomains", "canonicalizemaxdots",
		"canonicalizefallbacklocal", "canonicalizepermittedcnames",
	} {
		if _, exists := parsed.Options[dropped]; exists {
			t.Fatalf("ssh -G --json 不应包含已删除字段 %q", dropped)
		}
	}
}
