//go:build unix

package main_test

import (
	"context"
	"crypto/rand"
	jsonv2 "encoding/json/v2"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
)

const paritySudoPass = "SudoSandboxPass!2026"

// paritySSHDSandbox 封装带隔离 fakeBin PATH 注入的本地 127.0.0.1 真实 sshd 沙箱实例。
type paritySSHDSandbox struct {
	*realSSHDSandbox
	fakeBinDir string
	workDir    string
}

// startParitySSHDSandbox 启动带 SetEnv PATH 与 PermitRootLogin prohibit-password 的本地真实 sshd 沙箱。
func startParitySSHDSandbox(t *testing.T, tools realOpenSSHTools) *paritySSHDSandbox {
	t.Helper()
	rootDir := t.TempDir()
	fakeBinDir := filepath.Join(rootDir, "fakebin")
	workDir := filepath.Join(rootDir, "work")
	for _, d := range []string{fakeBinDir, workDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("MkdirAll(%s): %v", d, err)
		}
	}
	hostKey := filepath.Join(rootDir, "ssh_host_ed25519_key")
	userKey := filepath.Join(rootDir, "id_ed25519")
	runToolChecked(t, tools.keygenBin, "-q", "-t", "ed25519", "-N", "", "-f", hostKey)
	runToolChecked(t, tools.keygenBin, "-q", "-t", "ed25519", "-N", "", "-f", userKey)

	userPub := mustReadTrimmedFile(t, userKey+".pub")
	hostKeyPub := mustReadTrimmedFile(t, hostKey+".pub")
	authKeys := filepath.Join(rootDir, "authorized_keys")
	if err := os.WriteFile(authKeys, []byte(userPub+"\n"), 0o600); err != nil {
		t.Fatalf("写入 authorized_keys 失败: %v", err)
	}

	addr := reserveFreeLoopbackAddr(t)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	cfgPath := filepath.Join(rootDir, "sshd_config")
	pidPath := filepath.Join(rootDir, "sshd.pid")
	setPath := fakeBinDir + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	cfgContent := fmt.Sprintf(`Port %s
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
AllowTcpForwarding yes
Subsystem sftp internal-sftp
SetEnv PATH=%s SHELL=/bin/sh
LogLevel INFO
`, port, hostKey, authKeys, pidPath, setPath)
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
		t.Fatalf("启动 parity sshd 失败: %v", err)
	}
	base := &realSSHDSandbox{
		tools:      tools,
		rootDir:    rootDir,
		port:       port,
		addr:       addr,
		hostKeyPub: hostKeyPub,
		userKey:    userKey,
		authKeys:   authKeys,
		sftpDir:    workDir,
		cmd:        cmd,
		logFile:    logFile,
		logPath:    logPath,
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("parity sshd.log:\n%s", base.readLogs())
		}
	})
	t.Cleanup(base.Close)
	waitForSSHBanner(t, addr, 10*time.Second, base.readLogs)
	return &paritySSHDSandbox{
		realSSHDSandbox: base,
		fakeBinDir:      fakeBinDir,
		workDir:         workDir,
	}
}

// installFakeSudo 在沙箱 fakebin 目录写入校验 -S 口令、注入前置 MOTD 噪音并提供确定性交互壳的 fake sudo。
func installFakeSudo(t *testing.T, fakeBinDir, expectedPass string) {
	t.Helper()
	fakeShell := filepath.Join(fakeBinDir, "fake_login_sh")
	fakeShellBody := "#!/bin/sh\nexport PS1='XOPS_PRIV_READY> '\nexec /bin/sh\n"
	if err := os.WriteFile(fakeShell, []byte(fakeShellBody), 0o700); err != nil {
		t.Fatalf("写入 fake_login_sh 失败: %v", err)
	}
	script := fmt.Sprintf(`#!/bin/sh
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
if [ "$READ_STDIN" -eq 1 ]; then
  printf '%%s' "$PROMPT" >&2
  IFS= read -r pw || exit 1
  pw=$(printf '%%s' "$pw" | tr -d '\r')
  if [ "$pw" != '%s' ]; then
    printf 'Sorry, try again.\n' >&2
    exit 1
  fi
fi
printf 'MOTD-STDERR-NOISE: parity-sandbox\n' >&2
case "$*" in
  *XOPS_PRIV_SFTP_READY*|*'exec "${SHELL:-/bin/sh}" -l'*)
    printf 'MOTD-STDOUT-NOISE: welcome-before-ready\n'
    ;;
esac
export XOPS_FAKE_SUDO_USER="$TARGET_USER"
export SHELL='%s'
exec "$@"
`, expectedPass, fakeShell)
	sudoPath := filepath.Join(fakeBinDir, "sudo")
	if err := os.WriteFile(sudoPath, []byte(script), 0o700); err != nil {
		t.Fatalf("写入 fake sudo 失败: %v", err)
	}
}

// lookupHostSFTPServer 按 ADR-020 标准 7 路径顺序查找本机真实 sftp-server 二进制。
func lookupHostSFTPServer() string {
	return lookupBinary("sftp-server",
		"/usr/lib/openssh/sftp-server",
		"/usr/libexec/openssh/sftp-server",
		"/usr/libexec/sftp-server",
		"/usr/local/libexec/sftp-server",
		"/opt/homebrew/libexec/sftp-server",
		"/usr/lib/ssh/sftp-server",
	)
}

// seedParityKeyFileVault 在隔离 XOPS_HOME 中初始化 key_file 模式离线凭据库并写入初始条目。
func seedParityKeyFileVault(t *testing.T, iso isolatedTestEnv, storeDir, storeName, keyName string, items map[string]string) string {
	t.Helper()
	ctx := context.Background()
	rootFS := osfs.NewScopedRootFS()
	keyBytes := make([]byte, offline.KeyFileBytes)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	keyPath := writeRootFile(t, iso.xopsHome, keyName, keyBytes)
	keyDest, err := pathalg.ParseLocalRootedDest(keyName)
	if err != nil {
		t.Fatalf("ParseLocalRootedDest: %v", err)
	}
	vaultDir, err := iso.xopsHome.JoinComponent(storeDir)
	if err != nil {
		t.Fatalf("JoinComponent(%s): %v", storeDir, err)
	}
	if err := rootFS.EnsureRoot(vaultDir, 0o700); err != nil {
		t.Fatalf("EnsureRoot(%s): %v", storeDir, err)
	}
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:   rootFS,
		RootDir:    vaultDir,
		Entropy:    sys.NewCryptoEntropy(),
		Clock:      sys.NewSystemClock(),
		StoreNames: []string{storeName},
		UnlockMode: offline.UnlockModeKeyFile,
		KeyFile:    offline.KeyFileSpec{RootDir: iso.xopsHome, FileName: keyDest},
	})
	if err != nil {
		t.Fatalf("offline.NewVault: %v", err)
	}
	defer func() { _ = v.Lock(context.Background()) }()
	if err := v.InitWithKeyFile(ctx); err != nil {
		t.Fatalf("InitWithKeyFile: %v", err)
	}
	for name, val := range items {
		ref, rErr := secret.NewRef(storeName, name)
		if rErr != nil {
			t.Fatalf("secret.NewRef(%s/%s): %v", storeName, name, rErr)
		}
		if pErr := secret.WithBytes([]byte(val), func(box *secret.SecretBox) error {
			return v.PutAndVerify(ctx, ref, box)
		}); pErr != nil {
			t.Fatalf("PutAndVerify(%s): %v", name, pErr)
		}
	}
	return keyPath
}

// writeParityTwoNodeConfig 写入包含两个指向同一本地 sshd 沙箱节点的 config.yaml（含离线 key_file 库）。
func writeParityTwoNodeConfig(t *testing.T, iso isolatedTestEnv, sb *paritySSHDSandbox, knownHosts, keyFilePath string) {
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
    h-b:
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
      tags:
        - web
    node-b:
      host: h-b
      identity: id-a
      tags:
        - web
        - canary
`, filepath.ToSlash(keyFilePath), filepath.ToSlash(knownHosts), sb.port, sb.port, sb.tools.username, filepath.ToSlash(sb.userKey))
	writeXopsConfigYAML(t, iso, cfg)
}

// runScriptedPTY 使用 python3 pty.openpty 按序等待显式触发串并写入交互输入（零盲等）。
func runScriptedPTY(t *testing.T, python3Bin string, env []string, steps [][2]string, argv []string) (string, int) {
	t.Helper()
	if python3Bin == "" {
		t.Skip("本机缺少 python3，跳过真实 PTY 驱动测试")
	}
	stepsJSON, err := jsonv2.Marshal(steps)
	if err != nil {
		t.Fatalf("jsonv2.Marshal(steps): %v", err)
	}
	script := `
import fcntl, json, os, pty, select, struct, subprocess, sys, termios, time

steps = json.loads(sys.argv[1])
cmd = sys.argv[2:]
master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 120, 0, 0))

def preexec():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, preexec_fn=preexec, close_fds=True)
os.close(slave)

buf = bytearray()
idx = 0
scan_pos = 0
deadline = time.monotonic() + 25.0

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
        while idx < len(steps):
            trig, payload = steps[idx]
            pos = text.find(trig, scan_pos)
            if pos == -1:
                break
            scan_pos = pos + len(trig)
            idx += 1
            if payload:
                os.write(master, payload.encode("utf-8"))
    elif proc.poll() is not None:
        break

os.close(master)
rc = proc.wait(timeout=5)
sys.stdout.buffer.write(buf)
sys.stdout.flush()
sys.exit(rc if rc >= 0 else 128 - rc)
`
	pyArgs := append([]string{"-c", script, string(stepsJSON)}, argv...)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, errOut, code, runErr := runCmdWithEnv(ctx, env, nil, python3Bin, pyArgs...)
	if runErr != nil {
		t.Fatalf("python3 scripted PTY 执行异常: err=%v stdout=%q stderr=%q", runErr, out, errOut)
	}
	return out, code
}

type ptyPrequeuedResult struct {
	Output         string `json:"output"`
	RemainingInput string `json:"remaining_input"`
	Code           int    `json:"code"`
	TimedOut       bool   `json:"timed_out"`
}

// runPTYPrequeuedInput 在真实控制终端中预写入待读取输入字节至从端缓冲队列（主端全程保持打开），
// 执行目标命令并在其退出后非阻塞读取剩余未消费字节，用于验证 `-n` 绝不抢占本机 PTY 标准输入。
func runPTYPrequeuedInput(t *testing.T, python3Bin string, env []string, prequeued string, argv []string) ptyPrequeuedResult {
	t.Helper()
	if python3Bin == "" {
		t.Skip("本机缺少 python3，跳过真实 PTY 驱动测试")
	}
	script := `
import fcntl, json, os, pty, select, struct, subprocess, sys, termios, time

prequeued = sys.argv[1]
cmd = sys.argv[2:]
master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 120, 0, 0))
keep_slave = os.dup(slave)

orig_attr = termios.tcgetattr(slave)
noecho = list(orig_attr)
noecho[3] = noecho[3] & ~termios.ECHO
termios.tcsetattr(slave, termios.TCSANOW, noecho)
if prequeued:
    os.write(master, prequeued.encode("utf-8"))
termios.tcsetattr(slave, termios.TCSANOW, orig_attr)

def preexec():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, preexec_fn=preexec, close_fds=True)
os.close(slave)

buf = bytearray()
timed_out = False
deadline = time.monotonic() + 20.0
while True:
    rem = deadline - time.monotonic()
    if rem <= 0:
        timed_out = True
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
    elif proc.poll() is not None:
        break

while True:
    r, _, _ = select.select([master], [], [], 0.05)
    if master not in r:
        break
    try:
        chunk = os.read(master, 4096)
    except OSError:
        break
    if not chunk:
        break
    buf.extend(chunk)

rc = proc.wait(timeout=5)
flags = fcntl.fcntl(keep_slave, fcntl.F_GETFL)
fcntl.fcntl(keep_slave, fcntl.F_SETFL, flags | os.O_NONBLOCK)
rem_buf = bytearray()
while True:
    try:
        chunk = os.read(keep_slave, 4096)
    except OSError:
        break
    if not chunk:
        break
    rem_buf.extend(chunk)

os.close(keep_slave)
os.close(master)
payload = {
    "output": buf.decode("utf-8", errors="replace"),
    "remaining_input": rem_buf.decode("utf-8", errors="replace"),
    "code": rc if rc >= 0 else 128 - rc,
    "timed_out": timed_out,
}
sys.stdout.write(json.dumps(payload))
sys.stdout.flush()
`
	pyArgs := append([]string{"-c", script, prequeued}, argv...)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	out, errOut, code, runErr := runCmdWithEnv(ctx, env, nil, python3Bin, pyArgs...)
	if runErr != nil || code != 0 {
		t.Fatalf("python3 PTY 预排队输入驱动失败: code=%d err=%v stdout=%q stderr=%q", code, runErr, out, errOut)
	}
	var res ptyPrequeuedResult
	if uErr := jsonv2.Unmarshal([]byte(out), &res); uErr != nil {
		t.Fatalf("解码 PTY 预排队输入结果失败: err=%v raw=%q", uErr, out)
	}
	return res
}
