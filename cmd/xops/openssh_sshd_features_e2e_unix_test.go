//go:build unix

package main_test

import (
	"bytes"
	"context"
	"encoding/binary"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testRealOpenSSHAuthAndForwarding(t *testing.T, sb *realSSHDSandbox, binPath string) {
	t.Run("ForwardAgent_DefaultDisabledAndCustomSocket", func(t *testing.T) {
		assertRealSSHForwardAgentMatrix(t, sb, binPath)
	})
	t.Run("IdentitiesOnlyAndCertificateAuth", func(t *testing.T) {
		assertRealSSHCertificateAuth(t, sb, binPath)
	})
	t.Run("StdioForward_W", func(t *testing.T) {
		assertRealSSHDirectStdioForward(t, sb, binPath)
	})
	t.Run("ReverseDynamicSOCKS5_LoopbackSSRFDenied", func(t *testing.T) {
		assertRealSSHReverseDynamicSOCKS5(t, sb, binPath)
	})
	t.Run("UnixDomainSOCKS5_D", func(t *testing.T) {
		assertRealSSHUnixDynamicSOCKS5(t, sb, binPath)
	})
	t.Run("SubsystemSFTP_DashSAndReadWrite", func(t *testing.T) {
		assertRealSSHSubsystemSFTP(t, sb, binPath)
	})
}

func assertRealSSHForwardAgentMatrix(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	// 分别启动两个独立 ssh-agent：defaultAgent 载入 userKey，customAgent 载入 certKey，用于区分究竟转发了哪条代理套接字。
	defaultAgent := startRealSSHAgent(t, sb.tools, sb.userKey)
	customAgent := startRealSSHAgent(t, sb.tools, sb.certKey)
	certPub := strings.Fields(mustReadTrimmedFile(t, sb.certKey+".pub"))[1]
	userPub := strings.Fields(mustReadTrimmedFile(t, sb.userKey+".pub"))[1]

	env := mergeEnv(iso.env, map[string]string{"SSH_AUTH_SOCK": defaultAgent})
	common := []string{
		"ssh", "-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + knownHosts,
	}

	// 1. -A 转发默认 ssh-agent（远端 ssh-add -L 包含 userPub）。
	argsA := append(append([]string(nil), common...), "-A", "127.0.0.1", "ssh-add -L")
	stdout, stderr, code, err := runCompiledXops(binPath, env, nil, argsA...)
	if err != nil || code != 0 || !strings.Contains(stdout, userPub) {
		t.Fatalf("-A 转发默认 ssh-agent 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	// 2. -a 禁用代理转发（远端无 SSH_AUTH_SOCK）。
	argsNo := append(append([]string(nil), common...), "-a", "127.0.0.1", `test -z "${SSH_AUTH_SOCK:-}" && echo no-agent-ok`)
	stdout, stderr, code, err = runCompiledXops(binPath, env, nil, argsNo...)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "no-agent-ok" {
		t.Fatalf("-a 禁用代理转发失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	// 3. -o ForwardAgent=<customAgent> 转发指定自定义代理套接字（远端 ssh-add -L 仅见 certPub，不见 userPub）。
	argsCustom := append(append([]string(nil), common...), "-o", "ForwardAgent="+customAgent, "127.0.0.1", "ssh-add -L")
	stdout, stderr, code, err = runCompiledXops(binPath, env, nil, argsCustom...)
	if err != nil || code != 0 || !strings.Contains(stdout, certPub) || strings.Contains(stdout, userPub) {
		t.Fatalf("-o ForwardAgent=<path> 自定义代理转发失配: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
}

func assertRealSSHCertificateAuth(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	// certKey.pub 未写入 authorized_keys，仅 CA 公钥配置在 TrustedUserCAKeys；
	// 仅当 xops 自动发现同目录 <key>-cert.pub 并在 IdentitiesOnly=yes 下呈递真实证书时方可通过 OpenSSH 10.6p2 认证。
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil,
		"ssh", "-p", sb.port, "-l", sb.tools.username, "-i", sb.certKey,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
		"127.0.0.1", "echo cert-auth-ok",
	)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "cert-auth-ok" {
		t.Fatalf("IdentitiesOnly=yes + -cert.pub 自动证书认证失败: code=%d err=%v stdout=%q stderr=%q",
			code, err, stdout, stderr)
	}
}

func assertRealSSHDirectStdioForward(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	echoAddr := startTCPEchoServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	stdout, stderr, code, err := runCmdWithEnv(ctx, iso.env, strings.NewReader("direct-stdio-payload\n"),
		binPath, "ssh", "-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
		"-W", echoAddr, "127.0.0.1",
	)
	if err != nil || code != 0 || !strings.Contains(stdout, "direct-stdio-payload") {
		t.Fatalf("直连 -W Stdio Forward 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
}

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

func assertRealSSHReverseDynamicSOCKS5(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	echoAddr := startTCPEchoServer(t)
	revAddr := reserveFreeLoopbackAddr(t)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath,
		"ssh", "-v", "-N", "-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
		"-R", revAddr, "127.0.0.1",
	)
	cmd.Env = iso.env
	logs := &lockedBytesBuffer{}
	cmd.Stdout = logs
	cmd.Stderr = logs
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动 -R 反向动态 SOCKS5 失败: %v", err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("reverse-socks5 logs:\n%s", logs.String())
		}
	})
	t.Cleanup(func() { stopProcessCleanly(cmd) })

	// 必须等待客户端 StartForward 完成（x/crypto/ssh c.forwards.add 注册完毕）再发起 SOCKS5 建连，
	// 否则仅探测到 sshd listen() 成功时拨号，可能抢在 c.forwards.add 前触发 forwarded-tcpip 竞态拒连（EOF）。
	waitForBufferContains(t, logs, "forward started", 10*time.Second)
	// 向远端反向动态 SOCKS5 监听端口发起对回环地址 echoAddr 的 CONNECT 请求：
	// 默认 SSRF 策略必须拦截回环目标，返回 SOCKS5 拒绝码（0x02 ruleset）而非放行连通。
	replyCode := dialSOCKS5Connect(t, "tcp", revAddr, echoAddr, false)
	if replyCode == 0x00 {
		t.Fatalf("-R 反向动态 SOCKS5 默认必须拒绝回环 SSRF 目标 %s，实际却返回成功 0x00", echoAddr)
	}
}

func assertRealSSHUnixDynamicSOCKS5(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	echoAddr := startTCPEchoServer(t)
	socksPath := shortE2EMuxSocketPath(t, "socks.sock")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath,
		"ssh", "-N", "-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
		"-D", socksPath, "127.0.0.1",
	)
	cmd.Env = iso.env
	logs := &lockedBytesBuffer{}
	cmd.Stdout = logs
	cmd.Stderr = logs
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动 -D Unix SOCKS5 失败: %v", err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("unix-socks5 logs:\n%s", logs.String())
		}
	})
	t.Cleanup(func() { stopProcessCleanly(cmd) })

	waitForUnixSocket(t, socksPath, 10*time.Second)
	replyCode := dialSOCKS5Connect(t, "unix", socksPath, echoAddr, true)
	if replyCode != 0x00 {
		t.Fatalf("-D Unix SOCKS5 连接回显目标失败: reply=0x%02x logs=%s", replyCode, logs.String())
	}
}

func assertRealSSHSubsystemSFTP(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)

	// 1. xops ssh -s <host> sftp：保持 stdin 打开直至收到真实 internal-sftp 的 SSH_FXP_VERSION (type=2) 帧再关闭 stdin。
	var initPkt bytes.Buffer
	_ = binary.Write(&initPkt, binary.BigEndian, uint32(5))
	initPkt.WriteByte(1) // SSH_FXP_INIT
	_ = binary.Write(&initPkt, binary.BigEndian, uint32(3))

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath,
		"ssh", "-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
		"-s", "127.0.0.1", "sftp",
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
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动 ssh -s sftp 失败: %v", err)
	}
	if _, err := stdinPipe.Write(initPkt.Bytes()); err != nil {
		_ = stdinPipe.Close()
		_ = cmd.Wait()
		t.Fatalf("写入 SSH_FXP_INIT 失败: %v", err)
	}
	hdr := make([]byte, 9)
	if _, err := io.ReadFull(stdoutPipe, hdr); err != nil {
		_ = stdinPipe.Close()
		_ = cmd.Wait()
		t.Fatalf("读取 ssh -s sftp SSH_FXP_VERSION 失败: err=%v stderr=%q", err, errBuf.String())
	}
	_ = stdinPipe.Close()
	_, _ = io.Copy(io.Discard, stdoutPipe)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("ssh -s sftp 退出失败: err=%v stderr=%q", err, errBuf.String())
	}
	if hdr[4] != 2 {
		t.Fatalf("ssh -s sftp 期望 SSH_FXP_VERSION (type=2)，实际=%x", hdr)
	}

	// 2. xops sftp write + read 实测真实 internal-sftp。
	remoteFile := filepath.ToSlash(filepath.Join(sb.sftpDir, "direct-sftp.txt"))
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, strings.NewReader("real-sshd-internal-sftp"),
		"sftp", "write", "-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
		"127.0.0.1", remoteFile,
	)
	if err != nil || code != 0 {
		t.Fatalf("直连 sftp write 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil,
		"sftp", "read", "-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
		"127.0.0.1", remoteFile,
	)
	if err != nil || code != 0 || stdout != "real-sshd-internal-sftp" {
		t.Fatalf("直连 sftp read 失配: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
}

func testRealOpenSSHDiagDiffAskpassLocalCmd(t *testing.T, sb *realSSHDSandbox, binPath string) {
	t.Run("VerbosityAndQuiet_JSONStdoutUnpolluted", func(t *testing.T) {
		assertRealSSHDiagVerbosityAndQuiet(t, sb, binPath)
	})
	t.Run("ConfigDump_DashG_VsRealOpenSSH", func(t *testing.T) {
		assertRealSSHConfigDumpDiff(t, sb, binPath)
	})
	t.Run("SSHAskpass_AuthAllowedVaultRefused", func(t *testing.T) {
		assertRealSSHAskpassAndVaultIsolation(t, sb, binPath)
	})
	t.Run("LocalCommand_BlockedPreDialAndPostAuthOrder", func(t *testing.T) {
		assertRealSSHLocalCommandOrdering(t, sb, binPath)
	})
}

func assertRealSSHDiagVerbosityAndQuiet(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	base := []string{
		"ssh", "-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + knownHosts,
	}

	// -vvv + --json: 诊断仅落 stderr，stdout 必须为纯净合法 JSON。
	argsV := append(append([]string(nil), base...), "-vvv", "--json", "127.0.0.1", "echo json-clean-ok")
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil, argsV...)
	if err != nil || code != 0 {
		t.Fatalf("-vvv --json 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	if !strings.Contains(stderr, "debug") {
		t.Fatalf("-vvv 应在 stderr 输出诊断日志，实际 stderr=%q", stderr)
	}
	var parsed map[string]any
	if uErr := jsonv2.Unmarshal([]byte(stdout), &parsed); uErr != nil {
		t.Fatalf("-vvv 污染了 --json stdout: err=%v stdout=%q", uErr, stdout)
	}

	// -q: 静默模式无 debug 诊断噪音。
	argsQ := append(append([]string(nil), base...), "-q", "127.0.0.1", "echo quiet-ok")
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil, argsQ...)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "quiet-ok" || strings.Contains(stderr, "debug1:") {
		t.Fatalf("-q 静默模式校验失配: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
}

func assertRealSSHConfigDumpDiff(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	cfgText := `
Host 10.0.0.*
  User netops
  Port 2222
  ForwardAgent yes
  IdentitiesOnly yes
  StrictHostKeyChecking yes
  ServerAliveInterval 15
  ServerAliveCountMax 4
`
	cfgPath := writeRootFile(t, iso.sshDir, "diff_config", []byte(cfgText))
	// ADR-021：xops 通过顶层 adhoc_rules + inventory.profiles 实现 CIDR 自动路由与选项继承（0 运行期 OpenSSH 解析）。
	writeXopsConfigYAML(t, iso, `version: 2
revision: 1
adhoc_rules:
  - name: netops-cidr
    cidrs: ["10.0.0.0/24"]
    profile: netops-prof
inventory:
  identities:
    id-netops:
      user: netops
      auth:
        kind: agent
  profiles:
    netops-prof:
      identity: id-netops
      options:
        forward_agent: true
        identities_only: true
        strict_host_key_checking: "yes"
        server_alive_interval: 15s
        server_alive_count_max: 4
`)

	// 同时调用真实 /usr/bin/ssh -G 与 xops ssh -G，白名单归一化比对关键已建模字段，并确认 52 项输出不含已废弃 canonicalize*。
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	refOut, refErr, refCode, err := runCmdWithEnv(ctx, iso.env, nil, sb.tools.sshBin, "-F", cfgPath, "-G", "10.0.0.42")
	if err != nil || refCode != 0 {
		t.Fatalf("真实 ssh -G 失败: code=%d err=%v stderr=%q", refCode, err, refErr)
	}
	gotOut, gotErr, gotCode, err := runCompiledXops(binPath, iso.env, nil, "ssh", "-p", "2222", "-G", "10.0.0.42")
	if err != nil || gotCode != 0 {
		t.Fatalf("xops ssh -G 失败: code=%d err=%v stderr=%q", gotCode, err, gotErr)
	}

	refMap := parseSSHConfigDump(refOut)
	gotMap := parseSSHConfigDump(gotOut)
	for _, key := range []string{
		"hostname", "port", "user", "forwardagent", "identitiesonly",
		"stricthostkeychecking", "serveraliveinterval", "serveralivecountmax",
	} {
		wantVal := normalizeSSHGDumpVal(key, refMap[key])
		gotVal := normalizeSSHGDumpVal(key, gotMap[key])
		if wantVal != gotVal {
			t.Fatalf("ssh -G 字段 %q 与真实 OpenSSH 10.6p2 失配: got=%q want=%q (raw got=%q ref=%q)",
				key, gotVal, wantVal, gotMap[key], refMap[key])
		}
	}
	for _, dropped := range []string{"canonicalizehostname", "canonicaldomains", "canonicalizemaxdots", "canonicalizefallbacklocal", "canonicalizepermittedcnames"} {
		if _, exists := gotMap[dropped]; exists {
			t.Fatalf("ADR-021 ssh -G 不应再输出已删除字段 %q", dropped)
		}
	}
}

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

func assertRealSSHAskpassAndVaultIsolation(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)

	// 创建 0700 SSH_ASKPASS 脚本输出加密私钥口令。
	askpassPath := filepath.Join(t.TempDir(), "askpass.sh")
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' '%s'\n", sb.encPass)
	if err := os.WriteFile(askpassPath, []byte(script), 0o700); err != nil {
		t.Fatalf("写入 askpass.sh 失败: %v", err)
	}

	// 1. 加密私钥认证：SSH_ASKPASS_REQUIRE=force 下允许通过 SSH_ASKPASS 解密私钥并登录真实 sshd。
	askEnv := mergeEnv(iso.env, map[string]string{
		"SSH_ASKPASS":         askpassPath,
		"SSH_ASKPASS_REQUIRE": "force",
		"DISPLAY":             ":0",
	})
	stdout, stderr, code, err := runCompiledXops(binPath, askEnv, nil,
		"ssh", "-p", sb.port, "-l", sb.tools.username, "-i", sb.encKey,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
		"127.0.0.1", "echo askpass-auth-ok",
	)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "askpass-auth-ok" {
		t.Fatalf("SSH_ASKPASS 解密加密私钥登录真实 sshd 失败: code=%d err=%v stdout=%q stderr=%q",
			code, err, stdout, stderr)
	}

	// 2. 离线凭据库解锁：即使设置 SSH_ASKPASS_REQUIRE=force 且脚本输出正确主口令，
	// Vault 解锁必须物理拒绝 SSH_ASKPASS（AllowAskpass=false）并在无 TTY 时失败关闭。
	const masterPass = "VaultMaster!RefuseAskpass#2026"
	seedPassphraseOfflineVault(t, iso, "vault_ask", "off_ask", masterPass, "demo_item", "demo-val")
	writeXopsConfigYAML(t, iso, `version: 2
vault:
  default_store: off_ask
  stores:
    off_ask:
      kind: offline_aead
      path: vault_ask
      unlock: passphrase
`)
	vaultAskPath := filepath.Join(t.TempDir(), "vault_askpass.sh")
	vScript := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' '%s'\n", masterPass)
	if err := os.WriteFile(vaultAskPath, []byte(vScript), 0o700); err != nil {
		t.Fatalf("写入 vault_askpass.sh 失败: %v", err)
	}
	vaultEnv := mergeEnv(iso.env, map[string]string{
		"SSH_ASKPASS":         vaultAskPath,
		"SSH_ASKPASS_REQUIRE": "force",
		"DISPLAY":             ":0",
	})
	ctxNoTTY, cancelNoTTY := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelNoTTY()
	stdout, stderr, code, err = runCompiledXopsNoTTY(ctxNoTTY, binPath, vaultEnv, nil, "vault", "unlock", "--store", "off_ask")
	if err != nil || code == 0 {
		t.Fatalf("Vault 解锁在 SSH_ASKPASS_REQUIRE=force 无 TTY 时必须物理拒绝 askpass: code=%d err=%v stdout=%q stderr=%q",
			code, err, stdout, stderr)
	}
}

func assertRealSSHLocalCommandOrdering(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	writeXopsConfigYAML(t, iso, `version: 2
policy:
  cli_default: direct_operator
  guardrail:
    blocked_patterns:
      - "*blocked_local_hook*"
`)

	// 1. 命中 blocked_patterns 的 LocalCommand 在拨号前被拦截（标记文件绝不被创建）。
	blockedMarker := filepath.Join(t.TempDir(), "blocked.marker")
	stdout, stderr, code, err := runCompiledXops(binPath, iso.env, nil,
		"ssh", "-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
		"-o", "PermitLocalCommand=yes",
		"-o", fmt.Sprintf("LocalCommand=/bin/sh -c 'echo blocked_local_hook > %s'", blockedMarker),
		"127.0.0.1", "echo should-not-run",
	)
	if err != nil || code == 0 {
		t.Fatalf("命中 blocked_patterns 的 LocalCommand 必须拒绝执行: code=%d err=%v stdout=%q stderr=%q",
			code, err, stdout, stderr)
	}
	if _, statErr := os.Stat(blockedMarker); !os.IsNotExist(statErr) {
		t.Fatalf("被拦截的 LocalCommand 不得创建标记文件 %s", blockedMarker)
	}

	// 2. 合法 LocalCommand 在认证通过后执行并正确展开 %h/%p/%r（XOps LocalCommand 为零 Shell 执行，显式调 /bin/sh -c 写标记文件）。
	okMarker := filepath.Join(t.TempDir(), "ok.marker")
	stdout, stderr, code, err = runCompiledXops(binPath, iso.env, nil,
		"ssh", "-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
		"-o", "PermitLocalCommand=yes",
		"-o", fmt.Sprintf("LocalCommand=/bin/sh -c 'echo \"%%r@%%h:%%p\" > %s'", okMarker),
		"127.0.0.1", "echo remote-after-localcmd",
	)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "remote-after-localcmd" {
		t.Fatalf("合法 LocalCommand 执行失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	wantMarker := fmt.Sprintf("%s@127.0.0.1:%s", sb.tools.username, sb.port)
	gotMarker := mustReadTrimmedFile(t, okMarker)
	if gotMarker != wantMarker {
		t.Fatalf("LocalCommand 令牌展开失配: got=%q want=%q", gotMarker, wantMarker)
	}
}
