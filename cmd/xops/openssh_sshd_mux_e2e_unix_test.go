//go:build unix

package main_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"
)

// TestRealOpenSSH 在完全隔离的本地临时 sshd 沙箱中执行 ADR-019 / ADR-021 / ADR-022 真实 OpenSSH 双向互操作与端到端验收：
//   - 0 真实用户主机，0 读取/修改宿主 ~/.ssh，0 处 xops 侧 -F/--ssh-config，全部密钥/配置/套接字位于 t.TempDir() 并在 t.Cleanup 中回收；
//   - 覆盖 Unix SCM_RIGHTS 原生 mux（HandshakeVersion == 2）、52 项 ssh -G、-f 脱离、ControlPersist、TUN、ForwardAgent 与 ADR-022 参数解析/脚本实测；
//   - 仅当本机缺失 sshd/ssh/ssh-keygen/ssh-agent 工具链时跳过；具备完整工具链的 Unix 宿主机全部实跑通过。
func TestRealOpenSSH(t *testing.T) {
	defer goleak.VerifyNone(t)
	tools := requireRealOpenSSHTools(t)
	sb := startRealSSHDSandbox(t, tools)
	defer sb.Close()
	binPath := buildCompiledXops(t, "-X 'main.buildVersion=v2.5.0-openssh-e2e'")

	cases := []struct {
		name string
		fn   func(*testing.T)
	}{
		{"Outbound_XOpsToOpenSSHMaster", func(t *testing.T) { testRealOpenSSHOutboundMux(t, sb, binPath) }},
		{"Inbound_OpenSSHToXOpsMaster", func(t *testing.T) { testRealOpenSSHInboundMux(t, sb, binPath) }},
		{"Direct_AuthAgentCertAndForwarding", func(t *testing.T) { testRealOpenSSHAuthAndForwarding(t, sb, binPath) }},
		{"Direct_DiagConfigDiffAskpassLocalCmd", func(t *testing.T) { testRealOpenSSHDiagDiffAskpassLocalCmd(t, sb, binPath) }},
		{"Detach_ForkControlPersistAndLockedVault", func(t *testing.T) { testRealOpenSSHDetachAndVault(t, sb, binPath) }},
		{"TUN_PrivilegeCheck", func(t *testing.T) { testRealOpenSSHTUNPrivilegeHonesty(t, binPath) }},
		{"ArgParser_PostTargetScriptSymlinkAndMux", func(t *testing.T) { testRealOpenSSHArgParserAndScript(t, sb, binPath) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, tc.fn)
	}
}

func testRealOpenSSHOutboundMux(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	agentSock := startRealSSHAgent(t, sb.tools, sb.userKey)
	customAgentSock := startRealSSHAgent(t, sb.tools, sb.userKey)
	env := mergeEnv(iso.env, map[string]string{"SSH_AUTH_SOCK": agentSock})
	ctlSock := shortE2EMuxSocketPath(t, "om.sock")

	// 启动真实 /usr/bin/ssh -M -N OpenSSH ControlMaster（启用 -A）。
	masterCmd := exec.Command(sb.tools.sshBin,
		"-vv", "-M", "-N", "-A", "-S", ctlSock,
		"-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+knownHosts,
		"127.0.0.1",
	)
	masterCmd.Env = env
	masterLogs := &lockedBytesBuffer{}
	masterCmd.Stdout = masterLogs
	masterCmd.Stderr = masterLogs
	if err := masterCmd.Start(); err != nil {
		t.Fatalf("启动真实 OpenSSH ControlMaster 失败: %v", err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("masterLogs:\n%s", masterLogs.String())
		}
	})
	t.Cleanup(func() { stopProcessCleanly(masterCmd) })
	waitForUnixSocket(t, ctlSock, 10*time.Second)

	baseArgs := []string{
		"-S", ctlSock, "-p", sb.port, "-l", sb.tools.username,
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + knownHosts,
	}

	assertOutboundExecAndAgentCompat(t, binPath, env, baseArgs, customAgentSock)
	assertOutboundRealPTYAndResize(t, sb, binPath, env, baseArgs)
	assertOutboundStdioAndSFTP(t, sb, binPath, env, ctlSock, knownHosts)
	assertOutboundMuxControlCommands(t, binPath, env, baseArgs, masterLogs)
}

func assertOutboundExecAndAgentCompat(
	t *testing.T,
	binPath string,
	env, baseArgs []string,
	customAgentSock string,
) {
	t.Helper()
	// 1. 非 PTY exec 复用 OpenSSH Master。
	args := append(append([]string{"ssh"}, baseArgs...), "127.0.0.1", "echo outbound-exec-ok")
	stdout, stderr, code, err := runCompiledXops(binPath, env, nil, args...)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "outbound-exec-ok" {
		t.Fatalf("Outbound 非 PTY exec 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	// 2. -A (ForwardAgent=yes) 对接 OpenSSH Master 正常透传。
	argsA := append(append([]string{"ssh", "-A"}, baseArgs...), "127.0.0.1", `test -S "$SSH_AUTH_SOCK" && echo outbound-agent-ok`)
	stdout, stderr, code, err = runCompiledXops(binPath, env, nil, argsA...)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "outbound-agent-ok" {
		t.Fatalf("Outbound -A 复用失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	// 3. -A 5x4 兼容矩阵：OpenSSH Master (!supportsXOps) 下自定义 ForwardAgent=<path> 必须 fail-closed。
	argsCustom := append(append([]string{"ssh"}, baseArgs...),
		"-o", "ForwardAgent="+customAgentSock, "127.0.0.1", "echo should-fail")
	stdout, stderr, code, err = runCompiledXops(binPath, env, nil, argsCustom...)
	if err != nil || code == 0 {
		t.Fatalf("Outbound 自定义 ForwardAgent 路径对接原生 OpenSSH Master 必须 fail-closed: code=%d err=%v stdout=%q stderr=%q",
			code, err, stdout, stderr)
	}
}

func assertOutboundRealPTYAndResize(
	t *testing.T,
	sb *realSSHDSandbox,
	binPath string,
	env, baseArgs []string,
) {
	t.Helper()
	// 验证真实 PTY 下的 DirectTTYRemoteSession（先 cooked 建会话再切 raw）以及 TIOCGWINSZ/SIGWINCH 窗口变化。
	remoteCmd := `stty size; echo READY_RESIZE; sleep 0.6; stty size; echo PTY_DONE`
	argv := append([]string{binPath, "ssh", "-tt"}, baseArgs...)
	argv = append(argv, "127.0.0.1", remoteCmd)
	out, code := runInRealPTY(t, sb.tools.python3Bin, env, 24, 80, "READY_RESIZE", 36, 110, "", "", argv)
	if code != 0 || !strings.Contains(out, "24 80") || !strings.Contains(out, "36 110") || !strings.Contains(out, "PTY_DONE") {
		t.Fatalf("Outbound 真实 PTY + SIGWINCH 尺寸变化校验失败: code=%d output=%q", code, out)
	}
}

func assertOutboundStdioAndSFTP(
	t *testing.T,
	sb *realSSHDSandbox,
	binPath string,
	env []string,
	ctlSock, knownHosts string,
) {
	t.Helper()
	// 1. -W Stdio Forward (NEW_STDIO_FWD) 经 OpenSSH Master 连通回环 TCP echo 服务端。
	echoAddr := startTCPEchoServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	stdout, stderr, code, err := runCmdWithEnv(ctx, env, strings.NewReader("stdio-via-openssh-master\n"),
		binPath, "ssh", "-S", ctlSock,
		"-p", sb.port, "-l", sb.tools.username,
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
		"-W", echoAddr, "127.0.0.1",
	)
	if err != nil || code != 0 || !strings.Contains(stdout, "stdio-via-openssh-master") {
		t.Fatalf("Outbound -W 转发失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	// 2. SFTP over OpenSSH Master (NEW_SESSION subsystem=sftp)。
	remoteFile := filepath.ToSlash(filepath.Join(sb.sftpDir, "via-openssh-master.txt"))
	stdout, stderr, code, err = runCompiledXops(binPath, env, strings.NewReader("sftp-over-master-payload"),
		"sftp", "write", "-p", sb.port, "-l", sb.tools.username,
		"-o", "ControlPath="+ctlSock, "-o", "ControlMaster=auto",
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
		"127.0.0.1", remoteFile,
	)
	if err != nil || code != 0 {
		t.Fatalf("Outbound SFTP write 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	stdout, stderr, code, err = runCompiledXops(binPath, env, nil,
		"sftp", "read", "-p", sb.port, "-l", sb.tools.username,
		"-o", "ControlPath="+ctlSock, "-o", "ControlMaster=auto",
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
		"127.0.0.1", remoteFile,
	)
	if err != nil || code != 0 || stdout != "sftp-over-master-payload" {
		t.Fatalf("Outbound SFTP read 失配: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
}

func assertOutboundMuxControlCommands(t *testing.T, binPath string, env, baseArgs []string, masterLogs *lockedBytesBuffer) {
	t.Helper()
	// 1. -O check
	argsCheck := append(append([]string{"ssh"}, baseArgs...), "-O", "check", "127.0.0.1")
	stdout, stderr, code, err := runCompiledXops(binPath, env, nil, argsCheck...)
	if err != nil || code != 0 {
		t.Fatalf("Outbound -O check 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	// 2. -O forward (-L) + 实测数据面连通 + -O cancel (-L)
	echoAddr := startTCPEchoServer(t)
	fwdAddr := reserveFreeLoopbackAddr(t)
	fwdSpec := fwdAddr + ":" + echoAddr
	argsFwd := append(append([]string{"ssh"}, baseArgs...), "-O", "forward", "-L", fwdSpec, "127.0.0.1")
	stdout, stderr, code, err = runCompiledXops(binPath, env, nil, argsFwd...)
	if err != nil || code != 0 {
		t.Fatalf("Outbound -O forward 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertTCPEchoRoundTrip(t, fwdAddr, "mux-dyn-fwd-ok\n")

	argsCancel := append(append([]string{"ssh"}, baseArgs...), "-O", "cancel", "-L", fwdSpec, "127.0.0.1")
	stdout, stderr, code, err = runCompiledXops(binPath, env, nil, argsCancel...)
	if err != nil || code != 0 {
		t.Fatalf("Outbound -O cancel 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	// 3. -O conninfo / -O channels 对原生 OpenSSH Master 干净返回不支持。
	for _, unsupported := range []string{"conninfo", "channels"} {
		argsU := append(append([]string{"ssh"}, baseArgs...), "-O", unsupported, "127.0.0.1")
		stdout, stderr, code, err = runCompiledXops(binPath, env, nil, argsU...)
		if err != nil || code == 0 {
			t.Fatalf("Outbound -O %s 对原生 OpenSSH Master 必须返回不支持失败: code=%d err=%v stdout=%q stderr=%q",
				unsupported, code, err, stdout, stderr)
		}
	}

	// 4. -O exit 优雅关闭 OpenSSH Master。
	argsExit := append(append([]string{"ssh"}, baseArgs...), "-O", "exit", "127.0.0.1")
	stdout, stderr, code, err = runCompiledXops(binPath, env, nil, argsExit...)
	if err != nil || code != 0 {
		t.Fatalf("Outbound -O exit 失败: code=%d err=%v stdout=%q stderr=%q\nmasterLogs:\n%s",
			code, err, stdout, stderr, masterLogs.String())
	}
}

func testRealOpenSSHInboundMux(t *testing.T, sb *realSSHDSandbox, binPath string) {
	t.Run("DirectOperator_AllowedBlockedAgentAndAudit", func(t *testing.T) {
		assertInboundDirectOperatorMaster(t, sb, binPath)
	})
	t.Run("MasterDisabledAgent_RejectsPassengerAgent", func(t *testing.T) {
		assertInboundMasterWithDisabledAgent(t, sb, binPath)
	})
	t.Run("StrictOperator_DeniesInboundNativeSSH", func(t *testing.T) {
		assertInboundStrictOperatorDenied(t, sb, binPath)
	})
}

func assertInboundDirectOperatorMaster(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	agentSock := startRealSSHAgent(t, sb.tools, sb.userKey)
	env := mergeEnv(iso.env, map[string]string{"SSH_AUTH_SOCK": agentSock})
	ctlSock := shortE2EMuxSocketPath(t, "xm.sock")

	writeXopsConfigYAML(t, iso, `version: 2
policy:
  cli_default: direct_operator
  guardrail:
    blocked_patterns:
      - "*forbidden_inbound_cmd*"
`)

	// 启动脱离态 xops ControlMaster（启用 -A，直连模式）。
	stdout, stderr, code, err := runCompiledXops(binPath, env, nil,
		"ssh", "-M", "-N", "-f", "-A", "-S", ctlSock,
		"-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
		"127.0.0.1",
	)
	if err != nil || code != 0 {
		t.Fatalf("启动脱离态 xops ControlMaster 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	t.Cleanup(func() {
		_, _, _, _ = runCompiledXops(binPath, env, nil,
			"ssh", "-S", ctlSock, "-p", sb.port, "-l", sb.tools.username,
			"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
			"-O", "exit", "127.0.0.1",
		)
	})
	waitForUnixSocket(t, ctlSock, 10*time.Second)
	ensureNoHandshakeSocketsLeft(t, iso)

	sshArgs := []string{
		"-S", ctlSock, "-p", sb.port, "-l", sb.tools.username,
		"-o", "ControlMaster=no", "-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + knownHosts,
	}

	assertInboundSSHClientOperations(t, sb, env, sshArgs, iso)
	assertXOpsNativeMuxInspectAndBatchForwards(t, sb, binPath, env, ctlSock, knownHosts)
}

func assertInboundSSHClientOperations(
	t *testing.T,
	sb *realSSHDSandbox,
	env, sshArgs []string,
	iso isolatedTestEnv,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. 真实 /usr/bin/ssh exec + 代理转发 (-A)。
	execArgs := append(append([]string{"-A"}, sshArgs...), "127.0.0.1", `test -S "$SSH_AUTH_SOCK" && echo inbound-exec-agent-ok`)
	stdout, stderr, code, err := runCmdWithEnv(ctx, env, nil, sb.tools.sshBin, execArgs...)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "inbound-exec-agent-ok" {
		t.Fatalf("Inbound /usr/bin/ssh exec+-A 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	// 2. 真实 /usr/bin/ssh -tt PTY + SIGWINCH。
	ptyArgv := append([]string{sb.tools.sshBin, "-tt"}, sshArgs...)
	ptyArgv = append(ptyArgv, "127.0.0.1", `stty size; echo IN_READY; sleep 0.6; stty size; echo IN_PTY_OK`)
	ptyOut, ptyCode := runInRealPTY(t, sb.tools.python3Bin, env, 25, 84, "IN_READY", 40, 120, "", "", ptyArgv)
	if ptyCode != 0 || !strings.Contains(ptyOut, "25 84") || !strings.Contains(ptyOut, "40 120") || !strings.Contains(ptyOut, "IN_PTY_OK") {
		t.Fatalf("Inbound /usr/bin/ssh PTY+SIGWINCH 失败: code=%d out=%q", ptyCode, ptyOut)
	}

	// 3. 真实 /usr/bin/ssh -W Stdio Forward。
	echoAddr := startTCPEchoServer(t)
	wArgs := append(append([]string{"-W", echoAddr}, sshArgs...), "127.0.0.1")
	stdout, stderr, code, err = runCmdWithEnv(ctx, env, strings.NewReader("inbound-stdio-ok\n"), sb.tools.sshBin, wArgs...)
	if err != nil || code != 0 || !strings.Contains(stdout, "inbound-stdio-ok") {
		t.Fatalf("Inbound /usr/bin/ssh -W 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	// 4. blocked_patterns 拦截 -> MUX_S_PERMISSION_DENIED（禁直连私钥/代理回退，验证 Master 明确拒绝）。
	noAuthEnv := mergeEnv(iso.env, map[string]string{"SSH_AUTH_SOCK": ""})
	blkArgs := append(append([]string{"-o", "BatchMode=yes", "-o", "PubkeyAuthentication=no"}, sshArgs...),
		"127.0.0.1", "echo forbidden_inbound_cmd")
	stdout, stderr, code, err = runCmdWithEnv(ctx, noAuthEnv, nil, sb.tools.sshBin, blkArgs...)
	if err != nil || code == 0 || strings.Contains(stdout, "forbidden_inbound_cmd") ||
		!strings.Contains(stderr, "Master refused session request") {
		t.Fatalf("Inbound blocked_patterns 必须拒绝执行并返回 Master refused: code=%d err=%v stdout=%q stderr=%q",
			code, err, stdout, stderr)
	}

	// 5. 校验审计日志在会话结束后落盘 finalized 记录与 denied 拦截记录。
	auditPath := filepath.Join(filepath.FromSlash(iso.xopsHome.String()), "audit.jsonl")
	auditData := waitForFileContains(t, auditPath, `"phase":"finalized"`, 5*time.Second)
	if !strings.Contains(auditData, `"tool":"mux_native"`) || !strings.Contains(auditData, `"phase":"denied"`) {
		t.Fatalf("审计日志缺少 mux_native finalized/denied 记录: %s", auditData)
	}
}

func assertXOpsNativeMuxInspectAndBatchForwards(
	t *testing.T,
	sb *realSSHDSandbox,
	binPath string,
	env []string,
	ctlSock, knownHosts string,
) {
	t.Helper()
	base := []string{
		"ssh", "-S", ctlSock, "-p", sb.port, "-l", sb.tools.username,
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + knownHosts,
	}
	// -O check / conninfo / channels
	for _, op := range []string{"check", "conninfo", "channels"} {
		args := append(append([]string(nil), base...), "--json", "-O", op, "127.0.0.1")
		stdout, stderr, code, err := runCompiledXops(binPath, env, nil, args...)
		if err != nil || code != 0 || !strings.Contains(stdout, `"ok":`) {
			t.Fatalf("XOps Master -O %s 失败: code=%d err=%v stdout=%q stderr=%q", op, code, err, stdout, stderr)
		}
	}

	// 批量 -O forward + 连通 + 批量 -O cancel
	echoAddr := startTCPEchoServer(t)
	fwd1 := reserveFreeLoopbackAddr(t)
	fwd2 := reserveFreeLoopbackAddr(t)
	fwdArgs := append(append([]string(nil), base...),
		"-O", "forward", "-L", fwd1+":"+echoAddr, "-L", fwd2+":"+echoAddr, "127.0.0.1")
	stdout, stderr, code, err := runCompiledXops(binPath, env, nil, fwdArgs...)
	if err != nil || code != 0 {
		t.Fatalf("XOps Master 批量 -O forward 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertTCPEchoRoundTrip(t, fwd1, "batch-fwd-1\n")
	assertTCPEchoRoundTrip(t, fwd2, "batch-fwd-2\n")

	cancelArgs := append(append([]string(nil), base...),
		"-O", "cancel", "-L", fwd1+":"+echoAddr, "-L", fwd2+":"+echoAddr, "127.0.0.1")
	stdout, stderr, code, err = runCompiledXops(binPath, env, nil, cancelArgs...)
	if err != nil || code != 0 {
		t.Fatalf("XOps Master 批量 -O cancel 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
}

func assertInboundMasterWithDisabledAgent(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	agentSock := startRealSSHAgent(t, sb.tools, sb.userKey)
	env := mergeEnv(iso.env, map[string]string{"SSH_AUTH_SOCK": agentSock})
	ctlSock := shortE2EMuxSocketPath(t, "xma.sock")

	// 以 -a 启动 Master（禁止代理转发）。
	stdout, stderr, code, err := runCompiledXops(binPath, env, nil,
		"ssh", "-M", "-N", "-f", "-a", "-S", ctlSock,
		"-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
		"127.0.0.1",
	)
	if err != nil || code != 0 {
		t.Fatalf("启动 -a xops Master 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	t.Cleanup(func() {
		_, _, _, _ = runCompiledXops(binPath, env, nil,
			"ssh", "-S", ctlSock, "-p", sb.port, "-l", sb.tools.username,
			"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
			"-O", "exit", "127.0.0.1",
		)
	})
	waitForUnixSocket(t, ctlSock, 10*time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	noAuthEnv := mergeEnv(iso.env, map[string]string{"SSH_AUTH_SOCK": ""})
	stdout, stderr, code, err = runCmdWithEnv(ctx, noAuthEnv, nil, sb.tools.sshBin,
		"-A", "-S", ctlSock, "-p", sb.port, "-l", sb.tools.username,
		"-o", "BatchMode=yes", "-o", "PubkeyAuthentication=no",
		"-o", "ControlMaster=no", "-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+knownHosts,
		"127.0.0.1", `echo "REMOTE_RAN:${SSH_AUTH_SOCK:-}"`,
	)
	if err != nil || code == 0 || strings.Contains(stdout, "REMOTE_RAN:") || !strings.Contains(stderr, "Master refused session request") {
		t.Fatalf("Master -a 下必须拒绝 -A 乘客并阻断回退执行: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	stdout, stderr, code, err = runCmdWithEnv(ctx, noAuthEnv, nil, sb.tools.sshBin,
		"-a", "-S", ctlSock, "-p", sb.port, "-l", sb.tools.username,
		"-o", "BatchMode=yes", "-o", "PubkeyAuthentication=no",
		"-o", "ControlMaster=no", "-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+knownHosts,
		"127.0.0.1", `test -z "${SSH_AUTH_SOCK:-}" && echo agent-blocked-ok`,
	)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "agent-blocked-ok" {
		t.Fatalf("Master -a 下 -a 乘客应成功且无 SSH_AUTH_SOCK: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
}

func assertInboundStrictOperatorDenied(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	ctlSock := shortE2EMuxSocketPath(t, "xms.sock")
	writeXopsConfigYAML(t, iso, "version: 2\npolicy:\n  cli_default: strict_operator\n")

	// strict_operator 下启动 ControlMaster 需要一次交互式操作员审批（经真实 PTY 回复 approve）。
	startArgv := []string{
		binPath, "ssh", "-M", "-N", "-f", "-S", ctlSock,
		"-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + knownHosts,
		"127.0.0.1",
	}
	startOut, code := runInRealPTY(t, sb.tools.python3Bin, iso.env, 24, 80, "", 0, 0, "[approve/N]:", "approve\n", startArgv)
	if code != 0 {
		t.Fatalf("启动 strict_operator xops Master 失败: code=%d output=%q", code, startOut)
	}
	t.Cleanup(func() {
		ctxClean, cancelClean := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancelClean()
		_, _, _, _ = runCmdWithEnv(ctxClean, iso.env, nil, sb.tools.sshBin,
			"-S", ctlSock, "-p", sb.port, "-l", sb.tools.username,
			"-O", "exit", "127.0.0.1",
		)
	})
	waitForUnixSocket(t, ctlSock, 10*time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	noAuthEnv := mergeEnv(iso.env, map[string]string{"SSH_AUTH_SOCK": ""})
	stdout, stderr, code, err := runCmdWithEnv(ctx, noAuthEnv, nil, sb.tools.sshBin,
		"-S", ctlSock, "-p", sb.port, "-l", sb.tools.username,
		"-o", "BatchMode=yes", "-o", "PubkeyAuthentication=no",
		"-o", "ControlMaster=no", "-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+knownHosts,
		"127.0.0.1", "echo should-not-run-under-strict",
	)
	if err != nil || code == 0 || strings.Contains(stdout, "should-not-run-under-strict") ||
		!strings.Contains(stderr, "Master refused session request") {
		t.Fatalf("strict_operator 下必须拒绝入站原生 /usr/bin/ssh 会话: code=%d err=%v stdout=%q stderr=%q",
			code, err, stdout, stderr)
	}
}

func assertTCPEchoRoundTrip(t *testing.T, addr, payload string) {
	t.Helper()
	waitForTCPReady(t, addr, 5*time.Second)
	var d net.Dialer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("连接转发端口 %s 失败: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprint(conn, payload); err != nil {
		t.Fatalf("写入转发端口 %s 失败: %v", addr, err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != payload {
		t.Fatalf("回显数据失配(%s): got=%q want=%q err=%v", addr, string(buf), payload, err)
	}
}
