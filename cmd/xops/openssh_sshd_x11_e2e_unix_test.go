//go:build unix && e2e

package main_test

import (
	"context"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func testRealOpenSSHX11(t *testing.T, sb *realSSHDSandbox, binPath string) {
	if sb.tools.xauthBin == "" {
		t.Skip("本机缺少 xauth，跳过真实 sshd X11 E2E 子测试")
	}
	if sb.tools.python3Bin == "" {
		t.Skip("本机缺少 python3，跳过真实 sshd X11 E2E 子测试")
	}

	probePath := writeRemoteX11ProbeScript(t, t.TempDir())
	t.Run("Trusted_DashY_RealCookieSwapAndByteOrders", func(t *testing.T) {
		assertRealSSHX11TrustedDashY(t, sb, binPath, probePath)
	})
	t.Run("Untrusted_DashX_MockXAuthSuccessTimeoutAndCleanup", func(t *testing.T) {
		assertRealSSHX11UntrustedDashXSuccess(t, sb, binPath, probePath)
	})
	t.Run("Untrusted_DashX_FailClosedNoDowngrade", func(t *testing.T) {
		assertRealSSHX11UntrustedDashXFailClosed(t, sb, binPath)
	})
	t.Run("Disable_DashLowerX_OverridesOptionAndConfig", func(t *testing.T) {
		assertRealSSHX11DisableDashLowerX(t, sb, binPath)
	})
	t.Run("StrictExplicitVsConfigInherited", func(t *testing.T) {
		assertRealSSHX11StrictVsInherited(t, sb, binPath)
	})
	t.Run("Mux_X11TrustedUntrustedFallbackAndNativeReject", func(t *testing.T) {
		assertRealSSHX11MuxMatrix(t, sb, binPath, probePath)
	})
}

func sshBaseArgsForSandbox(sb *realSSHDSandbox, knownHosts string) []string {
	return []string{
		"ssh", "-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + knownHosts,
	}
}

func assertRealSSHX11TrustedDashY(t *testing.T, sb *realSSHDSandbox, binPath, probePath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	realCookie := []byte{0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f}
	mockSrv := startMockX11Server(t, realCookie)
	xaPath := writeMockXAuthorityFile(t, t.TempDir(), "trusted.Xauthority", mockSrv.DisplayNum(), realCookie)
	env := mergeEnv(iso.env, map[string]string{
		"DISPLAY":    mockSrv.Display(),
		"XAUTHORITY": xaPath,
	})

	for idx, bo := range []string{"l", "B"} {
		payload := fmt.Sprintf("trusted-x11-echo-%s", bo)
		remoteCmd := buildRemoteX11ProbeCmd(sb.tools.python3Bin, probePath, "echo", sb.tools.xauthBin, bo, payload)
		args := append(sshBaseArgsForSandbox(sb, knownHosts), "-Y", "127.0.0.1", remoteCmd)
		stdout, stderr, code, err := runCompiledXops(binPath, env, nil, args...)
		if err != nil || code != 0 {
			t.Fatalf("xops ssh -Y (%s) 失败: code=%d err=%v stdout=%q stderr=%q", bo, code, err, stdout, stderr)
		}
		kv := parseKeyValueLines(stdout)
		if kv["REMOTE_DISPLAY"] == "" || kv["X11_ECHO_OK"] != payload {
			t.Fatalf("xops ssh -Y (%s) 远端探针输出异常: kv=%v stdout=%q stderr=%q", bo, kv, stdout, stderr)
		}
		fakeHex := kv["REMOTE_FAKE_COOKIE"]
		if len(fakeHex) != 32 || fakeHex == mockSrv.ExpectedCookieHex() {
			t.Fatalf("远端必须收到 32 hex 伪 Cookie 且绝不等于真实 Cookie: fake=%q real=%q", fakeHex, mockSrv.ExpectedCookieHex())
		}
		recs := mockSrv.Records()
		if len(recs) != idx+1 {
			t.Fatalf("本地 Mock X11 Server 连接数失配: got=%d want=%d", len(recs), idx+1)
		}
		rec := recs[idx]
		if !rec.Authed || rec.ByteOrder != bo[0] || rec.AuthDataHex != mockSrv.ExpectedCookieHex() || rec.AuthDataHex == fakeHex {
			t.Fatalf("本地 Mock X11 Server 必须收到真实 Cookie 且字节序匹配: rec=%+v wantReal=%q fake=%q",
				rec, mockSrv.ExpectedCookieHex(), fakeHex)
		}
	}

	auditPath := filepath.Join(filepath.FromSlash(iso.xopsHome.String()), "audit.jsonl")
	auditData := waitForFileContains(t, auditPath, `"forward_x11":"trusted"`, 5*time.Second)
	if !strings.Contains(auditData, `"forward_x11_display":"sha256:`) || strings.Contains(auditData, mockSrv.Display()) {
		t.Fatalf("审计日志应以 sha256 脱敏记录 DISPLAY 且不泄露原始值: %s", auditData)
	}
}

func assertRealSSHX11UntrustedDashXSuccess(t *testing.T, sb *realSSHDSandbox, binPath, probePath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	workDir := t.TempDir()

	trustedCookie := []byte{0xaa, 0xaa, 0xaa, 0xaa, 0xbb, 0xbb, 0xbb, 0xbb, 0xcc, 0xcc, 0xcc, 0xcc, 0xdd, 0xdd, 0xdd, 0xdd}
	untrustedCookie := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xab, 0xcd, 0xef, 0x12, 0x34, 0x56}
	trustedHex := hex.EncodeToString(trustedCookie)
	untrustedHex := hex.EncodeToString(untrustedCookie)

	mockSrv := startMockX11Server(t, untrustedCookie)
	xaPath := writeMockXAuthorityFile(t, workDir, "real_trusted.Xauthority", mockSrv.DisplayNum(), trustedCookie)
	argvLog := filepath.Join(workDir, "xauth_argv.jsonl")
	mockXAuth := writeMockUntrustedXAuthScript(t, sb.tools.python3Bin, workDir, "mock-xauth.sh", argvLog, mockSrv.DisplayNum(), untrustedCookie)
	env := mergeEnv(iso.env, map[string]string{
		"DISPLAY":    mockSrv.Display(),
		"XAUTHORITY": xaPath,
	})

	// Case A: ForwardX11Timeout=1s -> connection #1 echoes, after 1s expiry new connection #2 rejected, #1 stays alive.
	timeoutCmd := buildRemoteX11ProbeCmd(sb.tools.python3Bin, probePath, "timeout", sb.tools.xauthBin, "l", "untrusted-1s-echo")
	args1s := append(sshBaseArgsForSandbox(sb, knownHosts),
		"-X", "-o", "ForwardX11Timeout=1s", "-o", "XAuthLocation="+mockXAuth,
		"127.0.0.1", timeoutCmd,
	)
	stdout, stderr, code, err := runCompiledXops(binPath, env, nil, args1s...)
	if err != nil || code != 0 {
		t.Fatalf("xops ssh -X ForwardX11Timeout=1s 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	kv := parseKeyValueLines(stdout)
	if kv["CONN1_OK"] != "untrusted-1s-echo" || kv["CONN2_REJECTED"] == "" || kv["CONN1_POST_EXPIRY_OK"] != "still-alive-after-timeout" {
		t.Fatalf("ForwardX11Timeout=1s 行为失配: kv=%v stdout=%q stderr=%q", kv, stdout, stderr)
	}
	fakeHex := kv["REMOTE_FAKE_COOKIE"]
	if len(fakeHex) != 32 || fakeHex == untrustedHex || fakeHex == trustedHex {
		t.Fatalf("远端伪 Cookie 必须独立于 untrusted/trusted Cookie: fake=%q untrusted=%q trusted=%q", fakeHex, untrustedHex, trustedHex)
	}
	recs := mockSrv.Records()
	if len(recs) != 1 || !recs[0].Authed || recs[0].AuthDataHex != untrustedHex {
		t.Fatalf("超时后新连接绝不得抵达本地 Mock X11 Server，且首连接须持 untrusted cookie: recs=%+v want=%q", recs, untrustedHex)
	}
	assertX11RunDirEmpty(t, iso)

	// Case B: ForwardX11Timeout=0 -> xauth generate MUST explicitly pass "timeout", "0".
	zeroCmd := buildRemoteX11ProbeCmd(sb.tools.python3Bin, probePath, "echo", sb.tools.xauthBin, "B", "untrusted-zero-timeout")
	args0 := append(sshBaseArgsForSandbox(sb, knownHosts),
		"-X", "-o", "ForwardX11Timeout=0", "-o", "XAuthLocation="+mockXAuth,
		"127.0.0.1", zeroCmd,
	)
	stdout, stderr, code, err = runCompiledXops(binPath, env, nil, args0...)
	if err != nil || code != 0 {
		t.Fatalf("xops ssh -X ForwardX11Timeout=0 失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	kv0 := parseKeyValueLines(stdout)
	if kv0["X11_ECHO_OK"] != "untrusted-zero-timeout" {
		t.Fatalf("ForwardX11Timeout=0 回显失配: kv=%v stdout=%q stderr=%q", kv0, stdout, stderr)
	}
	recsAfter := mockSrv.Records()
	if len(recsAfter) != 2 || !recsAfter[1].Authed || recsAfter[1].AuthDataHex != untrustedHex {
		t.Fatalf("ForwardX11Timeout=0 本地 Mock X11 Server 记录失配: recs=%+v want=%q", recsAfter, untrustedHex)
	}
	assertX11RunDirEmpty(t, iso)

	assertMockXAuthGenerateArgvs(t, argvLog, mockSrv.Display())
}

func assertMockXAuthGenerateArgvs(t *testing.T, argvLog, wantDisplay string) {
	t.Helper()
	invocations := readRecordedArgvLines(t, argvLog)
	if len(invocations) != 2 {
		t.Fatalf("期望 mock xauth 被调用 2 次，实际=%d argvs=%v", len(invocations), invocations)
	}
	wantSuffixes := [][]string{
		{"generate", wantDisplay, x11E2EAuthProtoMIT, "untrusted", "timeout", "61"},
		{"generate", wantDisplay, x11E2EAuthProtoMIT, "untrusted", "timeout", "0"},
	}
	for i, wantSuffix := range wantSuffixes {
		argv := invocations[i]
		if len(argv) != 8 || argv[0] != "-f" || !strings.Contains(filepath.ToSlash(argv[1]), "/run/x11/xauth-") ||
			!slices.Equal(argv[2:], wantSuffix) {
			t.Fatalf("mock xauth 第 %d 次调用 argv 失配: got=%v want=[-f <run/x11/xauth-*> %v]", i+1, argv, wantSuffix)
		}
	}
}

func assertRealSSHX11UntrustedDashXFailClosed(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	workDir := t.TempDir()

	trustedCookie := []byte{0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	mockSrv := startMockX11Server(t, trustedCookie)
	xaPath := writeMockXAuthorityFile(t, workDir, "valid_trusted.Xauthority", mockSrv.DisplayNum(), trustedCookie)
	argvLog := filepath.Join(workDir, "fail_xauth_argv.jsonl")
	failXAuth := writeFailingMockXAuthScript(t, sb.tools.python3Bin, workDir, "fail-xauth.sh", argvLog)
	env := mergeEnv(iso.env, map[string]string{
		"DISPLAY":    mockSrv.Display(),
		"XAUTHORITY": xaPath,
	})

	args := append(sshBaseArgsForSandbox(sb, knownHosts),
		"-X", "-o", "XAuthLocation="+failXAuth,
		"127.0.0.1", "echo should-never-run",
	)
	stdout, stderr, code, err := runCompiledXops(binPath, env, nil, args...)
	if err != nil || code == 0 || strings.Contains(stdout, "should-never-run") {
		t.Fatalf("mock xauth 失败时 xops ssh -X 必须 fail-closed 退出非零且不执行远端命令: code=%d err=%v stdout=%q stderr=%q",
			code, err, stdout, stderr)
	}
	if !strings.Contains(stderr, "-Y") {
		t.Fatalf("xops ssh -X 失败 stderr 应提示改用 -Y，实际 stderr=%q", stderr)
	}
	if recs := mockSrv.Records(); len(recs) != 0 {
		t.Fatalf("xops ssh -X 失败后绝不得静默降级连接本地 Mock X11 Server，实际收到=%+v", recs)
	}
	assertX11RunDirEmpty(t, iso)
}

func assertRealSSHX11DisableDashLowerX(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	realCookie := []byte{0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}
	mockSrv := startMockX11Server(t, realCookie)
	xaPath := writeMockXAuthorityFile(t, t.TempDir(), "x.Xauthority", mockSrv.DisplayNum(), realCookie)
	env := mergeEnv(iso.env, map[string]string{
		"DISPLAY":    mockSrv.Display(),
		"XAUTHORITY": xaPath,
	})

	// Case A: -o ForwardX11=yes -x
	argsOpt := append(sshBaseArgsForSandbox(sb, knownHosts),
		"-o", "ForwardX11=yes", "-x",
		"127.0.0.1", `test -z "${DISPLAY:-}" && echo dash-x-opt-ok`,
	)
	stdout, stderr, code, err := runCompiledXops(binPath, env, nil, argsOpt...)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "dash-x-opt-ok" {
		t.Fatalf("-o ForwardX11=yes -x 应禁用远端 DISPLAY: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}

	// Case B: config forward_x11: true + -x
	writeXopsConfigYAML(t, iso, `version: 2
policy:
  cli_default: direct_operator
options:
  forward_x11: true
  forward_x11_trusted: true
`)
	argsCfg := append(sshBaseArgsForSandbox(sb, knownHosts),
		"-x", "127.0.0.1", `test -z "${DISPLAY:-}" && echo dash-x-cfg-ok`,
	)
	stdout, stderr, code, err = runCompiledXops(binPath, env, nil, argsCfg...)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "dash-x-cfg-ok" {
		t.Fatalf("config forward_x11: true + -x 应禁用远端 DISPLAY: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
}

func assertRealSSHX11StrictVsInherited(t *testing.T, sb *realSSHDSandbox, binPath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	noDispEnv := mergeEnv(iso.env, map[string]string{"DISPLAY": "", "XAUTHORITY": ""})

	// Explicit -X / -Y / -o ForwardX11=yes with empty DISPLAY -> fail closed.
	for _, extra := range [][]string{{"-X"}, {"-Y"}, {"-o", "ForwardX11=yes"}} {
		args := append(sshBaseArgsForSandbox(sb, knownHosts), extra...)
		args = append(args, "127.0.0.1", "echo should-fail-no-disp")
		stdout, stderr, code, err := runCompiledXops(binPath, noDispEnv, nil, args...)
		if err != nil || code == 0 || strings.Contains(stdout, "should-fail-no-disp") {
			t.Fatalf("DISPLAY 为空时显式 %v 必须 fail-closed 返回非零: code=%d err=%v stdout=%q stderr=%q",
				extra, code, err, stdout, stderr)
		}
	}

	// Config-inherited forward_x11: true with empty DISPLAY -> exit 0, remote DISPLAY empty.
	writeXopsConfigYAML(t, iso, `version: 2
policy:
  cli_default: direct_operator
options:
  forward_x11: true
  forward_x11_trusted: true
`)
	argsInhNoDisp := append(sshBaseArgsForSandbox(sb, knownHosts),
		"127.0.0.1", `test -z "${DISPLAY:-}" && echo inherited-no-disp-ok`,
	)
	stdout, stderr, code, err := runCompiledXops(binPath, noDispEnv, nil, argsInhNoDisp...)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "inherited-no-disp-ok" {
		t.Fatalf("配置继承 forward_x11: true 在 DISPLAY 为空时应降级继续且远端无 DISPLAY: code=%d err=%v stdout=%q stderr=%q",
			code, err, stdout, stderr)
	}

	// Second minimal sshd with X11Forwarding no.
	noX11SB := startRealSSHDSandboxWithX11(t, sb.tools, false)
	defer noX11SB.Close()
	isoNoX11 := newShortIsolatedEnv(t)
	noX11KH := noX11SB.writeKnownHostLine(t, isoNoX11)
	realCookie := []byte{0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40}
	mockSrv := startMockX11Server(t, realCookie)
	xaPath := writeMockXAuthorityFile(t, t.TempDir(), "nox11.Xauthority", mockSrv.DisplayNum(), realCookie)
	withDispEnv := mergeEnv(isoNoX11.env, map[string]string{
		"DISPLAY":    mockSrv.Display(),
		"XAUTHORITY": xaPath,
	})

	argsReject := append(sshBaseArgsForSandbox(noX11SB, noX11KH), "-Y", "127.0.0.1", "echo should-fail-sshd-reject")
	stdout, stderr, code, err = runCompiledXops(binPath, withDispEnv, nil, argsReject...)
	if err != nil || code == 0 || strings.Contains(stdout, "should-fail-sshd-reject") {
		t.Fatalf("远端 sshd X11Forwarding no 时显式 -Y 必须 fail-closed 返回非零: code=%d err=%v stdout=%q stderr=%q",
			code, err, stdout, stderr)
	}

	writeXopsConfigYAML(t, isoNoX11, `version: 2
policy:
  cli_default: direct_operator
options:
  forward_x11: true
  forward_x11_trusted: true
`)
	argsInhReject := append(sshBaseArgsForSandbox(noX11SB, noX11KH),
		"127.0.0.1", `test -z "${DISPLAY:-}" && echo inherited-sshd-reject-ok`,
	)
	stdout, stderr, code, err = runCompiledXops(binPath, withDispEnv, nil, argsInhReject...)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "inherited-sshd-reject-ok" {
		t.Fatalf("远端 sshd X11Forwarding no 时配置继承 forward_x11: true 应继续执行且远端无 DISPLAY: code=%d err=%v stdout=%q stderr=%q",
			code, err, stdout, stderr)
	}
}

func assertRealSSHX11MuxMatrix(t *testing.T, sb *realSSHDSandbox, binPath, probePath string) {
	assertRealSSHX11TrustedMasterAndNativeReject(t, sb, binPath, probePath)
	assertRealSSHX11DisabledMasterFallbackAndReject(t, sb, binPath, probePath)
	assertRealSSHX11UntrustedMasterFallbackAndReject(t, sb, binPath, probePath)
}

func startDetachedXOpsMasterForX11(
	t *testing.T,
	sb *realSSHDSandbox,
	binPath string,
	iso isolatedTestEnv,
	knownHosts, ctlSock string,
	extraFlags ...string,
) {
	t.Helper()
	masterEnv := mergeEnv(iso.env, map[string]string{"DISPLAY": "", "XAUTHORITY": ""})
	args := append([]string{"ssh", "-M", "-N", "-f", "-S", ctlSock}, extraFlags...)
	args = append(args,
		"-p", sb.port, "-l", sb.tools.username, "-i", sb.userKey,
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+knownHosts,
		"127.0.0.1",
	)
	stdout, stderr, code, err := runCompiledXops(binPath, masterEnv, nil, args...)
	if err != nil || code != 0 {
		t.Fatalf("启动脱离态 xops Master(%v) 失败: code=%d err=%v stdout=%q stderr=%q", extraFlags, code, err, stdout, stderr)
	}
	t.Cleanup(func() {
		_, _, _, _ = runCompiledXops(binPath, masterEnv, nil,
			"ssh", "-S", ctlSock, "-p", sb.port, "-l", sb.tools.username,
			"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+knownHosts,
			"-O", "exit", "127.0.0.1",
		)
	})
	waitForUnixSocket(t, ctlSock, 10*time.Second)
	ensureNoHandshakeSocketsLeft(t, iso)
}

func assertRealSSHX11TrustedMasterAndNativeReject(t *testing.T, sb *realSSHDSandbox, binPath, probePath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	ctlSock := shortE2EMuxSocketPath(t, "x11y.sock")
	startDetachedXOpsMasterForX11(t, sb, binPath, iso, knownHosts, ctlSock, "-Y")

	beforeAccepted := strings.Count(sb.readLogs(), "Accepted publickey")
	workDir := t.TempDir()

	// Passenger 1: -Y over -Y Master (reuses Master without new sshd auth).
	cookieY := []byte{0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50}
	mockY := startMockX11Server(t, cookieY)
	xaY := writeMockXAuthorityFile(t, workDir, "mux_y.Xauthority", mockY.DisplayNum(), cookieY)
	envY := mergeEnv(iso.env, map[string]string{"DISPLAY": mockY.Display(), "XAUTHORITY": xaY})
	cmdY := buildRemoteX11ProbeCmd(sb.tools.python3Bin, probePath, "echo", sb.tools.xauthBin, "l", "mux-trusted-ok")
	argsY := append(sshBaseArgsForSandbox(sb, knownHosts), "-S", ctlSock, "-Y", "127.0.0.1", cmdY)
	stdout, stderr, code, err := runCompiledXops(binPath, envY, nil, argsY...)
	if err != nil || code != 0 {
		t.Fatalf("-Y Master 复用 -Y 乘客失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertX11EchoAndRealCookie(t, stdout, "mux-trusted-ok", mockY)

	// Passenger 2: -X over -Y Master (downgraded to untrusted per passenger, zero new sshd auth).
	cookieX := []byte{0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60}
	mockX := startMockX11Server(t, cookieX)
	argvLog := filepath.Join(workDir, "mux_xauth.jsonl")
	mockXAuth := writeMockUntrustedXAuthScript(t, sb.tools.python3Bin, workDir, "mux-xauth.sh", argvLog, mockX.DisplayNum(), cookieX)
	envX := mergeEnv(iso.env, map[string]string{"DISPLAY": mockX.Display(), "XAUTHORITY": ""})
	cmdX := buildRemoteX11ProbeCmd(sb.tools.python3Bin, probePath, "echo", sb.tools.xauthBin, "B", "mux-untrusted-ok")
	argsX := append(sshBaseArgsForSandbox(sb, knownHosts),
		"-S", ctlSock, "-X", "-o", "XAuthLocation="+mockXAuth, "127.0.0.1", cmdX,
	)
	stdout, stderr, code, err = runCompiledXops(binPath, envX, nil, argsX...)
	if err != nil || code != 0 {
		t.Fatalf("-Y Master 复用 -X 乘客失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertX11EchoAndRealCookie(t, stdout, "mux-untrusted-ok", mockX)
	assertX11RunDirEmpty(t, iso)

	if afterAccepted := strings.Count(sb.readLogs(), "Accepted publickey"); afterAccepted != beforeAccepted {
		t.Fatalf("-Y Master 复用 -Y/-X 乘客不应新增 sshd 认证: before=%d after=%d", beforeAccepted, afterAccepted)
	}

	// Inbound native /usr/bin/ssh -X -> xops Master MUST remain rejected!
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	nativeEnv := mergeEnv(iso.env, map[string]string{"DISPLAY": mockY.Display(), "XAUTHORITY": xaY, "SSH_AUTH_SOCK": ""})
	stdout, stderr, code, err = runCmdWithEnv(ctx, nativeEnv, nil, sb.tools.sshBin,
		"-X", "-S", ctlSock, "-p", sb.port, "-l", sb.tools.username,
		"-o", "BatchMode=yes", "-o", "PubkeyAuthentication=no",
		"-o", "ControlMaster=no", "-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+knownHosts,
		"127.0.0.1", "echo native-inbound-x11-should-fail",
	)
	if err != nil || code == 0 || strings.Contains(stdout, "native-inbound-x11-should-fail") ||
		!strings.Contains(stderr, "Master refused session request") {
		t.Fatalf("入站原生 /usr/bin/ssh -X 复用 xops Master 必须保持拒绝: code=%d err=%v stdout=%q stderr=%q",
			code, err, stdout, stderr)
	}
}

func assertRealSSHX11DisabledMasterFallbackAndReject(t *testing.T, sb *realSSHDSandbox, binPath, probePath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	ctlSock := shortE2EMuxSocketPath(t, "x11n.sock")
	startDetachedXOpsMasterForX11(t, sb, binPath, iso, knownHosts, ctlSock)

	assertMuxIncompatDashYRejectAndAutoFallback(t, sb, binPath, probePath, iso, knownHosts, ctlSock, "disabled-master")
}

func assertRealSSHX11UntrustedMasterFallbackAndReject(t *testing.T, sb *realSSHDSandbox, binPath, probePath string) {
	iso := newShortIsolatedEnv(t)
	knownHosts := sb.writeKnownHostLine(t, iso)
	ctlSock := shortE2EMuxSocketPath(t, "x11x.sock")
	startDetachedXOpsMasterForX11(t, sb, binPath, iso, knownHosts, ctlSock, "-X")

	beforeAccepted := strings.Count(sb.readLogs(), "Accepted publickey")
	workDir := t.TempDir()
	cookieX := []byte{0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70}
	mockX := startMockX11Server(t, cookieX)
	argvLog := filepath.Join(workDir, "mux_untr_xauth.jsonl")
	mockXAuth := writeMockUntrustedXAuthScript(t, sb.tools.python3Bin, workDir, "mux-untr.sh", argvLog, mockX.DisplayNum(), cookieX)
	envX := mergeEnv(iso.env, map[string]string{"DISPLAY": mockX.Display(), "XAUTHORITY": ""})
	cmdX := buildRemoteX11ProbeCmd(sb.tools.python3Bin, probePath, "echo", sb.tools.xauthBin, "l", "untrusted-master-x-ok")
	argsX := append(sshBaseArgsForSandbox(sb, knownHosts),
		"-S", ctlSock, "-X", "-o", "XAuthLocation="+mockXAuth, "127.0.0.1", cmdX,
	)
	stdout, stderr, code, err := runCompiledXops(binPath, envX, nil, argsX...)
	if err != nil || code != 0 {
		t.Fatalf("-X Master 复用 -X 乘客失败: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	assertX11EchoAndRealCookie(t, stdout, "untrusted-master-x-ok", mockX)
	assertX11RunDirEmpty(t, iso)
	if afterAccepted := strings.Count(sb.readLogs(), "Accepted publickey"); afterAccepted != beforeAccepted {
		t.Fatalf("-X Master 复用 -X 乘客不应新增 sshd 认证: before=%d after=%d", beforeAccepted, afterAccepted)
	}

	assertMuxIncompatDashYRejectAndAutoFallback(t, sb, binPath, probePath, iso, knownHosts, ctlSock, "untrusted-master")
}

func assertMuxIncompatDashYRejectAndAutoFallback(
	t *testing.T,
	sb *realSSHDSandbox,
	binPath, probePath string,
	iso isolatedTestEnv,
	knownHosts, ctlSock, label string,
) {
	t.Helper()
	cookieY := []byte{0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f, 0x80}
	mockY := startMockX11Server(t, cookieY)
	xaY := writeMockXAuthorityFile(t, t.TempDir(), label+".Xauthority", mockY.DisplayNum(), cookieY)
	envY := mergeEnv(iso.env, map[string]string{"DISPLAY": mockY.Display(), "XAUTHORITY": xaY})

	// Explicit -S -> fail closed!
	beforeReject := strings.Count(sb.readLogs(), "Accepted publickey")
	argsStrict := append(sshBaseArgsForSandbox(sb, knownHosts),
		"-S", ctlSock, "-Y", "127.0.0.1", "echo should-not-run-"+label,
	)
	stdout, stderr, code, err := runCompiledXops(binPath, envY, nil, argsStrict...)
	if err != nil || code == 0 || strings.Contains(stdout, "should-not-run-"+label) {
		t.Fatalf("%s 下显式 -S 请求 -Y 必须 fail-closed 失败: code=%d err=%v stdout=%q stderr=%q",
			label, code, err, stdout, stderr)
	}
	if afterReject := strings.Count(sb.readLogs(), "Accepted publickey"); afterReject != beforeReject {
		t.Fatalf("%s 显式 -S 失败不应回落新建 sshd 连接: before=%d after=%d", label, beforeReject, afterReject)
	}

	// ControlMaster=auto -> falls back to direct connection and succeeds with real cookie swap!
	payload := "auto-fallback-" + label
	cmdY := buildRemoteX11ProbeCmd(sb.tools.python3Bin, probePath, "echo", sb.tools.xauthBin, "l", payload)
	argsAuto := append(sshBaseArgsForSandbox(sb, knownHosts),
		"-o", "ControlPath="+ctlSock, "-o", "ControlMaster=auto", "-Y", "127.0.0.1", cmdY,
	)
	stdout, stderr, code, err = runCompiledXops(binPath, envY, nil, argsAuto...)
	if err != nil || code != 0 {
		t.Fatalf("%s 下 ControlMaster=auto 回落直连 -Y 失败: code=%d err=%v stdout=%q stderr=%q",
			label, code, err, stdout, stderr)
	}
	assertX11EchoAndRealCookie(t, stdout, payload, mockY)
	if afterFallback := strings.Count(sb.readLogs(), "Accepted publickey"); afterFallback != beforeReject+1 {
		t.Fatalf("%s ControlMaster=auto 回落直连应新增 1 次 sshd 认证: before=%d after=%d",
			label, beforeReject, afterFallback)
	}
}

func assertX11EchoAndRealCookie(t *testing.T, stdout, wantPayload string, mockSrv *mockX11Server) {
	t.Helper()
	kv := parseKeyValueLines(stdout)
	if kv["REMOTE_DISPLAY"] == "" || kv["X11_ECHO_OK"] != wantPayload {
		t.Fatalf("远端 X11 探针输出失配: kv=%v wantPayload=%q stdout=%q", kv, wantPayload, stdout)
	}
	fakeHex := kv["REMOTE_FAKE_COOKIE"]
	if len(fakeHex) != 32 || fakeHex == mockSrv.ExpectedCookieHex() {
		t.Fatalf("远端必须收到独立伪 Cookie: fake=%q real=%q", fakeHex, mockSrv.ExpectedCookieHex())
	}
	recs := mockSrv.Records()
	if len(recs) == 0 {
		t.Fatalf("本地 Mock X11 Server 未收到任何连接")
	}
	last := recs[len(recs)-1]
	if !last.Authed || last.AuthDataHex != mockSrv.ExpectedCookieHex() || last.AuthDataHex == fakeHex {
		t.Fatalf("本地 Mock X11 Server 必须收到真实 Cookie 而非伪 Cookie: last=%+v real=%q fake=%q",
			last, mockSrv.ExpectedCookieHex(), fakeHex)
	}
}
