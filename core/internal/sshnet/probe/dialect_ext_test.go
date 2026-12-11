package probe_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/internal/sshnet/probe"
)

func fishHandler(version, osName, shellPath string, interps ...string) func(string) probeReply {
	return func(cmd string) probeReply {
		if strings.Contains(cmd, "__XOPS_DIALECT_FISH__") {
			return probeReply{
				stdout: "__XOPS_DIALECT_FISH__:" + version + "\n" +
					"__XOPS_FISH_OS__:" + osName + "\n" +
					"__XOPS_FISH_SHELL__:" + shellPath + "\n",
			}
		}
		if strings.Contains(cmd, "command -q $i") && strings.Contains(cmd, "__XOPS_INTERP_END__") {
			return formatInterpReply(interps...)
		}
		return probeReply{exitCode: 127}
	}
}

func cshHandler(osName, shellPath string, interps ...string) func(string) probeReply {
	return func(cmd string) probeReply {
		if strings.Contains(cmd, "__XOPS_DIALECT_CSH__") {
			return probeReply{stdout: "\n__XOPS_DIALECT_CSH__:" + osName + ":" + shellPath + "\n"}
		}
		if strings.HasPrefix(cmd, "sh -c ") && strings.Contains(cmd, "__XOPS_INTERP_END__") {
			return formatInterpReply(interps...)
		}
		return probeReply{exitCode: 1}
	}
}

func formatInterpReply(interps ...string) probeReply {
	var b strings.Builder
	for _, it := range interps {
		b.WriteString("__XOPS_INTERP__:" + it + "\n")
	}
	b.WriteString("__XOPS_INTERP_END__\n")
	return probeReply{stdout: b.String()}
}

func TestProber_FishAndCshDialects(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("FishWithStaleShellEnv", testProbeFishStaleShell)
	t.Run("FishFallbackToBashWhenUnavailable", testProbeFishFallbackBash)
	t.Run("CshOnFreeBSD", testProbeCshFreeBSD)
	t.Run("TcshOnFreeBSD", testProbeTcshFreeBSD)
	t.Run("CshEmptyShellFallback", testProbeCshEmptyShell)
	t.Run("POSIXWrapperPreferFishAndTcsh", testProbePOSIXPreferFishTcsh)
	t.Run("FishAndCshStage1Only", testProbeFishCshStage1Only)
	t.Run("CshStage2UsesPATHShAndStage1LeadingNewlineForNoNewlineRCBanner", testProbeCshPATHShAndRCBanner)
	t.Run("CshUnsetShellBlockIf", testProbeCshUnsetShellBlockIf)
	t.Run("PowerShellStage2LeadingNewlineForProfileBanner", testProbePowerShellStage2ProfileBanner)
}

func testProbeCshPATHShAndRCBanner(t *testing.T) {
	defer goleak.VerifyNone(t)
	stub, conn := newProbeSSHConn(t, func(cmd string) probeReply {
		if strings.Contains(cmd, "__XOPS_DIALECT_CSH__") {
			if !strings.HasPrefix(cmd, "echo \"\"\n") {
				return probeReply{stdout: "RC_BANNER_NO_NL__XOPS_DIALECT_CSH__:FreeBSD:/bin/tcsh\n"}
			}
			return probeReply{stdout: "RC_BANNER_NO_NL\n__XOPS_DIALECT_CSH__:FreeBSD:/bin/tcsh\n"}
		}
		if strings.HasPrefix(cmd, "sh -c ") && strings.Contains(cmd, "|| /bin/sh -c ") && strings.Contains(cmd, "__XOPS_INTERP_END__") {
			return probeReply{stdout: "RC_BANNER_NO_NL\n__XOPS_INTERP__:sh\n__XOPS_INTERP__:tcsh\n__XOPS_INTERP_END__\n"}
		}
		return probeReply{exitCode: 1}
	})
	defer func() { _ = conn.Close() }()
	pr, _ := probe.NewProber(probe.Config{})
	res, err := pr.ProbeShell(context.Background(), conn)
	if err != nil {
		t.Fatalf("ProbeShell(csh non-FHS + no-newline rc banner): %v", err)
	}
	if res.Dialect() != execution.DialectCsh || res.Interpreter() != execution.InterpreterTcsh {
		t.Fatalf("csh 探测结果异常: dialect=%s interp=%s", res.Dialect(), res.Interpreter())
	}
	seenAll := strings.Join(stub.seenCmds, "\n")
	for _, want := range []string{
		`printf '\n__XOPS_DIALECT_POSIX__:`,
		`echo. && echo __XOPS_DIALECT_CMD__:`,
		`Write-Output '';`,
		`printf '\n__XOPS_DIALECT_FISH__:`,
		"echo \"\"\nif ($?shell) then\n",
		"\nelse\n",
		"\nendif\n",
	} {
		if !strings.Contains(seenAll, want) {
			t.Fatalf("Stage-1 探针缺少预期片段 %q，实际命令列表:\n%s", want, seenAll)
		}
	}
	if strings.Contains(seenAll, "if ($?shell) echo") {
		t.Fatalf("Stage-1 csh 探针不得使用单行 if ($?shell) echo（unset shell 会提前展开报错），实际:\n%s", seenAll)
	}
}

func testProbeCshUnsetShellBlockIf(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, cshConn := newProbeSSHConn(t, cshUnsetShellHandler)
	defer func() { _ = cshConn.Close() }()
	pr, _ := probe.NewProber(probe.Config{})
	cshRes, err := pr.ProbeShell(context.Background(), cshConn)
	if err != nil {
		t.Fatalf("ProbeShell(csh unset shell): %v", err)
	}
	if cshRes.Dialect() != execution.DialectCsh || cshRes.OSFamily() != "freebsd" || cshRes.Interpreter() != execution.InterpreterCsh {
		t.Fatalf("csh unset shell 探测异常: dialect=%s os=%q interp=%s", cshRes.Dialect(), cshRes.OSFamily(), cshRes.Interpreter())
	}
}

func cshUnsetShellHandler(cmd string) probeReply {
	if strings.Contains(cmd, "__XOPS_DIALECT_CSH__") {
		if strings.Contains(cmd, "if ($?shell) echo") {
			return probeReply{stdout: "shell: Undefined variable.\n", exitCode: 1}
		}
		if strings.Contains(cmd, "if ($?shell) then\n") && strings.Contains(cmd, "\nelse\n") && strings.Contains(cmd, "\nendif") {
			return probeReply{stdout: "\n__XOPS_DIALECT_CSH__:FreeBSD:\n"}
		}
		return probeReply{exitCode: 1}
	}
	if strings.HasPrefix(cmd, "sh -c ") && strings.Contains(cmd, "__XOPS_INTERP_END__") {
		return formatInterpReply("sh", "csh", "tcsh")
	}
	return probeReply{exitCode: 1}
}

func testProbePowerShellStage2ProfileBanner(t *testing.T) {
	defer goleak.VerifyNone(t)
	psStub, psConn := newProbeSSHConn(t, powerShellNoNewlineBannerHandler)
	defer func() { _ = psConn.Close() }()
	pr, _ := probe.NewProber(probe.Config{})
	psRes, err := pr.ProbeShell(context.Background(), psConn)
	if err != nil {
		t.Fatalf("ProbeShell(powershell no-newline $PROFILE): %v", err)
	}
	if psRes.Dialect() != execution.DialectPowerShell || psRes.Interpreter() != execution.InterpreterPowerShell {
		t.Fatalf("PowerShell $PROFILE 横幅探测异常: dialect=%s interp=%s", psRes.Dialect(), psRes.Interpreter())
	}
	if !strings.Contains(strings.Join(psStub.seenCmds, "\n"), "try { [Console]::WriteLine(''); ") {
		t.Fatalf("PowerShell Stage-2 探针缺少前导 [Console]::WriteLine('')，实际:\n%s", strings.Join(psStub.seenCmds, "\n"))
	}
}

func powerShellNoNewlineBannerHandler(cmd string) probeReply {
	if strings.Contains(cmd, "__XOPS_DIALECT_POWERSHELL__") {
		return probeReply{stdout: "PS_PROFILE_NO_NL\n__XOPS_DIALECT_POWERSHELL__:7.4.6\n__XOPS_PLATFORM__:Win32NT\n"}
	}
	if strings.Contains(cmd, "PSModuleAutoLoadingPreference") && strings.Contains(cmd, "__XOPS_INTERP_END__") {
		if !strings.Contains(cmd, "try { [Console]::WriteLine(''); ") {
			return probeReply{stdout: "PS_PROFILE_NO_NL__XOPS_INTERP__:powershell\r\n__XOPS_INTERP__:cmd\r\n__XOPS_INTERP_END__\r\n"}
		}
		return probeReply{stdout: "PS_PROFILE_NO_NL\r\n__XOPS_INTERP__:powershell\r\n__XOPS_INTERP__:pwsh\r\n__XOPS_INTERP__:cmd\r\n__XOPS_INTERP_END__\r\n"}
	}
	return probeReply{exitCode: 1}
}

func testProbeFishStaleShell(t *testing.T) {
	defer goleak.VerifyNone(t)
	stub, conn := newProbeSSHConn(t, fishHandler("4.9.3", "Linux", "/bin/bash", "bash", "sh", "zsh", "fish"))
	defer func() { _ = conn.Close() }()
	pr, _ := probe.NewProber(probe.Config{})
	res, err := pr.ProbeShell(context.Background(), conn)
	if err != nil {
		t.Fatalf("ProbeShell(fish): %v", err)
	}
	if res.Dialect() != execution.DialectFish || res.Interpreter() != execution.InterpreterFish ||
		res.OSFamily() != "linux" || res.ProbeStage() != 2 || res.RawBanner() != "fish:4.9.3" {
		t.Fatalf("Fish 探测结果异常: dialect=%s interp=%s os=%q stage=%d banner=%q",
			res.Dialect(), res.Interpreter(), res.OSFamily(), res.ProbeStage(), res.RawBanner())
	}
	if res.LaunchProfile().IsPOSIXBourne() {
		t.Fatal("INV-E4 违例：Fish 探测产出的 LaunchProfile 不得满足 IsPOSIXBourne")
	}
	if len(stub.seenCmds) != 5 {
		t.Fatalf("Fish 两阶段探测命令数异常: got=%d want=5", len(stub.seenCmds))
	}
}

func testProbeFishFallbackBash(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, conn := newProbeSSHConn(t, fishHandler("3.7.1", "Darwin", "/usr/local/bin/fish", "bash", "sh"))
	defer func() { _ = conn.Close() }()
	pr, _ := probe.NewProber(probe.Config{})
	res, err := pr.ProbeShell(context.Background(), conn)
	if err != nil {
		t.Fatalf("ProbeShell(fish->bash): %v", err)
	}
	if res.Dialect() != execution.DialectFish || res.Interpreter() != execution.InterpreterBash ||
		res.OSFamily() != "darwin" || res.LaunchProfile().IsPOSIXBourne() {
		t.Fatalf("Fish 降级 bash 结果异常: dialect=%s interp=%s os=%q posix=%v",
			res.Dialect(), res.Interpreter(), res.OSFamily(), res.LaunchProfile().IsPOSIXBourne())
	}
}

func testProbeCshFreeBSD(t *testing.T) {
	defer goleak.VerifyNone(t)
	stub, conn := newProbeSSHConn(t, cshHandler("FreeBSD", "/bin/csh", "sh", "csh", "tcsh"))
	defer func() { _ = conn.Close() }()
	pr, _ := probe.NewProber(probe.Config{})
	res, err := pr.ProbeShell(context.Background(), conn)
	if err != nil {
		t.Fatalf("ProbeShell(csh/freebsd): %v", err)
	}
	if res.Dialect() != execution.DialectCsh || res.Interpreter() != execution.InterpreterCsh ||
		res.OSFamily() != "freebsd" || res.ProbeStage() != 2 || res.RawBanner() != "csh:/bin/csh" {
		t.Fatalf("Csh 探测结果异常: dialect=%s interp=%s os=%q stage=%d banner=%q",
			res.Dialect(), res.Interpreter(), res.OSFamily(), res.ProbeStage(), res.RawBanner())
	}
	if res.LaunchProfile().IsPOSIXBourne() {
		t.Fatal("INV-E4 违例：Csh 探测产出的 LaunchProfile 不得满足 IsPOSIXBourne")
	}
	if len(stub.seenCmds) != 6 {
		t.Fatalf("Csh 两阶段探测命令数异常: got=%d want=6", len(stub.seenCmds))
	}
}

func testProbeTcshFreeBSD(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, conn := newProbeSSHConn(t, cshHandler("FreeBSD", "/bin/tcsh", "sh", "csh", "tcsh"))
	defer func() { _ = conn.Close() }()
	pr, _ := probe.NewProber(probe.Config{})
	res, err := pr.ProbeShell(context.Background(), conn)
	if err != nil {
		t.Fatalf("ProbeShell(tcsh/freebsd): %v", err)
	}
	if res.Dialect() != execution.DialectCsh || res.Interpreter() != execution.InterpreterTcsh ||
		res.OSFamily() != "freebsd" || res.RawBanner() != "csh:/bin/tcsh" {
		t.Fatalf("Tcsh 探测结果异常: dialect=%s interp=%s os=%q banner=%q",
			res.Dialect(), res.Interpreter(), res.OSFamily(), res.RawBanner())
	}
}

func testProbeCshEmptyShell(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, conn1 := newProbeSSHConn(t, cshHandler("FreeBSD", "", "sh", "tcsh", "csh"))
	defer func() { _ = conn1.Close() }()
	pr, _ := probe.NewProber(probe.Config{})
	res1, err := pr.ProbeShell(context.Background(), conn1)
	if err != nil || res1.Interpreter() != execution.InterpreterCsh || res1.RawBanner() != "csh" {
		t.Fatalf("Csh 空 shell 默认推荐异常: err=%v interp=%s banner=%q", err, res1.Interpreter(), res1.RawBanner())
	}
	_, conn2 := newProbeSSHConn(t, cshHandler("FreeBSD", "", "tcsh"))
	defer func() { _ = conn2.Close() }()
	res2, err := pr.ProbeShell(context.Background(), conn2)
	if err != nil || res2.Interpreter() != execution.InterpreterTcsh {
		t.Fatalf("Csh 仅安装 tcsh 降级推荐异常: err=%v interp=%s", err, res2.Interpreter())
	}
}

func testProbePOSIXPreferFishTcsh(t *testing.T) {
	defer goleak.VerifyNone(t)
	pr, _ := probe.NewProber(probe.Config{})

	_, connFish := newProbeSSHConn(t, posixHandler("Linux", "/usr/local/bin/fish", "bash", "sh", "fish"))
	defer func() { _ = connFish.Close() }()
	resFish, err := pr.ProbeShell(context.Background(), connFish)
	if err != nil || resFish.Dialect() != execution.DialectPOSIX || resFish.Interpreter() != execution.InterpreterFish {
		t.Fatalf("POSIX 外层壳下 fish 首选异常: err=%v dialect=%s interp=%s", err, resFish.Dialect(), resFish.Interpreter())
	}
	if resFish.LaunchProfile().IsPOSIXBourne() {
		t.Fatal("INV-E4 违例：POSIX+fish 不得满足 IsPOSIXBourne")
	}

	_, connTcsh := newProbeSSHConn(t, posixHandler("FreeBSD", "/usr/local/bin/tcsh", "sh", "csh", "tcsh"))
	defer func() { _ = connTcsh.Close() }()
	resTcsh, err := pr.ProbeShell(context.Background(), connTcsh)
	if err != nil || resTcsh.Dialect() != execution.DialectPOSIX || resTcsh.Interpreter() != execution.InterpreterTcsh {
		t.Fatalf("POSIX 外层壳下 tcsh 首选异常: err=%v dialect=%s interp=%s", err, resTcsh.Dialect(), resTcsh.Interpreter())
	}
}

func testProbeFishCshStage1Only(t *testing.T) {
	defer goleak.VerifyNone(t)
	pr, _ := probe.NewProber(probe.Config{Stage1Only: true})

	stubFish, connFish := newProbeSSHConn(t, fishHandler("4.0.0", "Linux", ""))
	defer func() { _ = connFish.Close() }()
	resFish, err := pr.ProbeShell(context.Background(), connFish)
	if err != nil || resFish.ProbeStage() != 1 || resFish.Dialect() != execution.DialectFish ||
		resFish.Interpreter() != execution.InterpreterServer || len(stubFish.seenCmds) != 4 {
		t.Fatalf("Fish Stage1Only 结果异常: err=%v stage=%d dialect=%s interp=%s cmds=%d",
			err, resFish.ProbeStage(), resFish.Dialect(), resFish.Interpreter(), len(stubFish.seenCmds))
	}

	stubCsh, connCsh := newProbeSSHConn(t, cshHandler("FreeBSD", "/bin/csh"))
	defer func() { _ = connCsh.Close() }()
	resCsh, err := pr.ProbeShell(context.Background(), connCsh)
	if err != nil || resCsh.ProbeStage() != 1 || resCsh.Dialect() != execution.DialectCsh ||
		resCsh.Interpreter() != execution.InterpreterServer || len(stubCsh.seenCmds) != 5 {
		t.Fatalf("Csh Stage1Only 结果异常: err=%v stage=%d dialect=%s interp=%s cmds=%d",
			err, resCsh.ProbeStage(), resCsh.Dialect(), resCsh.Interpreter(), len(stubCsh.seenCmds))
	}
}

func TestProber_FishAndCshFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	cases := []struct {
		name    string
		handler func(string) probeReply
	}{
		{
			name: "FishMissingOSFrame",
			handler: func(cmd string) probeReply {
				if strings.Contains(cmd, "__XOPS_DIALECT_FISH__") {
					return probeReply{stdout: "__XOPS_DIALECT_FISH__:4.0.0\n__XOPS_FISH_SHELL__:/usr/bin/fish\n"}
				}
				return probeReply{exitCode: 1}
			},
		},
		{
			name: "FishInvalidVersion",
			handler: func(cmd string) probeReply {
				if strings.Contains(cmd, "__XOPS_DIALECT_FISH__") {
					return probeReply{stdout: "__XOPS_DIALECT_FISH__:bad..ver\n__XOPS_FISH_OS__:Linux\n__XOPS_FISH_SHELL__:/usr/bin/fish\n"}
				}
				return probeReply{exitCode: 1}
			},
		},
		{
			name: "FishRelativeShellPath",
			handler: func(cmd string) probeReply {
				if strings.Contains(cmd, "__XOPS_DIALECT_FISH__") {
					return probeReply{stdout: "__XOPS_DIALECT_FISH__:4.0.0\n__XOPS_FISH_OS__:Linux\n__XOPS_FISH_SHELL__:fish\n"}
				}
				return probeReply{exitCode: 1}
			},
		},
		{
			name: "CshRelativeShellPath",
			handler: func(cmd string) probeReply {
				if strings.Contains(cmd, "__XOPS_DIALECT_CSH__") {
					return probeReply{stdout: "__XOPS_DIALECT_CSH__:FreeBSD:bin/csh\n"}
				}
				return probeReply{exitCode: 1}
			},
		},
		{
			name:    "CshNoCompatibleUnixInterpreter",
			handler: cshHandler("FreeBSD", "/bin/csh", "powershell"),
		},
		{
			name:    "FishDuplicateInterpreterFrame",
			handler: fishHandler("4.0.0", "Linux", "/usr/bin/fish", "fish", "fish"),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(st *testing.T) {
			defer goleak.VerifyNone(st)
			_, conn := newProbeSSHConn(st, tc.handler)
			defer func() { _ = conn.Close() }()
			pr, _ := probe.NewProber(probe.Config{})
			if _, err := pr.ProbeShell(context.Background(), conn); !errors.Is(err, probe.ErrProbeFailed) {
				st.Fatalf("%s 期望 ErrProbeFailed，实际=%v", tc.name, err)
			}
		})
	}
}
