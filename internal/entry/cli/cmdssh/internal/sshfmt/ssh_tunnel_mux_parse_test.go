package sshfmt_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	rooti18n "github.com/wentf9/xops-cli/internal/i18n"
)

func assertUsageErrID(t *testing.T, label string, err error, want domi18n.MessageID) {
	t.Helper()
	if !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("%s 期望 ErrUsage，实际=%v", label, err)
	}
	got, ok := domi18n.ErrorID(err)
	if !ok || got != want {
		t.Fatalf("%s ErrorID=(%q,%v), want %q (err=%v)", label, got, ok, want, err)
	}
}

func optUserString(layer option.OptionLayer) string {
	if u, ok := layer.User().Get(); ok {
		return u.String()
	}
	return ""
}

func TestParseSSHArgs_PostTargetFlagsAndBoundaries(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertSSHPostTargetFlags(t)
	assertSSHDashAndHelpBoundaries(t)
}

func assertSSHPostTargetFlags(t *testing.T) {
	t.Helper()
	// 1. ssh node1 -vvv
	p1, err := sshfmt.ParseSSHArgs([]string{"node1", "-vvv"})
	if err != nil || p1.TargetSpec != "node1" || len(p1.CommandArgs) != 0 || p1.Diag.ActiveLevel() != 3 {
		t.Fatalf("ssh node1 -vvv 异常: %+v err=%v", p1, err)
	}
	// 2. ssh node1 -p2222 uname -a
	p2, err := sshfmt.ParseSSHArgs([]string{"node1", "-p2222", "uname", "-a"})
	if err != nil || p2.TargetSpec != "node1" || p2.CLIOptions.Port().OrElse(0) != 2222 || !slices.Equal(p2.CommandArgs, []string{"uname", "-a"}) {
		t.Fatalf("ssh node1 -p2222 uname -a 异常: %+v err=%v", p2, err)
	}
	// 3. ssh node1 -G --json
	p3, err := sshfmt.ParseSSHArgs([]string{"node1", "-G", "--json"})
	if err != nil || p3.TargetSpec != "node1" || !p3.DumpConfig || !p3.JSON || !p3.Common.JSON || !p3.Common.JSONExplicit.OrElse(false) {
		t.Fatalf("ssh node1 -G --json 异常: %+v err=%v", p3, err)
	}
}

func assertSSHDashAndHelpBoundaries(t *testing.T) {
	t.Helper()
	// 4. ssh node1 -- -z 与 ssh -- -host cmd
	p4, err := sshfmt.ParseSSHArgs([]string{"node1", "--", "-z"})
	if err != nil || p4.TargetSpec != "node1" || !slices.Equal(p4.CommandArgs, []string{"-z"}) {
		t.Fatalf("ssh node1 -- -z 异常: %+v err=%v", p4, err)
	}
	p5, err := sshfmt.ParseSSHArgs([]string{"--", "-host", "cmd"})
	if err != nil || p5.TargetSpec != "-host" || !slices.Equal(p5.CommandArgs, []string{"cmd"}) {
		t.Fatalf("ssh -- -host cmd 异常: %+v err=%v", p5, err)
	}
	// 5. 远端命令区透传 --json/--lang/-h；目标后独立 -h 短路帮助；-lh 消费紧贴值 "h"。
	p6, err := sshfmt.ParseSSHArgs([]string{"node1", "ls", "-h", "--json", "--lang", "zh"})
	if err != nil || p6.ShowHelp || p6.Common.JSON || p6.Common.Locale.IsSome() || !slices.Equal(p6.CommandArgs, []string{"ls", "-h", "--json", "--lang", "zh"}) {
		t.Fatalf("远端命令区透传异常: %+v err=%v", p6, err)
	}
	p7, err := sshfmt.ParseSSHArgs([]string{"--lang", "zh", "node1", "-h"})
	if err != nil || !p7.ShowHelp || !p7.Common.ShowHelp || p7.Common.Locale.OrElse(domi18n.LocaleInvalid) != domi18n.LocaleZh {
		t.Fatalf("目标后独立 -h 应保留前置 --lang zh 并短路帮助: %+v err=%v", p7, err)
	}
	p8, err := sshfmt.ParseSSHArgs([]string{"-lh", "node1"})
	if err != nil || optUserString(p8.CLIOptions) != "h" {
		t.Fatalf("-lh 应作为 -l 紧贴值 h: %+v err=%v", p8, err)
	}
	// 6. 独立 -h 禁混写与目标后未知短标拒绝。
	for _, bad := range []string{"-vh", "-hl", "-thl", "-hh"} {
		_, err := sshfmt.ParseSSHArgs([]string{bad, "node1"})
		assertUsageErrID(t, "ssh "+bad, err, rooti18n.KeyCLIShortHelpNoCluster)
	}
	_, err = sshfmt.ParseSSHArgs([]string{"node1", "-z"})
	assertUsageErrID(t, "ssh node1 -z", err, rooti18n.KeyCLIUnknownShortFlag)
	// 7. --json 与 -t/-tt/-o RequestTTY=yes|force 互斥；-T、-G、--json=false 放行。
	for _, bad := range [][]string{
		{"--json", "-t", "node1", "id"},
		{"--json", "-tt", "--sudo", "node1", "id"},
		{"--json", "-o", "RequestTTY=yes", "node1", "id"},
		{"--json", "-o", "RequestTTY=force", "node1", "id"},
	} {
		_, jErr := sshfmt.ParseSSHArgs(bad)
		assertUsageErrID(t, "ssh "+bad[1], jErr, rooti18n.KeyCLIInteractiveNoJSON)
	}
	for _, okArgs := range [][]string{
		{"--json", "-T", "-o", "RequestTTY=yes", "node1", "id"},
		{"--json", "-t", "-T", "node1", "id"},
		{"-G", "--json", "-t", "node1"},
		{"-G", "--json", "-o", "RequestTTY=yes", "node1"},
		{"--json", "--json=false", "-t", "node1", "id"},
	} {
		if _, oErr := sshfmt.ParseSSHArgs(okArgs); oErr != nil {
			t.Fatalf("ssh(%v) 应放行: %v", okArgs, oErr)
		}
	}
}

func TestParseSSHArgs_AllLongAliasesAndSinglePassOrder(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 覆盖全部 11 项 OpenSSH 长别名、Common 标志与 First-Wins / 累加顺序。
	parsed, err := sshfmt.ParseSSHArgs([]string{
		"--port", "2222", "-p", "2200",
		"--user", "ops", "-l", "other",
		"--identity", "/k1", "--identity-file", "/k2",
		"--jump", "jump1", "--proxy-jump", "jump2",
		"--option", "ConnectTimeout=7", "-o", "ConnectTimeout=20",
		"--cipher", "aes256-gcm@openssh.com", "-c", "chacha20-poly1305@openssh.com",
		"--ipv4", "--ipv6",
		"--verbose", "--quiet", "--verbose",
		"--control-path", "/tmp/c1.sock", "--socket", "/tmp/c2.sock",
		"--lang", "zh", "--policy", "strict_operator", "--dns-server", "1.1.1.1", "--json", "--json=false",
		"node1",
	})
	if err != nil {
		t.Fatalf("11 项长别名组合解析失败: %v", err)
	}
	assertSSHLongAliasResult(t, parsed)
	assertSSHReplayOrderSemantics(t)
}

func assertSSHLongAliasResult(t *testing.T, p sshfmt.SSHCommandArgs) {
	t.Helper()
	if p.CLIOptions.Port().OrElse(0) != 2222 || optUserString(p.CLIOptions) != "ops" {
		t.Fatalf("port/user First-Wins 失配: port=%v user=%v", p.CLIOptions.Port(), p.CLIOptions.User())
	}
	if !slices.Equal(p.CLIOptions.IdentityFiles().RawItems(), []string{"/k1", "/k2"}) {
		t.Fatalf("identity 累加失配: %v", p.CLIOptions.IdentityFiles().RawItems())
	}
	if jc, ok := p.CLIOptions.Proxy().(*option.ProxyJumpChain); !ok || len(jc.Hops().Slice()) != 1 || jc.Hops().Slice()[0].Host() != "jump1" {
		t.Fatalf("proxy-jump First-Wins 失配: %#v", p.CLIOptions.Proxy())
	}
	if ct, ok := p.CLIOptions.ConnectTimeout().Get(); !ok || ct.Std() != 7*time.Second {
		t.Fatalf("option First-Wins 失配: %v", p.CLIOptions.ConnectTimeout())
	}
	if !slices.Equal(p.CLIOptions.Ciphers().Tokens(), []string{"aes256-gcm@openssh.com"}) {
		t.Fatalf("cipher First-Wins 失配: %v", p.CLIOptions.Ciphers().Tokens())
	}
	if p.CLIOptions.AddressFamily().OrElse(option.AddressFamilyUnset) != option.AddressFamilyInet6 {
		t.Fatalf("--ipv4 --ipv6 应为 inet6，实际=%v", p.CLIOptions.AddressFamily())
	}
	if p.Diag.Quiet || p.Diag.ActiveLevel() != 1 {
		t.Fatalf("--verbose --quiet --verbose 应为 ActiveLevel=1 Quiet=false: %+v", p.Diag)
	}
	if p.ControlSocket != "/tmp/c1.sock" || p.CLIOptions.Control().Path().String() != "/tmp/c1.sock" {
		t.Fatalf("control-path/socket First-Wins 失配: sock=%q layer=%q", p.ControlSocket, p.CLIOptions.Control().Path().String())
	}
	if p.Common.JSON || p.Common.JSONExplicit.OrElse(true) || p.JSON || p.Common.Locale.OrElse(domi18n.LocaleInvalid) != domi18n.LocaleZh ||
		p.Common.Policy != engine.PolicyProfileStrictOperator || p.Policy != engine.PolicyProfileStrictOperator ||
		!slices.Equal(p.Common.DNSServers, []string{"1.1.1.1:53"}) || !slices.Equal(p.DNSServers, []string{"1.1.1.1:53"}) {
		t.Fatalf("Common 与兼容字段同步失配: common=%+v json=%v policy=%v dns=%v", p.Common, p.JSON, p.Policy, p.DNSServers)
	}
}

func assertSSHReplayOrderSemantics(t *testing.T) {
	t.Helper()
	// --ipv6 --ipv4 Last-Wins；--ipv4=false / --ipv6=true 拒绝。
	pV4, err := sshfmt.ParseSSHArgs([]string{"--ipv6", "--ipv4", "node1"})
	if err != nil || pV4.CLIOptions.AddressFamily().OrElse(option.AddressFamilyUnset) != option.AddressFamilyInet {
		t.Fatalf("--ipv6 --ipv4 应为 inet: %+v err=%v", pV4.CLIOptions.AddressFamily(), err)
	}
	for _, bad := range []string{"--ipv4=false", "--ipv6=true"} {
		_, err := sshfmt.ParseSSHArgs([]string{bad, "node1"})
		assertUsageErrID(t, "ssh "+bad, err, rooti18n.KeyCLIInvalidBoolFlag)
	}
	// -v -q -v 交错顺序。
	pDiag, err := sshfmt.ParseSSHArgs([]string{"-v", "-q", "-v", "node1"})
	if err != nil || pDiag.Diag.Quiet || pDiag.Diag.ActiveLevel() != 1 {
		t.Fatalf("-v -q -v 失配: %+v err=%v", pDiag.Diag, err)
	}
	// -M -o ControlMaster=no -M 单趟有序交互：首个 -M 先于 -o 获胜，二次 -M 升为 ask。
	pMaster, err := sshfmt.ParseSSHArgs([]string{"-M", "-o", "ControlMaster=no", "-M", "node1"})
	if err != nil || pMaster.MasterCount != 2 || pMaster.CLIOptions.Control().Master() != option.ControlMasterAsk {
		t.Fatalf("-M -o ControlMaster=no -M 失配: cnt=%d master=%v err=%v", pMaster.MasterCount, pMaster.CLIOptions.Control().Master(), err)
	}
	// -o ControlPath 先于 -S 时，ControlPath 走 First-Wins 且 ControlSocket 不覆写 -o。
	pPathFirst, err := sshfmt.ParseSSHArgs([]string{"-o", "ControlPath=/tmp/o.sock", "-S", "/tmp/s.sock", "node1"})
	if err != nil || pPathFirst.ControlSocket != "" || pPathFirst.CLIOptions.Control().Path().String() != "/tmp/o.sock" {
		t.Fatalf("-o ControlPath 先于 -S 应遵守 First-Wins: sock=%q layer=%q err=%v", pPathFirst.ControlSocket, pPathFirst.CLIOptions.Control().Path().String(), err)
	}
}

func TestParseTunnelArgs_OptionalSubcommandPrefixAndAliases(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 1. 前置短/长 SSH 标志 + 可选子命令 local / remote / dynamic / tun / start。
	p1, err := sshfmt.ParseTunnelArgs([]string{"-p", "2222", "local", "web", "8080:127.0.0.1:80"})
	if err != nil || p1.Target != "web" || p1.CLIOpts.Port().OrElse(0) != 2222 || len(p1.Forwards) != 1 || p1.Forwards[0].Direction() != engine.ForwardLocal {
		t.Fatalf("tunnel -p 2222 local 异常: %+v err=%v", p1, err)
	}
	p2, err := sshfmt.ParseTunnelArgs([]string{
		"--port", "2222", "--user", "alice", "--identity", "/k1", "--identity-file", "/k2",
		"--proxy-jump", "bastion", "--option", "ConnectTimeout=9", "--cipher", "aes256-gcm@openssh.com",
		"--ipv4", "--ipv6", "--verbose", "--quiet", "--verbose", "--json=false",
		"local", "web", "8080:127.0.0.1:80",
	})
	if err != nil || p2.Target != "web" || p2.CLIOpts.Port().OrElse(0) != 2222 ||
		optUserString(p2.CLIOpts) != "alice" ||
		!slices.Equal(p2.CLIOpts.IdentityFiles().RawItems(), []string{"/k1", "/k2"}) ||
		p2.CLIOpts.AddressFamily().OrElse(option.AddressFamilyUnset) != option.AddressFamilyInet6 ||
		p2.Diag.ActiveLevel() != 1 || p2.Common.JSON || p2.Common.JSONExplicit.OrElse(true) {
		t.Fatalf("tunnel 全量 10 长别名 + local 异常: %+v err=%v", p2, err)
	}
	// 2. 单次跃迁禁重入：第 2 个 local 为主机名。
	pReenter, err := sshfmt.ParseTunnelArgs([]string{"local", "local", "8080:127.0.0.1:80"})
	if err != nil || pReenter.Target != "local" || len(pReenter.Forwards) != 1 {
		t.Fatalf("tunnel local local 单次跃迁异常: %+v err=%v", pReenter, err)
	}
	// 3. 帮助与空参路径：空参、仅 --lang zh、-p 2222 help、help -h。
	for _, helpArgs := range [][]string{
		nil,
		{"--lang", "zh"},
		{"-p", "2222", "help"},
		{"help", "-h"},
	} {
		ph, err := sshfmt.ParseTunnelArgs(helpArgs)
		if err != nil || !ph.Common.ShowHelp {
			t.Fatalf("tunnel(%v) 应触发帮助: %+v err=%v", helpArgs, ph, err)
		}
	}
	// 4. '--' 后永不触发 help/local 子命令，且无目标但带业务标志严格报错。
	_, err = sshfmt.ParseTunnelArgs([]string{"--", "help"})
	assertUsageErrID(t, "tunnel -- help", err, rooti18n.KeyCLITunnelRequiresForward)
	pDashHelp, err := sshfmt.ParseTunnelArgs([]string{"-L", "8080:127.0.0.1:80", "--", "help"})
	if err != nil || pDashHelp.Common.ShowHelp || pDashHelp.Target != "help" || len(pDashHelp.Forwards) != 1 {
		t.Fatalf("tunnel -L ... -- help 应把 help 视作目标主机: %+v err=%v", pDashHelp, err)
	}
	for _, bad := range [][]string{{"-p", "2222"}, {"-L", "8080:127.0.0.1:80"}, {"--"}} {
		if _, err := sshfmt.ParseTunnelArgs(bad); !errors.Is(err, clikit.ErrUsage) {
			t.Fatalf("tunnel(%v) 缺目标应报 ErrUsage，实际=%v", bad, err)
		}
	}
	_, err = sshfmt.ParseTunnelArgs([]string{"-vh", "web"})
	assertUsageErrID(t, "tunnel -vh", err, rooti18n.KeyCLIShortHelpNoCluster)
}

func TestParseMuxArgs_All12SubcommandsDaemonAndAliases(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertMuxAll12Subcommands(t)
	assertMuxDaemonAliasesAndErrors(t)
}

func assertMuxAll12Subcommands(t *testing.T) {
	t.Helper()
	allSubs := []string{
		"start", "check", "status", "info", "conninfo",
		"channels", "forward", "cancel", "exit", "stop", "proxy", "daemon",
	}
	for _, sub := range allSubs {
		parsed, err := sshfmt.ParseMuxArgs(sub, []string{"--port", "2222", "--user", "ops", "--control-path", "/tmp/m.sock", "web"})
		if err != nil || parsed.Sub != sub || parsed.Target != "web" ||
			parsed.SocketPath != "/tmp/m.sock" || parsed.CLIOpts.Port().OrElse(0) != 2222 ||
			optUserString(parsed.CLIOpts) != "ops" {
			t.Fatalf("mux %s 解析异常: %+v err=%v", sub, parsed, err)
		}
		if (sub == "start" || sub == "daemon") && parsed.CLIOpts.Control().Master() != option.ControlMasterYes {
			t.Fatalf("mux %s 应默认注入 ControlMaster=yes，实际=%v", sub, parsed.CLIOpts.Control().Master())
		}
	}
}

func assertMuxDaemonAliasesAndErrors(t *testing.T) {
	t.Helper()
	// -f / --daemon 合一与 11 项长别名及 --socket/--control-path。
	pDaemonOn, err := sshfmt.ParseMuxArgs("start", []string{
		"-f", "--socket", "/tmp/s1.sock", "--control-path", "/tmp/s2.sock",
		"--identity", "/k1", "--identity-file", "/k2",
		"--jump", "j1", "--option", "ConnectTimeout=6", "--cipher", "aes256-gcm@openssh.com",
		"--ipv6", "--ipv4", "--verbose", "--quiet", "--verbose", "--json=false", "web",
	})
	if err != nil || !pDaemonOn.Daemon || pDaemonOn.SocketPath != "/tmp/s1.sock" ||
		pDaemonOn.CLIOpts.Control().Path().String() != "/tmp/s1.sock" ||
		pDaemonOn.CLIOpts.AddressFamily().OrElse(option.AddressFamilyUnset) != option.AddressFamilyInet ||
		pDaemonOn.Diag.ActiveLevel() != 1 || pDaemonOn.Common.JSON || pDaemonOn.Common.JSONExplicit.OrElse(true) {
		t.Fatalf("mux start -f 全长别名异常: %+v err=%v", pDaemonOn, err)
	}
	pDaemonOff, err := sshfmt.ParseMuxArgs("start", []string{"-f", "--daemon=false", "web"})
	if err != nil || pDaemonOff.Daemon {
		t.Fatalf("mux start -f --daemon=false 应关闭 Daemon: %+v err=%v", pDaemonOff, err)
	}
	pDaemonReOn, err := sshfmt.ParseMuxArgs("start", []string{"--daemon=false", "-f", "web"})
	if err != nil || !pDaemonReOn.Daemon {
		t.Fatalf("mux start --daemon=false -f 应开启 Daemon: %+v err=%v", pDaemonReOn, err)
	}

	// 错误边界：未知子命令（含 "--"）、-h 混写、非 daemon 的 --detached-handshake。
	_, err = sshfmt.ParseMuxArgs("--", []string{"--", "--json"})
	assertUsageErrID(t, "mux --", err, rooti18n.KeyCLIUnknownSubcommand)
	_, err = sshfmt.ParseMuxArgs("status", []string{"-vh", "web"})
	assertUsageErrID(t, "mux status -vh", err, rooti18n.KeyCLIShortHelpNoCluster)
	_, err = sshfmt.ParseMuxArgs("start", []string{"--detached-handshake", "/tmp/h.sock", "web"})
	assertUsageErrID(t, "mux start --detached-handshake", err, rooti18n.KeyCLIMuxDetachedHandshakeConflict)
}

func TestParseSSHTunnelMux_ResolveHelpCommonClosure(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertSSHHelpClosureCases(t)
	assertTunnelHelpClosureAndTrim(t)
	assertMuxHelpClosureCases(t)
}

func assertSSHHelpClosureCases(t *testing.T) {
	t.Helper()
	// 后置 --lang 末次覆盖与帮助短路优先于业务值校验（--port abc -h / -h --badflag）。
	for _, tc := range []struct {
		args    []string
		wantLoc domi18n.Locale
	}{
		{[]string{"-h", "--lang", "zh"}, domi18n.LocaleZh},
		{[]string{"node1", "-h", "--lang", "zh"}, domi18n.LocaleZh},
		{[]string{"--lang", "zh", "-h", "--lang", "en"}, domi18n.LocaleEn},
		{[]string{"--port", "abc", "-h"}, domi18n.LocaleInvalid},
		{[]string{"-h", "--badflag"}, domi18n.LocaleInvalid},
	} {
		got, err := sshfmt.ParseSSHArgs(tc.args)
		if err != nil || !got.ShowHelp || !got.Common.ShowHelp || got.Common.Locale.OrElse(domi18n.LocaleInvalid) != tc.wantLoc {
			t.Fatalf("ssh(%v) 帮助收口异常: got=%+v err=%v", tc.args, got, err)
		}
	}
	// 非法/缺值 --lang 在 -h 前后均严格报 ErrUsage。
	for _, bad := range [][]string{{"--lang", "fr", "-h"}, {"-h", "--lang", "fr"}, {"-h", "--lang"}} {
		if _, err := sshfmt.ParseSSHArgs(bad); !errors.Is(err, clikit.ErrUsage) {
			t.Fatalf("ssh(%v) 非法 --lang 应报 ErrUsage，实际=%v", bad, err)
		}
	}
}

func assertTunnelHelpClosureAndTrim(t *testing.T) {
	t.Helper()
	// tunnel -p abc help 优先短路帮助，后置 --lang zh 生效，非法 --lang fr 报 ErrUsage。
	pBadPortHelp, err := sshfmt.ParseTunnelArgs([]string{"-p", "abc", "help"})
	if err != nil || !pBadPortHelp.Common.ShowHelp {
		t.Fatalf("tunnel -p abc help 应短路帮助: %+v err=%v", pBadPortHelp, err)
	}
	pZhHelp, err := sshfmt.ParseTunnelArgs([]string{"-p", "2222", "help", "--lang", "zh"})
	if err != nil || !pZhHelp.Common.ShowHelp || pZhHelp.Common.Locale.OrElse(domi18n.LocaleInvalid) != domi18n.LocaleZh {
		t.Fatalf("tunnel -p 2222 help --lang zh 应同步中文语种: %+v err=%v", pZhHelp, err)
	}
	for _, bad := range [][]string{{"-p", "2222", "help", "--lang", "fr"}, {"-h", "--lang", "fr"}, {"--lang", "fr", "-h"}} {
		if _, err := sshfmt.ParseTunnelArgs(bad); !errors.Is(err, clikit.ErrUsage) {
			t.Fatalf("tunnel(%v) 非法 --lang 应报 ErrUsage，实际=%v", bad, err)
		}
	}
	// tunnel Target 应归一化 TrimSpace。
	pTrim, err := sshfmt.ParseTunnelArgs([]string{"-L", "8080:127.0.0.1:80", "  web  "})
	if err != nil || pTrim.Target != "web" {
		t.Fatalf("tunnel Target 应去首尾空白: target=%q err=%v", pTrim.Target, err)
	}
}

func assertMuxHelpClosureCases(t *testing.T) {
	t.Helper()
	// mux start --port abc -h 优先短路帮助；后置 --lang zh 生效；非法 --lang fr 报 ErrUsage。
	pBadPortHelp, err := sshfmt.ParseMuxArgs("start", []string{"--port", "abc", "-h"})
	if err != nil || !pBadPortHelp.Common.ShowHelp || pBadPortHelp.Sub != "start" {
		t.Fatalf("mux start --port abc -h 应短路帮助: %+v err=%v", pBadPortHelp, err)
	}
	pZhHelp, err := sshfmt.ParseMuxArgs("status", []string{"-h", "--lang", "zh"})
	if err != nil || !pZhHelp.Common.ShowHelp || pZhHelp.Common.Locale.OrElse(domi18n.LocaleInvalid) != domi18n.LocaleZh {
		t.Fatalf("mux status -h --lang zh 应同步中文语种: %+v err=%v", pZhHelp, err)
	}
	for _, bad := range [][]string{{"-h", "--lang", "fr"}, {"--lang", "fr", "-h"}} {
		if _, err := sshfmt.ParseMuxArgs("status", bad); !errors.Is(err, clikit.ErrUsage) {
			t.Fatalf("mux status(%v) 非法 --lang 应报 ErrUsage，实际=%v", bad, err)
		}
	}
}
