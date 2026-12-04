package sshfmt_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	rooti18n "github.com/wentf9/xops-cli/internal/i18n"
)

func TestParseExecArgs_AllElevenOpenSSHLongAliasesAndOrder(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 覆盖全部 11 项 OpenSSH 长别名、目标后本地标志、First-Wins 与单趟保序回放。
	parsed, err := sshfmt.ParseExecArgs([]string{
		"node1",
		"--port", "2222", "-p", "2200",
		"--user", "ops", "-l", "root",
		"--identity", "/k1", "--identity-file", "/k2", "-i", "/k3",
		"--jump", "bastion1", "--proxy-jump", "bastion2", "-J", "bastion3",
		"--option", "ConnectTimeout=5", "-o", "ConnectTimeout=15",
		"--cipher", "aes256-gcm@openssh.com", "-c", "chacha20-poly1305@openssh.com",
		"--ipv4", "--ipv6",
		"--verbose", "-v", "--verbose=false", "-v", "--quiet", "--quiet=false", "--verbose",
		"--control-path", "/tmp/mux1.sock", "--socket", "/tmp/mux2.sock", "-S", "/tmp/mux3.sock",
		"-t", "-T", "-t", "-t",
		"uname", "-a",
	})
	if err != nil {
		t.Fatalf("ParseExecArgs 全量长别名失败: %v", err)
	}
	assertExecOpenSSHAliasLayer(t, parsed)
	assertExecOptionOrderingAndNoValueEq(t)
}

func assertExecOpenSSHAliasLayer(t *testing.T, parsed sshfmt.ExecArgs) {
	t.Helper()
	assertExecOpenSSHConnectionAliases(t, parsed)
	assertExecOpenSSHControlAndDiag(t, parsed)
}

func assertExecOpenSSHConnectionAliases(t *testing.T, parsed sshfmt.ExecArgs) {
	t.Helper()
	if !slices.Equal(parsed.Targets, []string{"node1"}) || !slices.Equal(parsed.CommandArgs, []string{"uname", "-a"}) {
		t.Fatalf("目标或远端命令失配: targets=%v cmd=%v", parsed.Targets, parsed.CommandArgs)
	}
	if p, ok := parsed.CLIOpts.Port().Get(); !ok || p != 2222 {
		t.Fatalf("Port 应遵守 First-Wins=2222, got=%v", parsed.CLIOpts.Port())
	}
	if u, ok := parsed.CLIOpts.User().Get(); !ok || u.String() != "ops" {
		t.Fatalf("User 应遵守 First-Wins=ops, got=%v", parsed.CLIOpts.User())
	}
	if !slices.Equal(parsed.CLIOpts.IdentityFiles().RawItems(), []string{"/k1", "/k2", "/k3"}) {
		t.Fatalf("IdentityFiles 应按出现顺序累加, got=%v", parsed.CLIOpts.IdentityFiles().RawItems())
	}
	jc, ok := parsed.CLIOpts.Proxy().(*option.ProxyJumpChain)
	if !ok || len(jc.Hops().Slice()) != 1 || jc.Hops().Slice()[0].Host() != "bastion1" {
		t.Fatalf("ProxyJump 应遵守 First-Wins=bastion1, got=%T %+v", parsed.CLIOpts.Proxy(), parsed.CLIOpts.Proxy())
	}
}

func assertExecOpenSSHControlAndDiag(t *testing.T, parsed sshfmt.ExecArgs) {
	t.Helper()
	if ct, ok := parsed.CLIOpts.ConnectTimeout().Get(); !ok || ct.Std() != 5*time.Second {
		t.Fatalf("ConnectTimeout 应遵守 First-Wins=5s, got=%v", parsed.CLIOpts.ConnectTimeout())
	}
	if !slices.Equal(parsed.CLIOpts.Ciphers().Tokens(), []string{"aes256-gcm@openssh.com"}) {
		t.Fatalf("Ciphers 应遵守 First-Wins, got=%v", parsed.CLIOpts.Ciphers().Tokens())
	}
	if af, ok := parsed.CLIOpts.AddressFamily().Get(); !ok || af != option.AddressFamilyInet6 {
		t.Fatalf("AddressFamily 应按末次 --ipv6 生效, got=(%v,%v)", af, ok)
	}
	if cp := parsed.CLIOpts.Control().Path(); !cp.IsEnabled() || cp.String() != "/tmp/mux1.sock" {
		t.Fatalf("ControlPath 应遵守 First-Wins=/tmp/mux1.sock, got=%q (enabled=%v)", cp.String(), cp.IsEnabled())
	}
	if parsed.Diag.Quiet || parsed.Diag.ActiveLevel() != 1 || parsed.RequestTTY != engine.RequestTTYForce {
		t.Fatalf("Diag/TTY 末次状态失配: diag=%+v tty=%v", parsed.Diag, parsed.RequestTTY)
	}
}

func assertExecOptionOrderingAndNoValueEq(t *testing.T) {
	t.Helper()
	// 单趟保序：-o ControlPath 优先于后置 --socket。
	p1, err := sshfmt.ParseExecArgs([]string{"-o", "ControlPath=/tmp/opt.sock", "--socket", "/tmp/cli.sock", "web", "id"})
	if err != nil {
		t.Fatalf("单趟 ControlPath 解析失败: %v", err)
	}
	if cp := p1.CLIOpts.Control().Path(); !cp.IsEnabled() || cp.String() != "/tmp/opt.sock" {
		t.Fatalf("First-Wins ControlPath 期望 /tmp/opt.sock，实际=%q (enabled=%v)", cp.String(), cp.IsEnabled())
	}
	// --ipv4=false / --ipv6=false 严格遵循 NoValueEq 返回 KeyCLIInvalidBoolFlag。
	for _, args := range [][]string{
		{"--ipv4=false", "web", "id"},
		{"--ipv6=true", "web", "id"},
	} {
		_, err := sshfmt.ParseExecArgs(args)
		assertExecUsageErrorID(t, strings.Join(args, " "), err, rooti18n.KeyCLIInvalidBoolFlag)
	}
}

func TestParseExecArgs_HelpShortCircuitAndClusterRejection(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name     string
		args     []string
		wantLoc  domi18n.Locale
		wantSome bool
	}{
		{"short_h", []string{"-h"}, domi18n.LocaleInvalid, false},
		{"long_help", []string{"--help"}, domi18n.LocaleInvalid, false},
		{"target_then_h", []string{"node1", "-h"}, domi18n.LocaleInvalid, false},
		{"target_lang_h", []string{"node1", "--lang", "zh", "-h"}, domi18n.LocaleZh, true},
		{"target_h_then_lang", []string{"node1", "-h", "--lang", "zh"}, domi18n.LocaleZh, true},
		{"h_then_lang", []string{"-h", "--lang", "zh"}, domi18n.LocaleZh, true},
		{"lang_zh_h_lang_en", []string{"--lang", "zh", "-h", "--lang", "en"}, domi18n.LocaleEn, true},
		{"h_then_badflag", []string{"-h", "--badflag"}, domi18n.LocaleInvalid, false},
		{"bad_runtime_val_short_circuits_help", []string{"--concurrency", "0", "-h"}, domi18n.LocaleInvalid, false},
	} {
		parsed, err := sshfmt.ParseExecArgs(tc.args)
		if err != nil || !parsed.Common.ShowHelp {
			t.Fatalf("%s 期望 ShowHelp=true, err=nil; got=%+v err=%v", tc.name, parsed, err)
		}
		if loc, ok := parsed.Common.Locale.Get(); ok != tc.wantSome || (tc.wantSome && loc != tc.wantLoc) {
			t.Fatalf("%s Locale 失配: got=(%v,%v) want=(%v,%v)", tc.name, loc, ok, tc.wantLoc, tc.wantSome)
		}
	}
	assertExecHelpErrorMatrix(t)

	// 远端命令里的 -h 透传远端，不触发本地帮助。
	remoteH, err := sshfmt.ParseExecArgs([]string{"node1", "ls", "-h"})
	if err != nil || remoteH.Common.ShowHelp || !slices.Equal(remoteH.CommandArgs, []string{"ls", "-h"}) {
		t.Fatalf("远端 ls -h 不应触发本地帮助: %+v err=%v", remoteH, err)
	}
	// 带值短标紧贴值 -lh 合法解析为 User="h"。
	attachedH, err := sshfmt.ParseExecArgs([]string{"-lh", "node1", "id"})
	if u, ok := attachedH.CLIOpts.User().Get(); err != nil || !ok || u.String() != "h" {
		t.Fatalf("-lh 应解析为 User=h: user=(%v,%v) err=%v", u, ok, err)
	}
	// 独立 -h 禁混写：-vh / -hl / -hh / -thl 报 KeyCLIShortHelpNoCluster。
	for _, args := range [][]string{
		{"-vh", "node1", "id"},
		{"-hl", "node1", "id"},
		{"-hh", "node1", "id"},
		{"-thl", "node1", "id"},
	} {
		_, err := sshfmt.ParseExecArgs(args)
		assertExecUsageErrorID(t, strings.Join(args, " "), err, rooti18n.KeyCLIShortHelpNoCluster)
	}
	_, eqHelpErr := sshfmt.ParseExecArgs([]string{"--help=true", "node1", "id"})
	assertExecUsageErrorID(t, "--help=true", eqHelpErr, rooti18n.KeyCLIHelpNoValue)
}

func assertExecHelpErrorMatrix(t *testing.T) {
	t.Helper()
	// R-N7：帮助短路经 ResolveHelpCommon 走有错轨道 PreScanCommand，非法/缺值 --lang 与前置未知长标均严格报 ErrUsage。
	for _, tc := range []struct {
		args   []string
		wantID domi18n.MessageID
	}{
		{[]string{"--lang", "fr", "-h"}, rooti18n.KeyCLIInvalidFlagValue},
		{[]string{"-h", "--lang", "fr"}, rooti18n.KeyCLIInvalidFlagValue},
		{[]string{"-h", "--lang"}, rooti18n.KeyCLIMissingLongValue},
		{[]string{"--badflag", "-h"}, rooti18n.KeyCLIUnknownLongFlag},
	} {
		_, err := sshfmt.ParseExecArgs(tc.args)
		assertExecUsageErrorID(t, strings.Join(tc.args, " "), err, tc.wantID)
	}
}

func TestParseExecArgs_RB6SelectorsDashAndTargetBoundaries(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertExecAllResetAndPromotion(t)
	assertExecSelectorConflictsAndMissingTargets(t)
}

func assertExecAllResetAndPromotion(t *testing.T) {
	t.Helper()
	// 1) --all --all=false 清除包含选择器，无粘滞冲突。
	p1, err := sshfmt.ParseExecArgs([]string{"--all", "--all=false", "web1", "id"})
	if err != nil || p1.AllNodes || p1.IsBatch() || !slices.Equal(p1.Targets, []string{"web1"}) || !slices.Equal(p1.CommandArgs, []string{"id"}) {
		t.Fatalf("--all --all=false web1 id 解析失配: %+v err=%v", p1, err)
	}
	p2, err := sshfmt.ParseExecArgs([]string{"web1", "--all", "--all=false", "id"})
	if err != nil || p2.AllNodes || !slices.Equal(p2.Targets, []string{"web1"}) || !slices.Equal(p2.CommandArgs, []string{"id"}) {
		t.Fatalf("web1 --all --all=false id 不应触发粘滞冲突: %+v err=%v", p2, err)
	}
	p3, err := sshfmt.ParseExecArgs([]string{"--nodes", "n1", "--all", "--all=false", "id"})
	if err != nil || p3.AllNodes || !slices.Equal(p3.Nodes, []string{"n1"}) || len(p3.Targets) != 0 || !slices.Equal(p3.CommandArgs, []string{"id"}) {
		t.Fatalf("--nodes n1 --all --all=false id 解析失配: %+v err=%v", p3, err)
	}
	// 2) 非脚本无排除无包含选择器时，支持 -- -weird-host uname -a 首词提升。
	p4, err := sshfmt.ParseExecArgs([]string{"--", "-weird-host", "uname", "-a"})
	if err != nil || !p4.HasDash || !slices.Equal(p4.Targets, []string{"-weird-host"}) || !slices.Equal(p4.CommandArgs, []string{"uname", "-a"}) {
		t.Fatalf("-- -weird-host uname -a 解析失配: %+v err=%v", p4, err)
	}
	// 3) 保护 cat data | exec node1 -- grep -v x 与远端 --shell 透传。
	p5, err := sshfmt.ParseExecArgs([]string{"node1", "--", "grep", "-v", "x"})
	if err != nil || !p5.HasDash || !slices.Equal(p5.Targets, []string{"node1"}) || !slices.Equal(p5.CommandArgs, []string{"grep", "-v", "x"}) {
		t.Fatalf("node1 -- grep -v x 解析失配: %+v err=%v", p5, err)
	}
	p6, err := sshfmt.ParseExecArgs([]string{"node1", "echo", "--shell", "deploy.sh"})
	if err != nil || p6.HasShell || !slices.Equal(p6.CommandArgs, []string{"echo", "--shell", "deploy.sh"}) {
		t.Fatalf("远端 --shell 不应触发脚本模式: %+v err=%v", p6, err)
	}
	assertExecTargetWhitespaceNormalization(t)
}

func assertExecTargetWhitespaceNormalization(t *testing.T) {
	t.Helper()
	// R-M13：前后含空白的非空目标归一化去除首尾空白。
	p7, err := sshfmt.ParseExecArgs([]string{" web1 ", "id"})
	if err != nil || !slices.Equal(p7.Targets, []string{"web1"}) || !slices.Equal(p7.CommandArgs, []string{"id"}) {
		t.Fatalf("位置目标空白归一化失配: %+v err=%v", p7, err)
	}
	p8, err := sshfmt.ParseExecArgs([]string{"--", " -weird-host ", "uname", "-a"})
	if err != nil || !slices.Equal(p8.Targets, []string{"-weird-host"}) || !slices.Equal(p8.CommandArgs, []string{"uname", "-a"}) {
		t.Fatalf("-- 首词提升空白归一化失配: %+v err=%v", p8, err)
	}
}

func assertExecSelectorConflictsAndMissingTargets(t *testing.T) {
	t.Helper()
	// 位置目标（含 R-M13 空串/空白位置槽位）与包含型选择器严格互斥。
	for _, args := range [][]string{
		{"web1", "--nodes", "web2", "id"},
		{"web1", "--tags", "prod", "id"},
		{"web1", "--all", "id"},
		{"web1", "--target", "web2", "id"},
		{"web1", "--targets", "web2,web3", "id"},
		{"web1", "--nodes", "web2", "--shell", "deploy.sh"},
		{"", "--nodes", "n1", "reboot"},
		{"   ", "--all", "id"},
	} {
		_, err := sshfmt.ParseExecArgs(args)
		assertExecUsageErrorID(t, strings.Join(args, " "), err, rooti18n.KeyCLIExecPosTargetConflictSelector)
	}
	// R-B6 / R-M13：仅排除选择器 + -- cmd、--shell + -- cmd、以及空串/空白位置目标或 -- 首词严禁误提升。
	for _, args := range [][]string{
		{"--exclude-nodes", "web1", "--", "uname", "-a"},
		{"--exclude-tags", "canary", "--", "uname", "-a"},
		{"--shell", "deploy.sh", "--", "node1"},
		{"--shell", "-", "--", "arg1"},
		{"", "--", "rm", "-rf", "/tmp/x"},
		{"   ", "id"},
		{"--", "", "id"},
		{"--", "   ", "id"},
		{"--"},
		{},
	} {
		_, err := sshfmt.ParseExecArgs(args)
		assertExecUsageErrorID(t, strings.Join(args, " "), err, rooti18n.KeyCLIExecMissingTarget)
	}
	// 非脚本模式下显式 -- 后为空命令必须拒绝（不得回退空命令/管道自动脚本）。
	for _, args := range [][]string{
		{"node1", "--"},
		{"--nodes", "n1", "--"},
		{"--", "-weird-host"},
	} {
		_, err := sshfmt.ParseExecArgs(args)
		assertExecUsageErrorID(t, strings.Join(args, " "), err, rooti18n.KeyCLIExecMissingCommand)
	}
}

func TestParseExecArgs_ScriptArgsAndRB2SymlinkPolicy(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 1) --shell <file> -- <args...> 原样保留空串、空格、单引号、换行与选项前缀。
	wantArgs := []string{"", "hello world", "a'b", "line1\nline2", "-v", "--flag"}
	args := append([]string{"--shell", "/scripts/deploy.sh", "--symlink-policy", "follow_operator_source", "node1", "--"}, wantArgs...)
	parsed, err := sshfmt.ParseExecArgs(args)
	if err != nil {
		t.Fatalf("--shell -- args 解析失败: %v", err)
	}
	if !parsed.HasShell || parsed.ShellPath != "/scripts/deploy.sh" || !parsed.HasDash || len(parsed.CommandArgs) != 0 {
		t.Fatalf("脚本状态失配: %+v", parsed)
	}
	if !slices.Equal(parsed.ScriptArgs, wantArgs) {
		t.Fatalf("ScriptArgs 失配: got=%q want=%q", parsed.ScriptArgs, wantArgs)
	}
	if !parsed.HasSymlinkPolicy || parsed.SymlinkPolicy != pathalg.SymlinkFollowOperatorSource {
		t.Fatalf("SymlinkPolicy 失配: has=%v policy=%v", parsed.HasSymlinkPolicy, parsed.SymlinkPolicy)
	}
	// --shell <file> -- （零参数）与 --symlink-policy reject 均合法。
	pZero, err := sshfmt.ParseExecArgs([]string{"node1", "--shell", "/scripts/deploy.sh", "--symlink-policy", "reject", "--"})
	if err != nil || !pZero.HasDash || len(pZero.ScriptArgs) != 0 || !pZero.HasSymlinkPolicy || pZero.SymlinkPolicy != pathalg.SymlinkReject {
		t.Fatalf("零参数 --shell -- 解析失配: %+v err=%v", pZero, err)
	}
	assertExecScriptAndSymlinkPolicyErrors(t)
}

func assertExecScriptAndSymlinkPolicyErrors(t *testing.T) {
	t.Helper()
	// 未加 '--' 传递脚本参数报 KeyCLIExecScriptArgsRequireDash。
	for _, args := range [][]string{
		{"--shell", "/scripts/deploy.sh", "node1", "arg1"},
		{"node1", "--shell", "/scripts/deploy.sh", "arg1"},
		{"--nodes", "n1", "--shell", "/scripts/deploy.sh", "arg1"},
		{"--shell", "-", "node1", "arg1"},
	} {
		_, err := sshfmt.ParseExecArgs(args)
		assertExecUsageErrorID(t, strings.Join(args, " "), err, rooti18n.KeyCLIExecScriptArgsRequireDash)
	}
	// R-B2：--symlink-policy 非法枚举值（含 contained_relative 与 follow）报 KeyCLIInvalidFlagValueEnum。
	for _, badVal := range []string{"contained_relative", "follow", "invalid", ""} {
		_, err := sshfmt.ParseExecArgs([]string{"--shell", "/scripts/a.sh", "--symlink-policy", badVal, "node1"})
		assertExecUsageErrorID(t, "--symlink-policy="+badVal, err, rooti18n.KeyCLIInvalidFlagValueEnum)
	}
	// R-B2：--symlink-policy 无 --shell 或配 --shell - 报 KeyCLIExecSymlinkPolicyRequiresFile。
	for _, args := range [][]string{
		{"--symlink-policy", "follow_operator_source", "node1", "id"},
		{"--symlink-policy", "reject", "node1", "id"},
		{"--symlink-policy", "follow_operator_source", "--shell", "-", "node1"},
		{"--symlink-policy", "reject", "--shell", "-", "--nodes", "n1"},
	} {
		_, err := sshfmt.ParseExecArgs(args)
		assertExecUsageErrorID(t, strings.Join(args, " "), err, rooti18n.KeyCLIExecSymlinkPolicyRequiresFile)
	}
	// 空 --shell 路径与脚本模式 PTY 拒绝。
	_, emptyShellErr := sshfmt.ParseExecArgs([]string{"--shell", "   ", "node1"})
	assertExecUsageErrorID(t, "--shell empty", emptyShellErr, rooti18n.KeyCLIInvalidFlagValue)
	_, ptyErr := sshfmt.ParseExecArgs([]string{"-t", "--shell", "/scripts/a.sh", "node1"})
	assertExecUsageErrorID(t, "-t --shell", ptyErr, rooti18n.KeyCLIExecScriptNoPTY)
	// -t -T 末次取消 PTY 后允许脚本模式。
	if _, err := sshfmt.ParseExecArgs([]string{"-t", "-T", "--shell", "/scripts/a.sh", "node1"}); err != nil {
		t.Fatalf("-t -T 末次取消 PTY 应允许脚本模式: %v", err)
	}
	// --json 与 -t/-tt 互斥，防止 Raw-TTY 污染 JSON stdout；-T 与 --json=false 覆写放行。
	for _, args := range [][]string{
		{"--json", "-t", "node1", "--", "id"},
		{"--json", "-tt", "--sudo", "node1", "--", "id"},
	} {
		_, err := sshfmt.ParseExecArgs(args)
		assertExecUsageErrorID(t, strings.Join(args, " "), err, rooti18n.KeyCLIInteractiveNoJSON)
	}
	for _, okArgs := range [][]string{
		{"--json", "-t", "-T", "node1", "--", "id"},
		{"-t", "--json", "--json=false", "node1", "--", "id"},
	} {
		if _, err := sshfmt.ParseExecArgs(okArgs); err != nil {
			t.Fatalf("exec(%v) 应放行: %v", okArgs, err)
		}
	}
}

func assertExecUsageErrorID(t *testing.T, label string, err error, wantID domi18n.MessageID) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s 期望错误 %s，实际返回 nil", label, wantID)
	}
	if !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("%s 期望匹配 ErrUsage，实际=%v", label, err)
	}
	gotID, ok := domi18n.ErrorID(err)
	if !ok || gotID != wantID {
		t.Fatalf("%s ErrorID got=(%q,%v), want=%q (err=%v)", label, gotID, ok, wantID, err)
	}
}
