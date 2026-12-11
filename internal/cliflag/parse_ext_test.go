package cliflag_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func testRootPrefixSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:              "xops",
		StopPolicy:        cliflag.StopAtFirstPositional,
		CommonFlags:       cliflag.CommonFlagsFull,
		DisableHelpShort:  true,
		StopOnUnknownFlag: true,
	}
}

func testHelpSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:             "help",
		StopPolicy:       cliflag.StopAtDash,
		CommonFlags:      cliflag.CommonFlagsHelpOnly,
		DisableHelpShort: true,
	}
}

func testVersionSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "version",
		StopPolicy:  cliflag.StopAtDash,
		CommonFlags: cliflag.CommonFlagsHelpOnly,
	}
}

func testSSHSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "ssh",
		StopPolicy:  cliflag.StopAfterTargetBeforeCommand,
		CommonFlags: cliflag.CommonFlagsFull,
		Flags: cliflag.ConcatFlags(
			cliflag.CommonSSHFlagDefs(),
			cliflag.DiagFlagDefs(),
			cliflag.ControlSocketFlagDefs(),
			cliflag.PrivilegeFlagDefs(false),
			cliflag.RememberFlagDefs(),
			[]cliflag.FlagDef{
				{ID: "tty", Shorts: []byte{'t'}, Kind: cliflag.FlagCount},
				{ID: "no-tty", Shorts: []byte{'T'}, Kind: cliflag.FlagBool},
				{ID: "dump-config", Shorts: []byte{'G'}, Kind: cliflag.FlagBool},
				{ID: "forward-agent", Shorts: []byte{'A'}, Kind: cliflag.FlagBool},
				{ID: "escape-char", Shorts: []byte{'e'}, Kind: cliflag.FlagValue},
			},
		),
	}
}

func testExecSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "exec",
		StopPolicy:  cliflag.StopExecAware,
		CommonFlags: cliflag.CommonFlagsFull,
		Flags: cliflag.ConcatFlags(
			cliflag.CommonSSHFlagDefs(),
			cliflag.DiagFlagDefs(),
			cliflag.ControlSocketFlagDefs(),
			cliflag.SelectorFlagDefs(true),
			cliflag.PrivilegeFlagDefs(false),
			[]cliflag.FlagDef{
				{ID: "shell", Long: "shell", Kind: cliflag.FlagValue, Role: cliflag.FlagRoleScriptMode},
				{ID: "symlink-policy", Long: "symlink-policy", Kind: cliflag.FlagValue},
				{ID: "tty", Shorts: []byte{'t'}, Kind: cliflag.FlagCount},
			},
		),
	}
}

func testSFTPSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:               "sftp",
		StopPolicy:         cliflag.StopAtDash,
		CommonFlags:        cliflag.CommonFlagsFull,
		OptionalSubcommand: true,
		Flags: cliflag.ConcatFlags(
			cliflag.CommonSSHFlagDefs('P', 'p'),
			cliflag.DiagFlagDefs(),
			cliflag.PrivilegeFlagDefs(true),
			cliflag.RememberFlagDefs(),
		),
		Subcommands: []cliflag.CommandSpec{
			{Name: "ls", StopPolicy: cliflag.StopAtDash, Flags: []cliflag.FlagDef{
				{ID: "follow-symlinks", Long: "follow-symlinks", Kind: cliflag.FlagBool},
			}},
			{Name: "mv", Aliases: []string{"rename"}, StopPolicy: cliflag.StopAtDash},
			{Name: "help", StopPolicy: cliflag.StopAtDash, DisableHelpShort: true},
		},
	}
}

func testHostsSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "hosts",
		Aliases:     []string{"host", "inventory"},
		StopPolicy:  cliflag.StopAtDash,
		CommonFlags: cliflag.CommonFlagsFull,
		Subcommands: []cliflag.CommandSpec{
			{Name: "probe", StopPolicy: cliflag.StopAtDash, CommonFlags: cliflag.CommonFlagsFull, Flags: cliflag.ConcatFlags(
				cliflag.CommonSSHFlagDefs(),
				cliflag.SelectorFlagDefs(false),
				[]cliflag.FlagDef{{ID: "privilege", Long: "privilege", Kind: cliflag.FlagBool}},
			)},
			{Name: "add-node", Aliases: []string{"create-node"}, StopPolicy: cliflag.StopAtDash, CommonFlags: cliflag.CommonFlagsFull, Flags: []cliflag.FlagDef{
				{ID: "privilege", Long: "privilege", Kind: cliflag.FlagValue},
				{ID: "desc", Long: "desc", Kind: cliflag.FlagValue},
			}},
			{Name: "profiles", Aliases: []string{"profile"}, StopPolicy: cliflag.StopAtDash, CommonFlags: cliflag.CommonFlagsFull, Subcommands: []cliflag.CommandSpec{
				{Name: "list", Aliases: []string{"ls"}, StopPolicy: cliflag.StopAtDash, CommonFlags: cliflag.CommonFlagsFull},
				{Name: "add", Aliases: []string{"create"}, StopPolicy: cliflag.StopAtDash, CommonFlags: cliflag.CommonFlagsFull, Flags: []cliflag.FlagDef{
					{ID: "desc", Long: "desc", Kind: cliflag.FlagValue},
				}},
			}},
		},
	}
}

func testRootSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:              "xops",
		StopPolicy:        cliflag.StopAtFirstPositional,
		CommonFlags:       cliflag.CommonFlagsFull,
		DisableHelpShort:  true,
		StopOnUnknownFlag: true,
		Subcommands: []cliflag.CommandSpec{
			testHelpSpec(),
			testVersionSpec(),
			testSSHSpec(),
			testExecSpec(),
			testSFTPSpec(),
			testHostsSpec(),
		},
	}
}

func TestParse_LongBoolGrammarAndNoValueEq(t *testing.T) {
	spec := testSSHSpec()
	for _, raw := range []string{"true", "TRUE", "1", "yes", " Yes "} {
		p, err := cliflag.Parse(spec, []string{"--json=" + raw, "node1"})
		if err != nil || len(p.Occurrences) != 1 || !p.Occurrences[0].BoolVal || !p.Occurrences[0].HasEq {
			t.Fatalf("--json=%q 解析失败: parsed=%+v err=%v", raw, p, err)
		}
	}
	for _, raw := range []string{"false", "FALSE", "0", "no", " No "} {
		p, err := cliflag.Parse(spec, []string{"--json=" + raw, "node1"})
		if err != nil || len(p.Occurrences) != 1 || p.Occurrences[0].BoolVal || !p.Occurrences[0].HasEq {
			t.Fatalf("--json=%q 解析失败: parsed=%+v err=%v", raw, p, err)
		}
	}
	for _, bad := range []string{"--json=t", "--json=f", "--json=maybe", "--json=", "--ipv4=false", "--ipv6=true"} {
		_, err := cliflag.Parse(spec, []string{bad, "node1"})
		assertUsageErrorID(t, bad, err, i18n.KeyCLIInvalidBoolFlag)
	}
	for _, badHelp := range []string{"--help=true", "--help="} {
		_, err := cliflag.Parse(spec, []string{badHelp})
		assertUsageErrorID(t, badHelp, err, i18n.KeyCLIHelpNoValue)
	}
	_, err := cliflag.Parse(spec, []string{"--=abc"})
	assertUsageErrorID(t, "--=abc", err, i18n.KeyCLIUnknownLongFlag)
	_, err = cliflag.Parse(spec, []string{"--port"})
	assertUsageErrorID(t, "--port missing", err, i18n.KeyCLIMissingLongValue)

	pCount, err := cliflag.Parse(spec, []string{"--verbose", "--verbose=false", "--verbose=true", "-p", "", "--port=", "node1"})
	if err != nil || len(pCount.Occurrences) != 5 {
		t.Fatalf("FlagCount 与空串值解析失败: %+v err=%v", pCount, err)
	}
	if !pCount.Occurrences[0].BoolVal || pCount.Occurrences[1].BoolVal || !pCount.Occurrences[1].HasEq ||
		!pCount.Occurrences[2].BoolVal || !pCount.Occurrences[2].HasEq ||
		pCount.Occurrences[3].Value != "" || pCount.Occurrences[4].Value != "" || !pCount.Occurrences[4].HasEq {
		t.Fatalf("FlagCount/空串值 Occurrence 字段异常: %+v", pCount.Occurrences)
	}
}

func TestParse_ShortClustersAndHelpNoCluster(t *testing.T) {
	spec := testSSHSpec()
	p, err := cliflag.Parse(spec, []string{"-vvvp2222", "-oStrictHostKeyChecking=no", "-lh", "-p=2200", "node1"})
	if err != nil {
		t.Fatalf("合法短簇解析失败: %v", err)
	}
	wantIDs := []string{"verbose", "verbose", "verbose", "port", "option", "user", "port"}
	assertOccIDs(t, p.Occurrences, wantIDs)
	if p.Occurrences[3].Value != "2222" || p.Occurrences[4].Value != "StrictHostKeyChecking=no" ||
		p.Occurrences[5].Value != "h" || p.Occurrences[6].Value != "=2200" {
		t.Fatalf("紧贴值未保持 OpenSSH 原始语义: %+v", p.Occurrences)
	}

	pHelp, err := cliflag.Parse(spec, []string{"node1", "-h"})
	if err != nil || !pHelp.ShowHelp {
		t.Fatalf("node1 -h 应短路 ShowHelp: %+v err=%v", pHelp, err)
	}
	pValDashH, err := cliflag.Parse(spec, []string{"-l", "-h", "node1"})
	if err != nil || pValDashH.ShowHelp || pValDashH.Occurrences[0].Value != "-h" {
		t.Fatalf("-l -h 应将 -h 作为用户名参数消费: %+v err=%v", pValDashH, err)
	}

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	zhLoc := cat.For(domi18n.LocaleZh)
	for _, bad := range []string{"-hl", "-vh", "-thl", "-hh"} {
		_, err := cliflag.Parse(spec, []string{bad, "node1"})
		assertUsageErrorID(t, bad, err, i18n.KeyCLIShortHelpNoCluster)
		if !strings.Contains(err.Error(), bad) || !strings.Contains(zhLoc.RenderError(err), bad) {
			t.Fatalf("%s 错误文案缺少原始短簇参数: en=%q zh=%q", bad, err.Error(), zhLoc.RenderError(err))
		}
	}

	_, err = cliflag.Parse(spec, []string{"-vp"})
	assertUsageErrorID(t, "-vp missing", err, i18n.KeyCLIMissingShortValue)
	_, err = cliflag.Parse(spec, []string{"-z", "node1"})
	assertUsageErrorID(t, "-z", err, i18n.KeyCLIUnknownShortFlag)
	_, err = cliflag.Parse(spec, []string{"-中"})
	assertUsageErrorID(t, "-中", err, i18n.KeyCLIUnknownShortFlag)
}

func TestParse_StopAtFirstPositional_RootPrefix(t *testing.T) {
	rp := testRootPrefixSpec()
	p, err := cliflag.Parse(rp, []string{"--json", "--policy", "strict_agent", "hosts", "list"})
	if err != nil || len(p.Occurrences) != 2 || !slices.Equal(p.PassThrough, []string{"hosts", "list"}) || p.DashPos.IsSome() {
		t.Fatalf("RootPrefix 常规解析异常: %+v err=%v", p, err)
	}
	for _, tc := range [][]string{
		{"--lang", "zh", "--help", "ssh"},
		{"-h", "ssh"},
		{"-V", "--lang", "zh"},
		{"--ssh-config", "/tmp/a", "ssh", "web"},
	} {
		pr, err := cliflag.Parse(rp, tc)
		if err != nil || pr.ShowHelp || len(pr.PassThrough) == 0 {
			t.Fatalf("RootPrefix(%v) 不得吞噬特殊/未知前缀: %+v err=%v", tc, pr, err)
		}
	}
	pDash, err := cliflag.Parse(rp, []string{"--json", "--", "--json"})
	if err != nil || pDash.DashPos.OrElse(-1) != 0 || !slices.Equal(pDash.PassThrough, []string{"--json"}) || !slices.Equal(pDash.AfterDash, []string{"--json"}) {
		t.Fatalf("RootPrefix '--' 处理异常: %+v err=%v", pDash, err)
	}
}

func TestParse_DisableHelpShort_Help(t *testing.T) {
	hp := testHelpSpec()
	pH1, err := cliflag.Parse(hp, []string{"ssh", "-h"})
	if err != nil || pH1.ShowHelp || !slices.Equal(pH1.Positionals, []string{"ssh"}) {
		t.Fatalf("help ssh -h 应保留主题 ssh: %+v err=%v", pH1, err)
	}
	pH2, err := cliflag.Parse(hp, []string{"--help", "ssh", "--lang", "zh"})
	if err != nil || pH2.ShowHelp || !slices.Equal(pH2.Positionals, []string{"ssh"}) {
		t.Fatalf("help --help ssh 应保留主题 ssh: %+v err=%v", pH2, err)
	}
	_, err = cliflag.Parse(hp, []string{"--badflag"})
	assertUsageErrorID(t, "help --badflag", err, i18n.KeyCLIUnknownLongFlag)
}

func TestParse_StopAfterTargetBeforeCommand_SSH(t *testing.T) {
	sshSpec := testSSHSpec()
	pS1, err := cliflag.Parse(sshSpec, []string{"-v", "node1", "-p", "2222", "--user=ops", "uname", "-a", "--json"})
	if err != nil || !slices.Equal(pS1.Positionals, []string{"node1"}) || !slices.Equal(pS1.PassThrough, []string{"uname", "-a", "--json"}) {
		t.Fatalf("ssh 目标后选项与远端透传异常: %+v err=%v", pS1, err)
	}
	assertOccIDs(t, pS1.Occurrences, []string{"verbose", "port", "user"})

	pS2, err := cliflag.Parse(sshSpec, []string{"node1", "--", "-z"})
	if err != nil || pS2.DashPos.OrElse(-1) != 1 || !slices.Equal(pS2.Positionals, []string{"node1"}) || !slices.Equal(pS2.PassThrough, []string{"-z"}) {
		t.Fatalf("ssh node1 -- -z 异常: %+v err=%v", pS2, err)
	}
	pS3, err := cliflag.Parse(sshSpec, []string{"--", "-weird-host", "uname", "-a"})
	if err != nil || pS3.DashPos.OrElse(-1) != 0 || len(pS3.Positionals) != 0 || !slices.Equal(pS3.AfterDash, []string{"-weird-host", "uname", "-a"}) {
		t.Fatalf("ssh -- -weird-host 异常: %+v err=%v", pS3, err)
	}
	_, err = cliflag.Parse(sshSpec, []string{"node1", "-z"})
	assertUsageErrorID(t, "ssh node1 -z", err, i18n.KeyCLIUnknownShortFlag)
}

func TestParse_StopExecAware_RB6Matrix(t *testing.T) {
	spec := testExecSpec()
	cases := []struct {
		name      string
		args      []string
		wantPos   []string
		wantPass  []string
		wantAfter []string
		wantDash  int
	}{
		{"all_false_clears_inclusion_state", []string{"--all", "--all=false", "web", "uname", "-a"}, []string{"web"}, []string{"uname", "-a"}, nil, -1},
		{"nodes_plus_all_false_keeps_other_inc", []string{"--nodes", "n1", "--all", "--all=false", "uname", "-a"}, nil, []string{"uname", "-a"}, nil, -1},
		{"positional_then_all_false_no_sticky_conflict", []string{"web", "--all", "--all=false", "cmd"}, []string{"web"}, []string{"cmd"}, nil, -1},
		{"exclude_nodes_dash_preserves_empty_positionals", []string{"--exclude-nodes", "web1", "--", "uname", "-a"}, nil, []string{"uname", "-a"}, []string{"uname", "-a"}, 0},
		{"shell_script_args_after_dash", []string{"--shell", "deploy.sh", "node1", "-v", "--", "", "a b", "-v"}, []string{"node1"}, nil, []string{"", "a b", "-v"}, 1},
		{"post_target_shell_script_args_after_dash", []string{"node1", "-v", "--shell", "deploy.sh", "--", "a"}, []string{"node1"}, nil, []string{"a"}, 1},
		{"remote_shell_flag_passthrough", []string{"node1", "uname", "--shell", "x"}, []string{"node1"}, []string{"uname", "--shell", "x"}, nil, -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertExecAwareParseMatch(t, spec, tc.args, tc.wantPos, tc.wantPass, tc.wantAfter, tc.wantDash)
		})
	}
	t.Run("shell_extra_positional_without_dash_rejected", func(t *testing.T) {
		for _, args := range [][]string{
			{"--shell", "deploy.sh", "node1", "extra"},
			{"--all", "--shell", "deploy.sh", "extra"},
			{"node1", "--shell", "deploy.sh", "extra"},
			{"--nodes", "n1", "--all", "--all=false", "--shell", "deploy.sh", "extra"},
		} {
			_, err := cliflag.Parse(spec, args)
			assertUsageErrorID(t, strings.Join(args, " "), err, i18n.KeyCLIExecScriptArgsRequireDash)
		}
	})
}

func assertExecAwareParseMatch(t *testing.T, spec cliflag.CommandSpec, args, wantPos, wantPass, wantAfter []string, wantDash int) {
	t.Helper()
	got, err := cliflag.Parse(spec, args)
	if err != nil {
		t.Fatalf("Parse(%v) unexpected err: %v", args, err)
	}
	if !slices.Equal(got.Positionals, wantPos) || got.DashPos.OrElse(-1) != wantDash {
		t.Fatalf("Parse(%v) pos=%v dash=%v, want pos=%v dash=%d", args, got.Positionals, got.DashPos, wantPos, wantDash)
	}
	if wantPass != nil && !slices.Equal(got.PassThrough, wantPass) {
		t.Fatalf("Parse(%v) PassThrough=%v, want %v", args, got.PassThrough, wantPass)
	}
	if wantAfter != nil && !slices.Equal(got.AfterDash, wantAfter) {
		t.Fatalf("Parse(%v) AfterDash=%v, want %v", args, got.AfterDash, wantAfter)
	}
}

func TestParse_OptionalSubcommand_FourInvariants(t *testing.T) {
	spec := testSFTPSpec()
	t.Run("single_transition_no_reentry", func(t *testing.T) {
		p1, err := cliflag.Parse(spec, []string{"-P", "2222", "ls", "--follow-symlinks", "--user", "ops", "ls", "/etc"})
		if err != nil || p1.Subcommand != "ls" || !slices.Equal(p1.Positionals, []string{"ls", "/etc"}) {
			t.Fatalf("OptionalSubcommand 单次跃迁与父标志继承异常: %+v err=%v", p1, err)
		}
		assertOccIDs(t, p1.Occurrences, []string{"port", "follow-symlinks", "user"})
	})
	t.Run("alias_normalized_to_canonical_subcommand", func(t *testing.T) {
		p2, err := cliflag.Parse(spec, []string{"rename", "web", "/a", "/b"})
		if err != nil || p2.Subcommand != "mv" || !slices.Equal(p2.Positionals, []string{"web", "/a", "/b"}) {
			t.Fatalf("OptionalSubcommand 别名归一异常: %+v err=%v", p2, err)
		}
	})
	t.Run("builtin_help_subcommand_no_short_circuit", func(t *testing.T) {
		assertOptionalSubcommandHelp(t, spec)
	})
	t.Run("after_dash_never_triggers_subcommand", func(t *testing.T) {
		assertOptionalSubcommandAfterDash(t, spec)
	})
	t.Run("zero_stop_policy_subcommand_fails_closed", func(t *testing.T) {
		badOptSpec := cliflag.CommandSpec{
			Name:               "sftp",
			StopPolicy:         cliflag.StopAtDash,
			OptionalSubcommand: true,
			Subcommands:        []cliflag.CommandSpec{{Name: "badsub"}},
		}
		if _, err := cliflag.Parse(badOptSpec, []string{"badsub"}); err == nil {
			t.Fatal("OptionalSubcommand 命中零值 StopPolicy 子命令必须失败关闭报错")
		}
	})
}

func assertOptionalSubcommandHelp(t *testing.T, spec cliflag.CommandSpec) {
	t.Helper()
	p3, err := cliflag.Parse(spec, []string{"-P", "2222", "help"})
	if err != nil || p3.Subcommand != "help" || p3.ShowHelp {
		t.Fatalf("sftp -P 2222 help 异常: %+v err=%v", p3, err)
	}
	p3h, err := cliflag.Parse(spec, []string{"help", "-h"})
	if err != nil || p3h.Subcommand != "help" || p3h.ShowHelp || len(p3h.Occurrences) != 1 || p3h.Occurrences[0].ID != "help" {
		t.Fatalf("sftp help -h 异常: %+v err=%v", p3h, err)
	}
}

func assertOptionalSubcommandAfterDash(t *testing.T, spec cliflag.CommandSpec) {
	t.Helper()
	p4, err := cliflag.Parse(spec, []string{"--", "ls"})
	if err != nil || p4.Subcommand != "" || p4.DashPos.OrElse(-1) != 0 || !slices.Equal(p4.Positionals, []string{"ls"}) {
		t.Fatalf("sftp -- ls 异常: %+v err=%v", p4, err)
	}
	p4h, err := cliflag.Parse(spec, []string{"--", "help"})
	if err != nil || p4h.Subcommand != "" || p4h.DashPos.OrElse(-1) != 0 || !slices.Equal(p4h.Positionals, []string{"help"}) {
		t.Fatalf("sftp -- help 异常: %+v err=%v", p4h, err)
	}
	p5, err := cliflag.Parse(spec, []string{"web", "ls", "--", "-z", "tail"})
	if err != nil || p5.Subcommand != "" || p5.DashPos.OrElse(-1) != 2 || !slices.Equal(p5.Positionals, []string{"web", "ls", "-z", "tail"}) || !slices.Equal(p5.AfterDash, []string{"-z", "tail"}) {
		t.Fatalf("StopAtDash DashPos>0 异常: %+v err=%v", p5, err)
	}
}

func assertUsageErrorID(t *testing.T, label string, err error, wantID domi18n.MessageID) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s 期望错误 %s，实际返回 nil", label, wantID)
	}
	if !errors.Is(err, cliflag.ErrUsage) {
		t.Fatalf("%s 期望匹配 ErrUsage，实际=%v", label, err)
	}
	gotID, ok := domi18n.ErrorID(err)
	if !ok || gotID != wantID {
		t.Fatalf("%s ErrorID got=(%q,%v), want=%q (err=%v)", label, gotID, ok, wantID, err)
	}
}

func assertOccIDs(t *testing.T, occs []cliflag.Occurrence, want []string) {
	t.Helper()
	got := make([]string, len(occs))
	for i, o := range occs {
		got[i] = o.ID
	}
	if !slices.Equal(got, want) {
		t.Fatalf("Occurrence IDs got=%v want=%v", got, want)
	}
}
