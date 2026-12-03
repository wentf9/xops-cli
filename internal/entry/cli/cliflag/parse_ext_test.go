package cliflag_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func testRootPrefixSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:              "xops",
		StopPolicy:        cliflag.StopAtFirstPositional,
		AllowCommon:       true,
		DisableHelpShort:  true,
		StopOnUnknownFlag: true,
	}
}

func testHelpSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:                "help",
		StopPolicy:          cliflag.StopAtDash,
		AllowHelpOnlyCommon: true,
		DisableHelpShort:    true,
	}
}

func testVersionSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:                "version",
		StopPolicy:          cliflag.StopAtDash,
		AllowHelpOnlyCommon: true,
	}
}

func testSSHSpec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "ssh",
		StopPolicy:  cliflag.StopAfterTargetBeforeCommand,
		AllowCommon: true,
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
		AllowCommon: true,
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
		AllowCommon:        true,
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
		AllowCommon: true,
		Subcommands: []cliflag.CommandSpec{
			{Name: "probe", StopPolicy: cliflag.StopAtDash, AllowCommon: true, Flags: cliflag.ConcatFlags(
				cliflag.CommonSSHFlagDefs(),
				cliflag.SelectorFlagDefs(false),
				[]cliflag.FlagDef{{ID: "privilege", Long: "privilege", Kind: cliflag.FlagBool}},
			)},
			{Name: "add-node", Aliases: []string{"create-node"}, StopPolicy: cliflag.StopAtDash, AllowCommon: true, Flags: []cliflag.FlagDef{
				{ID: "privilege", Long: "privilege", Kind: cliflag.FlagValue},
				{ID: "desc", Long: "desc", Kind: cliflag.FlagValue},
			}},
			{Name: "profiles", Aliases: []string{"profile"}, StopPolicy: cliflag.StopAtDash, AllowCommon: true, Subcommands: []cliflag.CommandSpec{
				{Name: "list", Aliases: []string{"ls"}, StopPolicy: cliflag.StopAtDash, AllowCommon: true},
				{Name: "add", Aliases: []string{"create"}, StopPolicy: cliflag.StopAtDash, AllowCommon: true, Flags: []cliflag.FlagDef{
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
		AllowCommon:       true,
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

	// FlagCount --verbose / --verbose=true / --verbose=false 与空串值（-p "" / --port=）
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
	// OpenSSH 紧贴值不剥离 '='：-oK=V、-p=2222、-lh、-vvvp2222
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

	// 独立 -h 短路帮助；-l -h 将 -h 视作 -l 参数值
	pHelp, err := cliflag.Parse(spec, []string{"node1", "-h"})
	if err != nil || !pHelp.ShowHelp {
		t.Fatalf("node1 -h 应短路 ShowHelp: %+v err=%v", pHelp, err)
	}
	pValDashH, err := cliflag.Parse(spec, []string{"-l", "-h", "node1"})
	if err != nil || pValDashH.ShowHelp || pValDashH.Occurrences[0].Value != "-h" {
		t.Fatalf("-l -h 应将 -h 作为用户名参数消费: %+v err=%v", pValDashH, err)
	}

	// 多字符短簇内含 'h' 严格拒绝（且中英文均可渲染且含 BoundStr）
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

	// 缺值短标与未知短标（含非 ASCII rune）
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
	if err != nil || len(p.Occurrences) != 2 || !slices.Equal(p.PassThrough, []string{"hosts", "list"}) || p.HasDash || p.DashPos != -1 {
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
	if err != nil || !pDash.HasDash || pDash.DashPos != 0 || !slices.Equal(pDash.PassThrough, []string{"--json"}) || !slices.Equal(pDash.AfterDash, []string{"--json"}) {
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
	if err != nil || !pS2.HasDash || pS2.DashPos != 1 || !slices.Equal(pS2.Positionals, []string{"node1"}) || !slices.Equal(pS2.PassThrough, []string{"-z"}) {
		t.Fatalf("ssh node1 -- -z 异常: %+v err=%v", pS2, err)
	}
	pS3, err := cliflag.Parse(sshSpec, []string{"--", "-weird-host", "uname", "-a"})
	if err != nil || !pS3.HasDash || pS3.DashPos != 0 || len(pS3.Positionals) != 0 || !slices.Equal(pS3.AfterDash, []string{"-weird-host", "uname", "-a"}) {
		t.Fatalf("ssh -- -weird-host 异常: %+v err=%v", pS3, err)
	}
	_, err = cliflag.Parse(sshSpec, []string{"node1", "-z"})
	assertUsageErrorID(t, "ssh node1 -z", err, i18n.KeyCLIUnknownShortFlag)
}

func TestParse_StopExecAware_RB6Matrix(t *testing.T) {
	spec := testExecSpec()
	// 1. --all --all=false 清除包含状态后允许位置目标与远端命令
	p1, err := cliflag.Parse(spec, []string{"--all", "--all=false", "web", "uname", "-a"})
	if err != nil || !slices.Equal(p1.Positionals, []string{"web"}) || !slices.Equal(p1.PassThrough, []string{"uname", "-a"}) {
		t.Fatalf("--all --all=false web uname -a 异常: %+v err=%v", p1, err)
	}
	// 2. --nodes n1 --all --all=false 仍保持 hasOtherInc=true，首位置词直接进入远端命令
	p2, err := cliflag.Parse(spec, []string{"--nodes", "n1", "--all", "--all=false", "uname", "-a"})
	if err != nil || len(p2.Positionals) != 0 || !slices.Equal(p2.PassThrough, []string{"uname", "-a"}) {
		t.Fatalf("--nodes n1 --all --all=false uname -a 异常: %+v err=%v", p2, err)
	}
	// 3. web --all --all=false cmd 无扫描期粘滞冲突
	p3, err := cliflag.Parse(spec, []string{"web", "--all", "--all=false", "cmd"})
	if err != nil || !slices.Equal(p3.Positionals, []string{"web"}) || !slices.Equal(p3.PassThrough, []string{"cmd"}) {
		t.Fatalf("web --all --all=false cmd 异常: %+v err=%v", p3, err)
	}
	// 4. --exclude-nodes web1 -- uname -a 保留空 Positionals 与完整 AfterDash 供 finalize 拦截误提升
	p4, err := cliflag.Parse(spec, []string{"--exclude-nodes", "web1", "--", "uname", "-a"})
	if err != nil || len(p4.Positionals) != 0 || !p4.HasDash || !slices.Equal(p4.AfterDash, []string{"uname", "-a"}) {
		t.Fatalf("--exclude-nodes -- uname -a 异常: %+v err=%v", p4, err)
	}
	// 5. --shell 脚本模式经 '--' 原样保留空参/空格/短横线参数（含目标后 --shell）
	p5, err := cliflag.Parse(spec, []string{"--shell", "deploy.sh", "node1", "-v", "--", "", "a b", "-v"})
	if err != nil || !slices.Equal(p5.Positionals, []string{"node1"}) || !p5.HasDash || !slices.Equal(p5.AfterDash, []string{"", "a b", "-v"}) {
		t.Fatalf("--shell 带参解析异常: %+v err=%v", p5, err)
	}
	p5b, err := cliflag.Parse(spec, []string{"node1", "-v", "--shell", "deploy.sh", "--", "a"})
	if err != nil || !slices.Equal(p5b.Positionals, []string{"node1"}) || !p5b.HasDash || p5b.DashPos != 1 || !slices.Equal(p5b.AfterDash, []string{"a"}) {
		t.Fatalf("目标后 --shell 解析异常: %+v err=%v", p5b, err)
	}
	// 5c. 远端命令区出现 --shell 绝不触发本地脚本模式
	p5c, err := cliflag.Parse(spec, []string{"node1", "uname", "--shell", "x"})
	if err != nil || !slices.Equal(p5c.Positionals, []string{"node1"}) || !slices.Equal(p5c.PassThrough, []string{"uname", "--shell", "x"}) {
		t.Fatalf("远端命令区 --shell 不得误触发脚本模式: %+v err=%v", p5c, err)
	}
	// 6. --shell 模式下无 '--' 的多余位置词报 KeyCLIExecScriptArgsRequireDash
	for _, args := range [][]string{
		{"--shell", "deploy.sh", "node1", "extra"},
		{"--all", "--shell", "deploy.sh", "extra"},
		{"node1", "--shell", "deploy.sh", "extra"},
		{"--nodes", "n1", "--all", "--all=false", "--shell", "deploy.sh", "extra"},
	} {
		_, err := cliflag.Parse(spec, args)
		assertUsageErrorID(t, strings.Join(args, " "), err, i18n.KeyCLIExecScriptArgsRequireDash)
	}
}

func TestParse_OptionalSubcommand_FourInvariants(t *testing.T) {
	spec := testSFTPSpec()
	// 1. 单次跃迁禁重入：sftp ls ls /etc -> Subcommand="ls", Positionals=["ls", "/etc"]
	p1, err := cliflag.Parse(spec, []string{"-P", "2222", "ls", "--follow-symlinks", "--user", "ops", "ls", "/etc"})
	if err != nil || p1.Subcommand != "ls" || !slices.Equal(p1.Positionals, []string{"ls", "/etc"}) {
		t.Fatalf("OptionalSubcommand 单次跃迁与父标志继承异常: %+v err=%v", p1, err)
	}
	assertOccIDs(t, p1.Occurrences, []string{"port", "follow-symlinks", "user"})

	// 2. 别名归一至规范子命令名
	p2, err := cliflag.Parse(spec, []string{"rename", "web", "/a", "/b"})
	if err != nil || p2.Subcommand != "mv" || !slices.Equal(p2.Positionals, []string{"web", "/a", "/b"}) {
		t.Fatalf("OptionalSubcommand 别名归一异常: %+v err=%v", p2, err)
	}

	// 3. 内置 help 子词保留前置标志并落位 Subcommand="help"；sftp help -h 不短路
	p3, err := cliflag.Parse(spec, []string{"-P", "2222", "help"})
	if err != nil || p3.Subcommand != "help" || p3.ShowHelp {
		t.Fatalf("sftp -P 2222 help 异常: %+v err=%v", p3, err)
	}
	p3h, err := cliflag.Parse(spec, []string{"help", "-h"})
	if err != nil || p3h.Subcommand != "help" || p3h.ShowHelp || len(p3h.Occurrences) != 1 || p3h.Occurrences[0].ID != "help" {
		t.Fatalf("sftp help -h 异常: %+v err=%v", p3h, err)
	}

	// 4. '--' 后永不触发子命令匹配（含 -- ls 与 -- help）；StopAtDash 记录 DashPos > 0
	p4, err := cliflag.Parse(spec, []string{"--", "ls"})
	if err != nil || p4.Subcommand != "" || !p4.HasDash || p4.DashPos != 0 || !slices.Equal(p4.Positionals, []string{"ls"}) {
		t.Fatalf("sftp -- ls 异常: %+v err=%v", p4, err)
	}
	p4h, err := cliflag.Parse(spec, []string{"--", "help"})
	if err != nil || p4h.Subcommand != "" || !p4h.HasDash || p4h.DashPos != 0 || !slices.Equal(p4h.Positionals, []string{"help"}) {
		t.Fatalf("sftp -- help 异常: %+v err=%v", p4h, err)
	}
	p5, err := cliflag.Parse(spec, []string{"web", "ls", "--", "-z", "tail"})
	if err != nil || p5.Subcommand != "" || !p5.HasDash || p5.DashPos != 2 || !slices.Equal(p5.Positionals, []string{"web", "ls", "-z", "tail"}) || !slices.Equal(p5.AfterDash, []string{"-z", "tail"}) {
		t.Fatalf("StopAtDash DashPos>0 异常: %+v err=%v", p5, err)
	}

	// 5. R-M11: 运行期 OptionalSubcommand 命中零值 StopPolicy 子命令时必须失败关闭报错
	badOptSpec := cliflag.CommandSpec{
		Name:               "sftp",
		StopPolicy:         cliflag.StopAtDash,
		OptionalSubcommand: true,
		Subcommands:        []cliflag.CommandSpec{{Name: "badsub"}},
	}
	if _, err := cliflag.Parse(badOptSpec, []string{"badsub"}); err == nil {
		t.Fatal("OptionalSubcommand 命中零值 StopPolicy 子命令必须失败关闭报错")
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
