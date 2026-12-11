package cli_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

type rootHelpExpectation struct {
	name     string
	locale   domi18n.Locale
	wantAll  []string
	forbidIn []string
}

func TestRootHelp_GroupedBilingualQuickStartAndNoJargon(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	cases := []rootHelpExpectation{
		{
			name:   "zh",
			locale: domi18n.LocaleZh,
			wantAll: []string{
				"日常远程操作：",
				"隧道与复用：",
				"资产与凭据：",
				"自动化与运维：",
				"辅助命令：",
				"快速开始：",
				"xops init",
			},
			forbidIn: []string{"Bubble Tea", "不初始化引擎状态", "ScopedRootFS"},
		},
		{
			name:   "en",
			locale: domi18n.LocaleEn,
			wantAll: []string{
				"Daily Remote Ops:",
				"Tunnels & Multiplexing:",
				"Inventory & Credentials:",
				"Automation & Diagnostics:",
				"Utilities:",
				"Quick Start:",
				"xops init",
			},
			forbidIn: []string{"Bubble Tea", "without initializing Engine state", "ScopedRootFS"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertRootHelpExpectation(t, ctx, tc)
		})
	}
}

func assertRootHelpExpectation(t *testing.T, ctx context.Context, tc rootHelpExpectation) {
	t.Helper()
	h := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.DefaultLocale = tc.locale }, strings.NewReader(""))
	if code := h.app.Run(ctx, []string{"--help"}); code != clikit.ExitOK {
		t.Fatalf("--help 退出码=%d stderr=%q", code, h.stderr.String())
	}
	if h.factoryCalls != 0 {
		t.Fatalf("--help 不得初始化 Engine，实际 factoryCalls=%d", h.factoryCalls)
	}
	out := h.stdout.String()
	assertContainsAndForbids(t, "root --help ("+tc.name+")", out, tc.wantAll, tc.forbidIn)
	if strings.Count(out, "short clusters") > 1 || strings.Count(out, "不得与其他短标志混写") > 1 {
		t.Errorf("root --help (%s) 存在重复的 -h 混写警告:\n%s", tc.name, out)
	}
	assertSubHelpNoJargon(t, ctx, tc.locale, []string{"version", "--help"}, tc.forbidIn)
	assertSubHelpNoJargon(t, ctx, tc.locale, []string{"scp", "--help"}, []string{"ScopedRootFS"})
}

func assertContainsAndForbids(t *testing.T, label, text string, wantAll, forbidIn []string) {
	t.Helper()
	for _, w := range wantAll {
		if !strings.Contains(text, w) {
			t.Errorf("%s 缺少期望段落 %q:\n%s", label, w, text)
		}
	}
	for _, f := range forbidIn {
		if strings.Contains(text, f) {
			t.Errorf("%s 不应包含内部术语 %q:\n%s", label, f, text)
		}
	}
}

func assertSubHelpNoJargon(t *testing.T, ctx context.Context, loc domi18n.Locale, args, forbid []string) {
	t.Helper()
	h := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.DefaultLocale = loc }, strings.NewReader(""))
	if code := h.app.Run(ctx, args); code != clikit.ExitOK {
		t.Fatalf("%v 退出码=%d", args, code)
	}
	assertContainsAndForbids(t, strings.Join(args, " "), h.stdout.String(), nil, forbid)
}

func TestMultiTopicHelp_DelegatesToSubcommandHelp(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	topics := [][]string{
		{"help", "scp"},
		{"help", "sftp", "patch"},
		{"help", "sftp", "ls"},
		{"help", "hosts", "list"},
		{"help", "hosts", "add"},
		{"help", "hosts", "node"},
		{"help", "hosts", "node", "update"},
		{"help", "hosts", "host", "add"},
		{"help", "hosts", "identity", "list"},
		{"help", "hosts", "profile", "add"},
		{"help", "hosts", "profiles", "add"},
		{"help", "hosts", "default-identity"},
		{"help", "creds", "unlock"},
		{"help", "vault", "init"},
		{"help", "playbook", "init"},
		{"help", "playbook", "schema"},
		{"help", "playbook", "validate"},
		{"help", "audit", "tail"},
		{"help", "config", "init"},
		{"help", "config", "import"},
		{"help", "config", "formats"},
		{"help", "config", "schema"},
		{"help", "init"},
		{"help", "mux", "check"},
	}

	for _, args := range topics {
		for _, loc := range []domi18n.Locale{domi18n.LocaleZh, domi18n.LocaleEn} {
			name := strings.Join(args, "_") + "_" + loc.String()
			t.Run(name, func(t *testing.T) {
				h := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.DefaultLocale = loc }, strings.NewReader(""))
				code := h.app.Run(ctx, args)
				if code != clikit.ExitOK {
					t.Fatalf("xops %s (%s) 期望 ExitOK，实际 code=%d stderr=%q", strings.Join(args, " "), loc, code, h.stderr.String())
				}
				if h.factoryCalls != 0 {
					t.Fatalf("xops %s 不得初始化 Engine，实际 factoryCalls=%d", strings.Join(args, " "), h.factoryCalls)
				}
				if strings.TrimSpace(h.stdout.String()) == "" {
					t.Fatalf("xops %s (%s) 输出为空", strings.Join(args, " "), loc)
				}
			})
		}
	}
}

func TestUnknownCommand_FuzzyAndSynonymRecovery(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	cases := []struct {
		args []string
		want string
	}{
		{[]string{"ls"}, "xops hosts list"},
		{[]string{"ls"}, "xops sftp ls"},
		{[]string{"nodes"}, "xops hosts list"},
		{[]string{"connect"}, "xops ssh <target>"},
		{[]string{"migrate"}, "xops-migrate"},
		{[]string{"update"}, "xops upgrade"},
		{[]string{"selfupdate"}, "xops upgrade"},
		{[]string{"shs"}, "'xops ssh'"},
		{[]string{"spc"}, "'xops scp'"},
		{[]string{"playbok"}, "'xops playbook'"},
		{[]string{"docter"}, "'xops doctor'"},
		{[]string{"help", "shs"}, "'xops ssh'"},
		{[]string{"help", "migrate"}, "xops-migrate"},
		{[]string{"help", "sftp", "ptach"}, "'xops help sftp patch'"},
		{[]string{"hosts", "quick-add"}, "'xops hosts add'"},
		{[]string{"hosts", "rm"}, "'xops hosts node delete'"},
		{[]string{"hosts", "update-node"}, "'xops hosts node update'"},
		{[]string{"hosts", "node", "updte"}, "'xops hosts node update'"},
		{[]string{"playbook", "valdiate"}, "'xops playbook validate'"},
	}

	for _, tc := range cases {
		assertUsageHintBilingual(t, ctx, tc.args, tc.want)
	}
	assertUsageJSONClean(t, ctx, []string{"--json", "migrate"})
}

func TestUnknownFlag_HelpHintAndCleanJSON(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	cases := []struct {
		args     []string
		wantHint string
	}{
		{[]string{"--badflag"}, "xops --help"},
		{[]string{"exec", "--badflag"}, "xops exec --help"},
		{[]string{"scp", "--badflag"}, "xops scp --help"},
		{[]string{"sftp", "--badflag"}, "xops sftp --help"},
		{[]string{"sftp", "patch", "--badflag"}, "xops sftp patch --help"},
		{[]string{"hosts", "list", "--badflag"}, "xops hosts list --help"},
		{[]string{"hosts", "node", "update", "--badflag"}, "xops hosts node update --help"},
		{[]string{"playbook", "init", "--badflag"}, "xops playbook init --help"},
	}

	for _, tc := range cases {
		assertUsageHintBilingual(t, ctx, tc.args, tc.wantHint)
		assertUsageJSONClean(t, ctx, append([]string{"--json"}, tc.args...))
	}
}

func assertUsageHintBilingual(t *testing.T, ctx context.Context, args []string, want string) {
	t.Helper()
	for _, loc := range []domi18n.Locale{domi18n.LocaleZh, domi18n.LocaleEn} {
		t.Run(strings.Join(args, "_")+"_"+loc.String(), func(t *testing.T) {
			h := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.DefaultLocale = loc }, strings.NewReader(""))
			if code := h.app.Run(ctx, args); code != clikit.ExitUsage {
				t.Fatalf("args=%v loc=%s 期望 ExitUsage，实际=%d", args, loc, code)
			}
			if !strings.Contains(h.stderr.String(), want) {
				t.Fatalf("args=%v loc=%s stderr 缺少引导 %q，实际=%q", args, loc, want, h.stderr.String())
			}
		})
	}
}

func assertUsageJSONClean(t *testing.T, ctx context.Context, jsonArgs []string) {
	t.Helper()
	h := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.DefaultLocale = domi18n.LocaleZh }, strings.NewReader(""))
	if code := h.app.Run(ctx, jsonArgs); code != clikit.ExitUsage {
		t.Fatalf("jsonArgs=%v 期望 ExitUsage，实际=%d", jsonArgs, code)
	}
	if h.stderr.Len() != 0 {
		t.Fatalf("jsonArgs=%v stderr 应为空，实际=%q", jsonArgs, h.stderr.String())
	}
	var env map[string]any
	if err := jsonv2.Unmarshal(h.stdout.Bytes(), &env); err != nil || env["ok"] != false {
		t.Fatalf("jsonArgs=%v JSON 信封非法: err=%v out=%q", jsonArgs, err, h.stdout.String())
	}
}

func TestHelpPolicy_BilingualOfflineAndRootReference(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	wantTokens := []string{
		"direct_operator", "strict_operator", "strict_agent",
		"safe", "moderate", "dangerous", "hostname", "sftp ls", "hosts list/get/resolve/probe", "doctor", "audit",
		"blocked_patterns", "engine_halted", "xops audit reconcile",
		"128+N", "130", "255", "not_started", "unknown", "do_not_retry", "xops audit tail",
	}
	for _, tc := range []struct {
		name string
		args []string
		loc  domi18n.Locale
	}{
		{"en_default", []string{"help", "policy"}, domi18n.LocaleEn},
		{"zh_default", []string{"help", "policy"}, domi18n.LocaleZh},
		{"en_flag", []string{"help", "policy", "--lang", "en"}, domi18n.LocaleZh},
		{"zh_flag", []string{"help", "policy", "--lang", "zh"}, domi18n.LocaleEn},
		{"alias_policies", []string{"help", "policies"}, domi18n.LocaleEn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.DefaultLocale = tc.loc }, strings.NewReader(""))
			if code := h.app.Run(ctx, tc.args); code != clikit.ExitOK {
				t.Fatalf("args=%v exit=%d stderr=%q", tc.args, code, h.stderr.String())
			}
			if h.factoryCalls != 0 {
				t.Fatalf("help policy must not initialize Engine, factoryCalls=%d", h.factoryCalls)
			}
			assertContainsAndForbids(t, tc.name, h.stdout.String(), wantTokens, []string{"| strict |", "ScopedRootFS"})
		})
	}

	for _, loc := range []domi18n.Locale{domi18n.LocaleEn, domi18n.LocaleZh} {
		h := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.DefaultLocale = loc }, strings.NewReader(""))
		if code := h.app.Run(ctx, []string{"--help"}); code != clikit.ExitOK {
			t.Fatalf("root --help (%s) exit=%d", loc, code)
		}
		assertContainsAndForbids(t, "root --help ("+loc.String()+")", h.stdout.String(),
			[]string{"xops help policy", "do_not_retry"}, nil)
	}

	h := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.DefaultLocale = domi18n.LocaleEn }, strings.NewReader(""))
	if code := h.app.Run(ctx, []string{"policy"}); code != clikit.ExitUsage {
		t.Fatalf("xops policy exit=%d, want ExitUsage", code)
	}
	if !strings.Contains(h.stderr.String(), "xops help policy") {
		t.Fatalf("xops policy stderr missing suggestion: %q", h.stderr.String())
	}
}

func TestHelpExecSpaceJoinAndHostsAddNameLabel(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	for _, tc := range []struct {
		loc         domi18n.Locale
		execWant    []string
		hostsAddW   []string
		hostsAddBad []string
	}{
		{domi18n.LocaleEn, []string{"space-joined", "OpenSSH", "--shell -"}, []string{"xops hosts add [name] [user@]host[:port]"}, []string{"[alias]"}},
		{domi18n.LocaleZh, []string{"空格拼接", "OpenSSH", "--shell -"}, []string{"xops hosts add [名称] [user@]host[:port]"}, []string{"[别名]"}},
	} {
		hExec := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.DefaultLocale = tc.loc }, strings.NewReader(""))
		if code := hExec.app.Run(ctx, []string{"help", "exec"}); code != clikit.ExitOK {
			t.Fatalf("help exec (%s) exit=%d", tc.loc, code)
		}
		assertContainsAndForbids(t, "help exec ("+tc.loc.String()+")", hExec.stdout.String(), tc.execWant, nil)

		hAdd := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.DefaultLocale = tc.loc }, strings.NewReader(""))
		if code := hAdd.app.Run(ctx, []string{"help", "hosts", "add"}); code != clikit.ExitOK {
			t.Fatalf("help hosts add (%s) exit=%d", tc.loc, code)
		}
		assertContainsAndForbids(t, "help hosts add ("+tc.loc.String()+")", hAdd.stdout.String(), tc.hostsAddW, tc.hostsAddBad)
	}
}
