package cli_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestApp_DispatchCommandBidirectionalClosureWithClispecRoot(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	assertASTDispatchAndHelpClosure(t)
	assertRuntimeDispatchClosure(t, cat)
}

func assertASTDispatchAndHelpClosure(t *testing.T) {
	t.Helper()
	root := clispec.Root()
	specCanon := make(map[string]bool, len(root.Subcommands))
	specHelpWords := make(map[string]bool)
	for _, sub := range root.Subcommands {
		specCanon[sub.Name] = true
		if sub.Name == "help" {
			continue
		}
		specHelpWords[sub.Name] = true
		for _, alias := range sub.Aliases {
			specHelpWords[alias] = true
		}
	}

	// 1. AST 双向校验：app.go 的 App.dispatchCommand 覆盖全部 16 个规范命令，routeCommand 仅含根级快捷标志。
	appCases := extractSwitchStringCases(t, "app.go", "dispatchCommand")
	assertStringSetEqual(t, "App.dispatchCommand vs clispec.Root()", appCases, specCanon)
	routeCases := extractSwitchStringCases(t, "app.go", "routeCommand")
	assertStringSetEqual(t, "App.routeCommand shortcuts", routeCases, map[string]bool{
		"-h": true, "--help": true, "-V": true, "--version": true,
	})

	// 2. AST 双向校验：help_spec.go 的 lookupHelpTopic 全部分支 == clispec.Root().Subcommands 非 help 全部名称与别名集合。
	helpTopicCases := extractSwitchStringCases(t, "help_spec.go", "lookupHelpTopic")
	assertStringSetEqual(t, "lookupHelpTopic vs clispec.Root() topics", helpTopicCases, specHelpWords)
}

func extractSwitchStringCases(t *testing.T, filename, funcName string) map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, nil, 0)
	if err != nil {
		t.Fatalf("ParseFile(%s): %v", filename, err)
	}
	out := make(map[string]bool)
	found := false
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != funcName || fn.Body == nil {
			continue
		}
		found = true
		collectSwitchStrings(t, fn.Body, out)
	}
	if !found {
		t.Fatalf("%s 未找到函数 %s", filename, funcName)
	}
	return out
}

func collectSwitchStrings(t *testing.T, body *ast.BlockStmt, dst map[string]bool) {
	t.Helper()
	var rawLits []string
	ast.Inspect(body, func(n ast.Node) bool {
		cc, ok := n.(*ast.CaseClause)
		if !ok {
			return true
		}
		for _, expr := range cc.List {
			lit, isLit := expr.(*ast.BasicLit)
			if isLit && lit.Kind == token.STRING {
				rawLits = append(rawLits, lit.Value)
			}
		}
		return true
	})
	for _, raw := range rawLits {
		val, err := strconv.Unquote(raw)
		if err != nil {
			t.Fatalf("解析 case 字符串字面量 %s 失败: %v", raw, err)
		}
		dst[val] = true
	}
}

func assertStringSetEqual(t *testing.T, label string, got, want map[string]bool) {
	t.Helper()
	if maps.Equal(got, want) {
		return
	}
	t.Fatalf("%s 双向闭合失配:\n  got =%v\n  want=%v", label, slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want)))
}

func assertRuntimeDispatchClosure(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	for _, sub := range clispec.Root().Subcommands {
		canonOut := runHelpAndRequireOK(t, cat, []string{sub.Name, "--help"})
		for _, alias := range sub.Aliases {
			aliasOut := runHelpAndRequireOK(t, cat, []string{alias, "--help"})
			if aliasOut != canonOut {
				t.Fatalf("别名 %q --help 输出与规范名 %q 不一致", alias, sub.Name)
			}
		}
		if sub.Name == "help" {
			continue
		}
		for _, word := range append([]string{sub.Name}, sub.Aliases...) {
			_ = runHelpAndRequireOK(t, cat, []string{"help", word})
		}
	}
	for _, unknown := range []string{"unknown-cmd", "--ssh-config", "-F", "-hl", "serve", "playbooks", "reconcile"} {
		h := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
		code := h.app.Run(context.Background(), []string{unknown})
		if code != clikit.ExitUsage || h.factoryCalls != 0 || !strings.Contains(h.stderr.String(), "unknown command") {
			t.Fatalf("未登记词 %q 应报 unknown command 且 0 触盘: code=%d calls=%d err=%q", unknown, code, h.factoryCalls, h.stderr.String())
		}
	}
}

func runHelpAndRequireOK(t *testing.T, cat *i18n.Catalog, args []string) string {
	t.Helper()
	h := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
	if code := h.app.Run(context.Background(), args); code != clikit.ExitOK || h.factoryCalls != 0 || h.stdout.Len() == 0 || h.stderr.Len() != 0 {
		t.Fatalf("args=%v 期望 ExitOK、0 触盘、stdout 非空且 stderr 空: code=%d calls=%d out=%q err=%q",
			args, code, h.factoryCalls, h.stdout.String(), h.stderr.String())
	}
	return h.stdout.String()
}

func TestApp_RootPrefixHelpAndVersionClispecBoundaries(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	assertRootPrefixBoundaries(t, cat)
	assertHelpBoundaries(t, cat)
	assertVersionBoundaries(t, cat)
}

func assertRootPrefixBoundaries(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	okCases := []struct {
		name    string
		args    []string
		wantSub string
	}{
		{"root_long_help_topic", []string{"--help", "ssh"}, "xops ssh"},
		{"root_short_help_topic", []string{"-h", "ssh"}, "xops ssh"},
		{"root_help_with_zh_postfix", []string{"--help", "--lang", "zh"}, "用法："},
		{"root_help_topic_with_zh_postfix", []string{"--help", "ssh", "--lang", "zh"}, "远端主机连接端口"},
		{"root_short_version_with_zh", []string{"-V", "--lang", "zh"}, "xops 版本 v2.3.3"},
		{"root_long_version_with_json", []string{"--version", "--json"}, `"version":"v2.3.3"`},
		{"root_json_overridden_by_false_on_version", []string{"--json", "-V", "--json=false"}, "xops version v2.3.3"},
		{"root_dash_only_shows_help", []string{"--"}, "Usage:"},
	}
	for _, tc := range okCases {
		out := runHelpAndRequireOK(t, cat, tc.args)
		if !strings.Contains(out, tc.wantSub) {
			t.Fatalf("%s (%v) 输出缺少 %q: %q", tc.name, tc.args, tc.wantSub, out)
		}
	}

	assertAppUsageErr(t, cat, []string{"--help=1"}, false, "--help")
	assertAppUsageErr(t, cat, []string{"--ssh-config", "/tmp/ssh.cfg", "ssh", "web"}, false, "unknown command")
	assertAppUsageErr(t, cat, []string{"--", "--json"}, false, "unknown command")
	assertAppUsageErr(t, cat, []string{"unknown-cmd", "--json"}, true, "unknown command")
	assertAppUsageErr(t, cat, []string{"--json", "unknown-cmd", "--json=false"}, false, "unknown command")
}

func assertHelpBoundaries(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	okCases := []struct {
		args    []string
		wantSub string
	}{
		{[]string{"help", "ssh", "-h"}, "xops ssh"},
		{[]string{"help", "ssh", "--help"}, "xops ssh"},
		{[]string{"help", "-h", "ssh"}, "xops ssh"},
		{[]string{"help", "--lang", "zh", "ssh"}, "远端主机连接端口"},
		{[]string{"help", "--", "ssh"}, "xops ssh"},
	}
	for _, tc := range okCases {
		out := runHelpAndRequireOK(t, cat, tc.args)
		if !strings.Contains(out, tc.wantSub) {
			t.Fatalf("args=%v 输出缺少 %q: %q", tc.args, tc.wantSub, out)
		}
	}

	assertAppUsageErr(t, cat, []string{"help", "--lang", "fr"}, false, "--lang")
	assertAppUsageErr(t, cat, []string{"help", "ssh", "--lang", "fr"}, false, "--lang")
	assertAppUsageErr(t, cat, []string{"help", "--badflag"}, false, "unknown option --badflag")
	assertAppUsageErr(t, cat, []string{"help", "--policy", "strict_agent"}, false, "unknown option --policy")
	assertAppUsageErr(t, cat, []string{"help", "-z"}, false, "unknown short option -z")
	assertAppUsageErr(t, cat, []string{"help", "-hh"}, false, "-h cannot be combined with other short flags in -hh")
	assertAppUsageErr(t, cat, []string{"help", "--help=1"}, false, "--help does not accept a value")
	assertAppUsageErr(t, cat, []string{"help", "ssh", "exec"}, false, "help accepts at most one topic, got ssh exec")
	assertAppUsageErr(t, cat, []string{"help", "--", "--badflag"}, false, "unknown help topic --badflag")
	assertAppUsageErr(t, cat, []string{"help", "--json", "unknown-topic"}, true, "unknown help topic unknown-topic")
	assertAppUsageErr(t, cat, []string{"--json", "help", "--json=false", "unknown-topic"}, false, "unknown help topic unknown-topic")
}

func assertVersionBoundaries(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	okCases := []struct {
		args    []string
		wantSub string
	}{
		{[]string{"version", "-h", "--lang", "zh"}, "用法："},
		{[]string{"version", "--help", "--lang", "zh"}, "用法："},
		{[]string{"--json", "version", "--json=false"}, "xops version v2.3.3"},
		{[]string{"version", "--"}, "xops version v2.3.3"},
	}
	for _, tc := range okCases {
		out := runHelpAndRequireOK(t, cat, tc.args)
		if !strings.Contains(out, tc.wantSub) {
			t.Fatalf("args=%v 输出缺少 %q: %q", tc.args, tc.wantSub, out)
		}
	}

	assertAppUsageErr(t, cat, []string{"version", "extra"}, false, "version accepts only --json, --lang, or --help, got extra")
	assertAppUsageErr(t, cat, []string{"version", "--", "extra"}, false, "version accepts only --json, --lang, or --help, got extra")
	assertAppUsageErr(t, cat, []string{"version", "--json", "extra"}, true, "version accepts only --json, --lang, or --help, got extra")
	assertAppUsageErr(t, cat, []string{"--json", "version", "--json=false", "extra"}, false, "version accepts only --json, --lang, or --help, got extra")
	assertAppUsageErr(t, cat, []string{"version", "--badflag"}, false, "unknown option --badflag")
	assertAppUsageErr(t, cat, []string{"version", "--policy", "strict_agent"}, false, "unknown option --policy")
	assertAppUsageErr(t, cat, []string{"version", "-h", "--lang", "fr"}, false, "--lang")
	assertAppUsageErr(t, cat, []string{"version", "--lang", "fr", "-h"}, false, "--lang")
}

func TestApp_CmdOpsEffectiveJSONAndResolveHelpEndToEnd(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	// 1. 全部 5 个 cmdops 命令在全局 --json + 局部 --json=false 早退时严格输出纯文本错误（R-N6）。
	for _, args := range [][]string{
		{"--json", "playbook", "run", "--json=false", "--badflag"},
		{"--json", "doctor", "--json=false", "--badflag"},
		{"--json", "audit", "list", "--json=false", "--badflag"},
		{"--json", "mcp", "serve", "--json=false", "--badflag"},
		{"--json", "tui", "--json=false", "--badflag"},
	} {
		assertAppUsageErr(t, cat, args, false, "--badflag")
	}

	// 2. 全部 5 个 cmdops 命令经 App.Run 支持后置 --lang zh 帮助与非法 --lang fr 拒绝（R-N7）。
	for _, args := range [][]string{
		{"playbook", "run", "--port", "abc", "-h", "--lang", "zh"},
		{"doctor", "--scope", "bogus", "-h", "--lang", "zh"},
		{"audit", "list", "--limit", "abc", "-h", "--lang", "zh"},
		{"mcp", "--transport", "bad", "serve", "-h", "--lang", "zh"},
		{"tui", "--refresh", "bad", "-h", "--lang", "zh"},
	} {
		out := runHelpAndRequireOK(t, cat, args)
		if !strings.Contains(out, "用法：") {
			t.Fatalf("args=%v 期望中文帮助: %q", args, out)
		}
	}
	for _, args := range [][]string{
		{"playbook", "run", "-h", "--lang", "fr"},
		{"doctor", "-h", "--lang", "fr"},
		{"audit", "reconcile", "-h", "--lang", "fr"},
		{"mcp", "serve", "-h", "--lang", "fr"},
		{"tui", "-h", "--lang", "fr"},
	} {
		assertAppUsageErr(t, cat, args, false, "--lang")
	}

	// 3. mcp 前置标志后命中 OptionalSubcommand `serve` 端到端路由。
	var gotMCP cli.MCPStartRequest
	h := newFullAppHarness(t, func(cfg *cli.AppConfig) {
		cfg.Catalog = cat
		cfg.RunMCP = func(_ context.Context, req cli.MCPStartRequest) error { gotMCP = req; return nil }
	}, nil)
	if code := h.app.Run(context.Background(), []string{"mcp", "--transport", "stdio", "--lang", "zh", "serve"}); code != clikit.ExitOK || gotMCP.Locale != domi18n.LocaleZh || gotMCP.Transport != "stdio" {
		t.Fatalf("mcp --transport stdio --lang zh serve 端到端失败: code=%d req=%+v err=%q", code, gotMCP, h.stderr.String())
	}
}

func assertAppUsageErr(t *testing.T, cat *i18n.Catalog, args []string, wantJSON bool, wantErrSub string) {
	t.Helper()
	h := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
	code := h.app.Run(context.Background(), args)
	if code != clikit.ExitUsage || h.factoryCalls != 0 {
		t.Fatalf("args=%v 期望 ExitUsage 且 0 触盘: code=%d calls=%d out=%q err=%q",
			args, code, h.factoryCalls, h.stdout.String(), h.stderr.String())
	}
	if wantJSON {
		if h.stderr.Len() != 0 {
			t.Fatalf("args=%v JSON 错误模式 stderr 应为空: %q", args, h.stderr.String())
		}
		var env clikit.ErrorEnvelope
		if err := jsonv2.Unmarshal(h.stdout.Bytes(), &env); err != nil || env.OK || env.ErrorCode != "usage_error" || !strings.Contains(env.Error, wantErrSub) {
			t.Fatalf("args=%v JSON usage_error 失配: err=%v env=%+v raw=%q", args, err, env, h.stdout.String())
		}
		return
	}
	if h.stdout.Len() != 0 || !strings.Contains(h.stderr.String(), wantErrSub) {
		t.Fatalf("args=%v 纯文本错误失配 (want %q): out=%q err=%q", args, wantErrSub, h.stdout.String(), h.stderr.String())
	}
}
