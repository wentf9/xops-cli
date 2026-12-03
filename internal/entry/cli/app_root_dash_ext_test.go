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
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestApp_RootDashTwoStagePreScanAndLiteralDispatch(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	assertRootDashJSONAndTUIGuard(t, cat)
	assertRootDashDisablesShortcutFlags(t, cat)
	assertRootDashLocaleAndLastWins(t, cat)
	assertRootDashDoubleDashAndUnknown(t, cat)
}

func assertRootDashJSONAndTUIGuard(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	// 1. `xops -- tui --json` 必须经第二段 PreScan 捕获 JSON=true 并拦截报 KeyCLIInteractiveNoJSON，绝不可启动 TUI。
	tuiCalled := false
	hTUI := newFullAppHarness(t, func(cfg *cli.AppConfig) {
		cfg.Catalog = cat
		cfg.RunTUI = func(context.Context, cli.TUIStartRequest) error {
			tuiCalled = true
			return nil
		}
	}, nil)
	if code := hTUI.app.Run(context.Background(), []string{"--", "tui", "--json"}); code != clikit.ExitUsage || tuiCalled {
		t.Fatalf("xops -- tui --json 必须拒绝且不得启动 TUI: code=%d tuiCalled=%v out=%q err=%q",
			code, tuiCalled, hTUI.stdout.String(), hTUI.stderr.String())
	}
	var tuiEnv clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(hTUI.stdout.Bytes(), &tuiEnv); err != nil || tuiEnv.OK || tuiEnv.ErrorCode != "usage_error" {
		t.Fatalf("xops -- tui --json 期望 JSON usage_error: err=%v env=%+v raw=%q", err, tuiEnv, hTUI.stdout.String())
	}

	// 2. `xops -- version --json` 输出 JSON 版本；`xops --json -- version --json=false` 覆写为纯文本版本。
	verJSONOut := runHelpAndRequireOK(t, cat, []string{"--", "version", "--json"})
	var vv cli.VersionView
	if err := jsonv2.Unmarshal([]byte(verJSONOut), &vv); err != nil || vv.Version != "v2.3.3" {
		t.Fatalf("xops -- version --json 输出异常: err=%v view=%+v raw=%q", err, vv, verJSONOut)
	}
	verTextOut := runHelpAndRequireOK(t, cat, []string{"--json", "--", "version", "--json=false"})
	if !strings.Contains(verTextOut, "xops version v2.3.3") || strings.HasPrefix(strings.TrimSpace(verTextOut), "{") {
		t.Fatalf("xops --json -- version --json=false 期望纯文本版本: %q", verTextOut)
	}
}

func assertRootDashDisablesShortcutFlags(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	// 越过根级 `--` 后禁用 `-h`/`--help`/`-V`/`--version` 快捷开关，按字面子命令查表报纯文本 unknown command。
	for _, tc := range []struct {
		args    []string
		wantCmd string
	}{
		{[]string{"--", "-h"}, "-h"},
		{[]string{"--", "--help"}, "--help"},
		{[]string{"--", "-V"}, "-V"},
		{[]string{"--", "--version"}, "--version"},
		{[]string{"--", "--json"}, "--json"},
		{[]string{"--", "--lang", "fr"}, "--lang"},
	} {
		assertAppUsageErr(t, cat, tc.args, false, "unknown command "+tc.wantCmd)
	}

	// 字面 `help` 子命令及 `--lang zh --` 仍按正常契约运行。
	if out := runHelpAndRequireOK(t, cat, []string{"--", "help", "ssh"}); !strings.Contains(out, "xops ssh") {
		t.Fatalf("xops -- help ssh 失配: %q", out)
	}
	if out := runHelpAndRequireOK(t, cat, []string{"--lang", "zh", "--"}); !strings.Contains(out, "用法：") {
		t.Fatalf("xops --lang zh -- 期望中文根帮助: %q", out)
	}
}

func assertRootDashLocaleAndLastWins(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	// 1. 阶段 1 与阶段 2 非法 `--lang` 均失败关闭（阶段 2 按 R-M9 回退默认语种 en，不泄露前缀 zh）。
	assertAppUsageErr(t, cat, []string{"--lang", "fr", "--", "tui"}, false, "invalid --lang value")
	hR9 := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
	if code := hR9.app.Run(context.Background(), []string{"--lang", "zh", "--", "tui", "--lang", "fr", "--json"}); code != clikit.ExitUsage || hR9.factoryCalls != 0 {
		t.Fatalf("xops --lang zh -- tui --lang fr --json 期望 ExitUsage 且 0 触盘: code=%d calls=%d", code, hR9.factoryCalls)
	}
	var envR9 clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(hR9.stdout.Bytes(), &envR9); err != nil || envR9.OK || envR9.ErrorCode != "usage_error" ||
		!strings.Contains(envR9.Error, "invalid --lang value") || strings.Contains(envR9.Error, "非法") {
		t.Fatalf("R-M9/R-M15 第二段非法 --lang 必须回退默认英文且输出 JSON: err=%v env=%+v raw=%q", err, envR9, hR9.stdout.String())
	}

	// 2. 越过 `--` 后单级/多级命令的 `--lang zh` 完整生效（含解析早退与正常输出）。
	pbYAML := "version: 2\nid: pb-dash\nname: pb\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    name: s1\n    action:\n      kind: shell\n      command: echo ok\n"
	hPB := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, strings.NewReader(pbYAML))
	if code := hPB.app.Run(context.Background(), []string{"--", "playbook", "--lang", "zh", "validate", "--stdin"}); code != clikit.ExitOK || hPB.factoryCalls != 0 || !strings.Contains(hPB.stdout.String(), "Playbook 校验通过") {
		t.Fatalf("xops -- playbook --lang zh validate --stdin 失败: code=%d calls=%d out=%q err=%q",
			code, hPB.factoryCalls, hPB.stdout.String(), hPB.stderr.String())
	}
	assertAppUsageErr(t, cat, []string{"--", "version", "--badflag", "--lang", "zh"}, false, "未知选项 --badflag")
	assertAppUsageErr(t, cat, []string{"--", "ssh", "-hl", "--lang=zh"}, false, "-h 不能与其他短标志混写于 -hl")

	hHostsErr := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
	if code := hHostsErr.app.Run(context.Background(), []string{"--", "hosts", "--lang", "zh", "list", "--badflag"}); code != clikit.ExitUsage || hHostsErr.factoryCalls != 0 ||
		!strings.Contains(hHostsErr.stderr.String(), "选项") || strings.Contains(hHostsErr.stderr.String(), "unknown option") || strings.Contains(hHostsErr.stderr.String(), "requires a value") {
		t.Fatalf("xops -- hosts --lang zh list --badflag 应输出中文错误: code=%d calls=%d err=%q",
			code, hHostsErr.factoryCalls, hHostsErr.stderr.String())
	}

	// 3. 跨 `--` 末次覆盖：`--lang zh -- hosts --lang en list` 最终生效 en。
	hLastWins := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
	if code := hLastWins.app.Run(context.Background(), []string{"--lang", "zh", "--", "hosts", "--lang", "en", "list"}); code != clikit.ExitOK || hLastWins.lastInitOpts.Locale != domi18n.LocaleEn {
		t.Fatalf("xops --lang zh -- hosts --lang en list 期望末次覆盖 LocaleEn: code=%d loc=%s err=%q",
			code, hLastWins.lastInitOpts.Locale, hLastWins.stderr.String())
	}
}

func assertRootDashDoubleDashAndUnknown(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	// 1. 未知子命令与根 `--json` 组合严格遵循三态末次覆盖（R-N6）。
	assertAppUsageErr(t, cat, []string{"--", "unknown", "--json=false"}, false, "unknown command unknown")
	assertAppUsageErr(t, cat, []string{"--json", "--", "unknown", "--json=false"}, false, "unknown command unknown")

	// 2. 根 `--json -- ssh ...`：继承根 JSON、局部 `--json=false` 覆写、双重 `--` 隔离保 JSON。
	assertAppUsageErr(t, cat, []string{"--json", "--", "ssh", "node1", "--badflag"}, true, "unknown option --badflag")
	assertAppUsageErr(t, cat, []string{"--json", "--", "ssh", "node1", "--json=false", "--badflag"}, false, "unknown option --badflag")

	hDoubleDashInteractive := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
	if code := hDoubleDashInteractive.app.Run(context.Background(), []string{"--json", "--", "ssh", "--", "--json=false"}); code != clikit.ExitUsage || hDoubleDashInteractive.stderr.Len() != 0 {
		t.Fatalf("xops --json -- ssh -- --json=false 期望交互模式 JSON 拒绝: code=%d out=%q err=%q",
			code, hDoubleDashInteractive.stdout.String(), hDoubleDashInteractive.stderr.String())
	}
	var envDD clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(hDoubleDashInteractive.stdout.Bytes(), &envDD); err != nil || envDD.OK || envDD.ErrorCode != "usage_error" || !strings.Contains(envDD.Error, "interactive ssh") {
		t.Fatalf("xops --json -- ssh -- --json=false JSON 信封失配: err=%v env=%+v raw=%q", err, envDD, hDoubleDashInteractive.stdout.String())
	}

	hDoubleDash := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
	if code := hDoubleDash.app.Run(context.Background(), []string{"--json", "--", "ssh", "--", "--json=false", "id"}); code != clikit.ExitOK {
		t.Fatalf("xops --json -- ssh -- --json=false id 失败: code=%d out=%q err=%q",
			code, hDoubleDash.stdout.String(), hDoubleDash.stderr.String())
	}
	var outView clikit.ExecOutcomeView
	if err := jsonv2.Unmarshal(hDoubleDash.stdout.Bytes(), &outView); err != nil || !outView.OK || hDoubleDash.eng.lastSSHReq.TargetSpec != "--json=false" {
		t.Fatalf("双重 `--` 必须隔离内层 --json=false 并保持根 JSON 输出: err=%v view=%+v target=%q raw=%q",
			err, outView, hDoubleDash.eng.lastSSHReq.TargetSpec, hDoubleDash.stdout.String())
	}
}
