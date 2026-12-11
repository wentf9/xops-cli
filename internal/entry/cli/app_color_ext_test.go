package cli_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestApp_ColorFlagsAndPreScanFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	assertAppColorModePropagation(t, cat)
	assertAppInvalidColorFailClosed(t, cat)
}

func assertAppColorModePropagation(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	for _, tc := range []struct {
		name string
		args []string
		want termstyle.Mode
	}{
		{"default_unset", []string{"hosts", "list"}, termstyle.ModeUnset},
		{"root_always", []string{"--color=always", "hosts", "list"}, termstyle.ModeAlways},
		{"root_never", []string{"--color", "never", "hosts", "list"}, termstyle.ModeNever},
		{"root_auto", []string{"--color=auto", "hosts", "list"}, termstyle.ModeAuto},
		{"leaf_overrides_root", []string{"--color=always", "hosts", "list", "--color=never"}, termstyle.ModeNever},
		{"prefix_overrides_root", []string{"--color=never", "hosts", "--color=always", "list"}, termstyle.ModeAlways},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
			if code := h.app.Run(context.Background(), tc.args); code != clikit.ExitOK {
				t.Fatalf("%v 返回码=%d stderr=%q", tc.args, code, h.stderr.String())
			}
			if h.lastInitOpts.ColorMode != tc.want {
				t.Fatalf("%v InitOptions.ColorMode got=%v want=%v", tc.args, h.lastInitOpts.ColorMode, tc.want)
			}
		})
	}
}

func assertAppInvalidColorFailClosed(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	forcedTTY := termstyle.HostCaps{
		Env:    termstyle.EnvSnapshot{ForceColor: "1"},
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}

	hInvalid := newFullAppHarness(t, func(cfg *cli.AppConfig) {
		cfg.Catalog = cat
		cfg.HostColor = forcedTTY
	}, nil)
	if code := hInvalid.app.Run(context.Background(), []string{"--color=rainbow", "hosts", "list"}); code != clikit.ExitUsage || hInvalid.factoryCalls != 0 {
		t.Fatalf("--color=rainbow 期望 ExitUsage 且 0 触盘: code=%d calls=%d", code, hInvalid.factoryCalls)
	}
	if strings.Contains(hInvalid.stderr.String(), "\x1b[") || !strings.Contains(hInvalid.stderr.String(), "invalid --color value") {
		t.Fatalf("--color=rainbow 必须 fail-closed 零 ANSI: stderr=%q", hInvalid.stderr.String())
	}

	hZhInvalid := newFullAppHarness(t, func(cfg *cli.AppConfig) {
		cfg.Catalog = cat
		cfg.HostColor = forcedTTY
	}, nil)
	if code := hZhInvalid.app.Run(context.Background(), []string{"--lang=zh", "--color=rainbow", "hosts", "list"}); code != clikit.ExitUsage || hZhInvalid.factoryCalls != 0 {
		t.Fatalf("--lang=zh --color=rainbow 期望 ExitUsage: code=%d calls=%d", code, hZhInvalid.factoryCalls)
	}
	if strings.Contains(hZhInvalid.stderr.String(), "\x1b[") || !strings.Contains(hZhInvalid.stderr.String(), "--color") || strings.Contains(hZhInvalid.stderr.String(), "invalid --color value") {
		t.Fatalf("--lang=zh --color=rainbow 期望中文无色报错: stderr=%q", hZhInvalid.stderr.String())
	}

	hBadLangColor := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
	if code := hBadLangColor.app.Run(context.Background(), []string{"--lang=fr", "--color=always", "hosts", "list"}); code != clikit.ExitUsage || hBadLangColor.factoryCalls != 0 {
		t.Fatalf("--lang=fr --color=always 期望 ExitUsage: code=%d calls=%d", code, hBadLangColor.factoryCalls)
	}
	if !strings.Contains(hBadLangColor.stderr.String(), "\x1b[1;31mxops:\x1b[0m") || !strings.Contains(hBadLangColor.stderr.String(), "invalid --lang value") {
		t.Fatalf("--lang=fr --color=always 期望英文着色报错: stderr=%q", hBadLangColor.stderr.String())
	}
}

func TestApp_ColorTwoStageDashMergeAndRemoteIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	ttyCaps := termstyle.HostCaps{
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}

	hDashNever := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
	if code := hDashNever.app.Run(context.Background(), []string{"--color=always", "--", "hosts", "list", "--color=never"}); code != clikit.ExitOK ||
		hDashNever.lastInitOpts.ColorMode != termstyle.ModeNever {
		t.Fatalf("-- 二段覆盖 never 失配: code=%d mode=%v stderr=%q", code, hDashNever.lastInitOpts.ColorMode, hDashNever.stderr.String())
	}
	hDashAlways := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
	if code := hDashAlways.app.Run(context.Background(), []string{"--color=never", "--", "hosts", "list", "--color=always"}); code != clikit.ExitOK ||
		hDashAlways.lastInitOpts.ColorMode != termstyle.ModeAlways {
		t.Fatalf("-- 二段覆盖 always 失配: code=%d mode=%v stderr=%q", code, hDashAlways.lastInitOpts.ColorMode, hDashAlways.stderr.String())
	}

	hDashBad := newFullAppHarness(t, func(cfg *cli.AppConfig) {
		cfg.Catalog = cat
		cfg.HostColor = ttyCaps
	}, nil)
	if code := hDashBad.app.Run(context.Background(), []string{"--color=always", "--", "hosts", "list", "--color=rainbow"}); code != clikit.ExitUsage || hDashBad.factoryCalls != 0 {
		t.Fatalf("-- 后段非法 --color 期望 ExitUsage 且 0 触盘: code=%d calls=%d", code, hDashBad.factoryCalls)
	}
	if strings.Contains(hDashBad.stderr.String(), "\x1b[") {
		t.Fatalf("-- 后段非法 --color 必须 fail-closed 零 ANSI: %q", hDashBad.stderr.String())
	}

	hDashBadLang := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
	if code := hDashBadLang.app.Run(context.Background(), []string{"--color=always", "--", "hosts", "list", "--lang=fr"}); code != clikit.ExitUsage {
		t.Fatalf("-- 后段非法 --lang 期望 ExitUsage: code=%d", code)
	}
	if !strings.Contains(hDashBadLang.stderr.String(), "\x1b[1;31mxops:\x1b[0m") {
		t.Fatalf("-- 后段非法 --lang 应保留前段 --color=always 着色: %q", hDashBadLang.stderr.String())
	}

	hSSH := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
	if code := hSSH.app.Run(context.Background(), []string{"ssh", "web-01", "ls", "--color=always"}); code != clikit.ExitOK {
		t.Fatalf("ssh web-01 ls --color=always 失败: code=%d stderr=%q", code, hSSH.stderr.String())
	}
	if hSSH.lastInitOpts.ColorMode != termstyle.ModeUnset || !slices.Equal(hSSH.eng.lastSSHReq.CommandArgs, []string{"ls", "--color=always"}) {
		t.Fatalf("ssh 远端 --color=always 不得被本机劫持: mode=%v cmd=%v", hSSH.lastInitOpts.ColorMode, hSSH.eng.lastSSHReq.CommandArgs)
	}

	assertPostDashInvalidColorLocalePreservation(t, cat)
}

func assertPostDashInvalidColorLocalePreservation(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	forcedTTY := termstyle.HostCaps{
		Env:    termstyle.EnvSnapshot{ForceColor: "1"},
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}
	for _, tc := range []struct {
		name       string
		defLocale  domi18n.Locale
		args       []string
		wantSubstr string
		forbidSub  string
	}{
		{
			name:       "preserve_stage1_zh_on_stage2_invalid_color",
			defLocale:  domi18n.LocaleEn,
			args:       []string{"--lang=zh", "--", "hosts", "list", "--color=rainbow"},
			wantSubstr: "选项 --color 的取值 rainbow 非法",
			forbidSub:  "invalid --color value",
		},
		{
			name:       "preserve_stage2_en_on_stage2_invalid_color",
			defLocale:  domi18n.LocaleZh,
			args:       []string{"--lang=zh", "--", "hosts", "list", "--lang=en", "--color=rainbow"},
			wantSubstr: "invalid --color value rainbow",
			forbidSub:  "非法",
		},
		{
			name:       "fallback_default_en_on_stage2_invalid_color_and_lang",
			defLocale:  domi18n.LocaleEn,
			args:       []string{"--lang=zh", "--", "hosts", "list", "--color=rainbow", "--lang=fr"},
			wantSubstr: "invalid --color value rainbow",
			forbidSub:  "非法",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newFullAppHarness(t, func(cfg *cli.AppConfig) {
				cfg.Catalog = cat
				cfg.DefaultLocale = tc.defLocale
				cfg.HostColor = forcedTTY
			}, nil)
			if code := h.app.Run(context.Background(), tc.args); code != clikit.ExitUsage || h.factoryCalls != 0 {
				t.Fatalf("%v 期望 ExitUsage 且 0 触盘: code=%d calls=%d stderr=%q", tc.args, code, h.factoryCalls, h.stderr.String())
			}
			got := h.stderr.String()
			if strings.Contains(got, "\x1b[") || !strings.Contains(got, tc.wantSubstr) || strings.Contains(got, tc.forbidSub) {
				t.Fatalf("%v 报错语种/禁色不符合预期: got=%q wantSubstr=%q forbid=%q", tc.args, got, tc.wantSubstr, tc.forbidSub)
			}
		})
	}
}

func TestApp_UnknownCommandAndJSONColorIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	assertUnknownCommandColorAndJSON(t, cat)
	assertUnknownHelpAndHostColorEnv(t, cat)
}

func assertUnknownCommandColorAndJSON(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	hUnknownColor := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
	if code := hUnknownColor.app.Run(context.Background(), []string{"--color=always", "ls"}); code != clikit.ExitUsage || hUnknownColor.stdout.Len() != 0 {
		t.Fatalf("xops --color=always ls 期望 ExitUsage 且 stdout 空: code=%d out=%q", code, hUnknownColor.stdout.String())
	}
	if !strings.Contains(hUnknownColor.stderr.String(), "\x1b[1;31mxops:\x1b[0m") || !strings.Contains(hUnknownColor.stderr.String(), "\x1b[36m") {
		t.Fatalf("xops --color=always ls 应着色错误与建议: stderr=%q", hUnknownColor.stderr.String())
	}

	hUnknownJSON := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
	if code := hUnknownJSON.app.Run(context.Background(), []string{"--json", "--color=always", "ls"}); code != clikit.ExitUsage || hUnknownJSON.stderr.Len() != 0 {
		t.Fatalf("xops --json --color=always ls 期望 ExitUsage 且 stderr 空: code=%d stderr=%q", code, hUnknownJSON.stderr.String())
	}
	assertCleanUsageJSON(t, hUnknownJSON.stdout.String())
}

func assertUnknownHelpAndHostColorEnv(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	hHelpColor := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
	if code := hHelpColor.app.Run(context.Background(), []string{"--color=always", "help", "hsots"}); code != clikit.ExitUsage {
		t.Fatalf("help hsots 期望 ExitUsage: code=%d", code)
	}
	if !strings.Contains(hHelpColor.stderr.String(), "\x1b[1;31mxops:\x1b[0m") || !strings.Contains(hHelpColor.stderr.String(), "\x1b[36m") {
		t.Fatalf("xops --color=always help hsots 应着色错误与建议: stderr=%q", hHelpColor.stderr.String())
	}

	hHelpJSON := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.Catalog = cat }, nil)
	if code := hHelpJSON.app.Run(context.Background(), []string{"--json", "--color=always", "help", "hsots"}); code != clikit.ExitUsage || hHelpJSON.stderr.Len() != 0 {
		t.Fatalf("xops --json --color=always help hsots 期望 ExitUsage 且 stderr 空: code=%d stderr=%q", code, hHelpJSON.stderr.String())
	}
	assertCleanUsageJSON(t, hHelpJSON.stdout.String())

	ttyCaps := termstyle.HostCaps{
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}
	hAutoTTY := newFullAppHarness(t, func(cfg *cli.AppConfig) {
		cfg.Catalog = cat
		cfg.HostColor = ttyCaps
	}, nil)
	if code := hAutoTTY.app.Run(context.Background(), []string{"ls"}); code != clikit.ExitUsage || !strings.Contains(hAutoTTY.stderr.String(), "\x1b[1;31mxops:\x1b[0m") {
		t.Fatalf("Stderr TTY 自动模式应着色未知命令报错: code=%d stderr=%q", code, hAutoTTY.stderr.String())
	}

	noColorCaps := ttyCaps
	noColorCaps.Env.NoColor = "1"
	hNoColor := newFullAppHarness(t, func(cfg *cli.AppConfig) {
		cfg.Catalog = cat
		cfg.HostColor = noColorCaps
	}, nil)
	if code := hNoColor.app.Run(context.Background(), []string{"ls"}); code != clikit.ExitUsage || strings.Contains(hNoColor.stderr.String(), "\x1b[") {
		t.Fatalf("NO_COLOR=1 应抑制自动着色: code=%d stderr=%q", code, hNoColor.stderr.String())
	}
}

func assertCleanUsageJSON(t *testing.T, rawJSON string) {
	t.Helper()
	if strings.Contains(rawJSON, "\x1b[") {
		t.Fatalf("JSON 输出严禁含 ANSI 序列: %q", rawJSON)
	}
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal([]byte(rawJSON), &env); err != nil || env.OK || env.ErrorCode != "usage_error" {
		t.Fatalf("JSON ErrorEnvelope 解析异常: err=%v env=%+v raw=%q", err, env, rawJSON)
	}
}
