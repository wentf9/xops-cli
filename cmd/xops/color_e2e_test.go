package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func clearProcessColorEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"XOPS_COLOR",
		"NO_COLOR",
		"FORCE_COLOR",
		"CLICOLOR",
		"CLICOLOR_FORCE",
		"TERM",
		"COLORTERM",
		"WT_SESSION",
		"TERM_PROGRAM",
	} {
		t.Setenv(k, "")
	}
}

func assertNoANSI(t *testing.T, label, s string) {
	t.Helper()
	if strings.Contains(s, "\x1b[") {
		t.Fatalf("%s 严禁包含 ANSI 转义序列: %q", label, s)
	}
}

func TestRunProcess_ColorFlagsAndPreScanE2E(t *testing.T) {
	defer goleak.VerifyNone(t)
	setupUnwritableNoTouchHome(t)
	setProcessLocaleEnv(t, "en", "", "", "en_US.UTF-8")

	t.Run("always_unknown_cmd_and_hint", assertColorAlwaysUnknownAndHint)
	t.Run("never_overrides_force_color", assertColorNeverOverridesForce)
	t.Run("json_overrides_color_always", assertColorJSONOverridesAlways)
	t.Run("invalid_color_fail_closed_even_under_force_color", assertColorInvalidFailClosed)
	t.Run("last_wins_never_beats_prefix_always", assertColorLastWinsNever)
	t.Run("post_dash_merge_color_always", assertColorPostDashMergeAlways)
}

func assertColorAlwaysUnknownAndHint(t *testing.T) {
	clearProcessColorEnv(t)
	code, stdout, stderr := runCLIInProc("--color=always", "unknown-cmd")
	if code != clikit.ExitUsage || stdout != "" {
		t.Fatalf("--color=always unknown-cmd 期望 ExitUsage 且 stdout 为空: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	assertSubstrings(t, "--color=always unknown-cmd", stderr, "\x1b[1;31mxops:\x1b[0m", "unknown-cmd")

	codeSyn, outSyn, errSyn := runCLIInProc("--color=always", "ls")
	if codeSyn != clikit.ExitUsage || outSyn != "" {
		t.Fatalf("--color=always ls 期望 ExitUsage 且 stdout 为空: code=%d stdout=%q stderr=%q", codeSyn, outSyn, errSyn)
	}
	assertSubstrings(t, "--color=always ls", errSyn, "\x1b[1;31mxops:\x1b[0m", "\x1b[36m")

	codeFlag, outFlag, errFlag := runCLIInProc("--color=always", "hosts", "list", "--unknown-flag")
	if codeFlag != clikit.ExitUsage || outFlag != "" {
		t.Fatalf("--color=always hosts list --unknown-flag 期望 ExitUsage 且 stdout 为空: code=%d stdout=%q stderr=%q", codeFlag, outFlag, errFlag)
	}
	assertSubstrings(t, "--color=always hosts list --unknown-flag", errFlag, "\x1b[1;31mxops:\x1b[0m", "\x1b[36m")
}

func assertColorNeverOverridesForce(t *testing.T) {
	clearProcessColorEnv(t)
	t.Setenv("FORCE_COLOR", "1")
	code, stdout, stderr := runCLIInProc("--color=never", "unknown-cmd")
	if code != clikit.ExitUsage || stdout != "" {
		t.Fatalf("--color=never unknown-cmd 期望 ExitUsage 且 stdout 为空: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	assertNoANSI(t, "--color=never + FORCE_COLOR=1", stderr)
	assertSubstrings(t, "--color=never + FORCE_COLOR=1", stderr, "xops: ", "unknown-cmd")
}

func assertColorJSONOverridesAlways(t *testing.T) {
	clearProcessColorEnv(t)
	t.Setenv("FORCE_COLOR", "1")
	code, stdout, stderr := runCLIInProc("--json", "--color=always", "unknown-cmd")
	if code != clikit.ExitUsage || stderr != "" {
		t.Fatalf("--json --color=always unknown-cmd 期望 ExitUsage 且 stderr 为空: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	assertNoANSI(t, "--json --color=always stdout", stdout)
	assertNoANSI(t, "--json --color=always stderr", stderr)
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal([]byte(stdout), &env); err != nil {
		t.Fatalf("--json --color=always stdout 必须是合法 ErrorEnvelope: err=%v raw=%q", err, stdout)
	}
	if env.OK || env.ExitCode != clikit.ExitUsage || env.ErrorCode != "usage_error" {
		t.Fatalf("--json --color=always ErrorEnvelope 字段失配: %+v", env)
	}
}

func assertColorInvalidFailClosed(t *testing.T) {
	clearProcessColorEnv(t)
	t.Setenv("FORCE_COLOR", "1")
	code, stdout, stderr := runCLIInProc("--color=invalid", "version")
	if code != clikit.ExitUsage || stdout != "" {
		t.Fatalf("--color=invalid version 期望 ExitUsage 且 stdout 为空: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	assertNoANSI(t, "--color=invalid version", stderr)
	assertSubstrings(t, "--color=invalid version", stderr, "xops: ", "--color")
}

func assertColorLastWinsNever(t *testing.T) {
	clearProcessColorEnv(t)
	t.Setenv("FORCE_COLOR", "1")
	code, stdout, stderr := runCLIInProc("--color=always", "hosts", "list", "--color=never", "--unknown-flag")
	if code != clikit.ExitUsage || stdout != "" {
		t.Fatalf("last-wins --color=never 期望 ExitUsage 且 stdout 为空: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	assertNoANSI(t, "last-wins --color=never", stderr)
	assertSubstrings(t, "last-wins --color=never", stderr, "xops: ", "--unknown-flag")
}

func assertColorPostDashMergeAlways(t *testing.T) {
	clearProcessColorEnv(t)
	code, stdout, stderr := runCLIInProc("--", "unknown-cmd", "--color=always")
	if code != clikit.ExitUsage || stdout != "" {
		t.Fatalf("-- unknown-cmd --color=always 期望 ExitUsage 且 stdout 为空: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	assertSubstrings(t, "-- unknown-cmd --color=always", stderr, "\x1b[1;31mxops:\x1b[0m", "unknown-cmd")

	codeSyn, outSyn, errSyn := runCLIInProc("--", "ls", "--color=always")
	if codeSyn != clikit.ExitUsage || outSyn != "" {
		t.Fatalf("-- ls --color=always 期望 ExitUsage 且 stdout 为空: code=%d stdout=%q stderr=%q", codeSyn, outSyn, errSyn)
	}
	assertSubstrings(t, "-- ls --color=always", errSyn, "\x1b[1;31mxops:\x1b[0m", "\x1b[36m")
}

func TestRunProcess_ColorEnvPrecedenceE2E(t *testing.T) {
	defer goleak.VerifyNone(t)
	setupUnwritableNoTouchHome(t)
	setProcessLocaleEnv(t, "en", "", "", "en_US.UTF-8")

	cases := []struct {
		name        string
		env         map[string]string
		args        []string
		wantColored bool
	}{
		{
			name:        "P2_XOPS_COLOR_always_beats_P3_NO_COLOR",
			env:         map[string]string{"XOPS_COLOR": "always", "NO_COLOR": "1"},
			args:        []string{"unknown-cmd"},
			wantColored: true,
		},
		{
			name:        "P3_NO_COLOR_beats_P4_FORCE_COLOR",
			env:         map[string]string{"FORCE_COLOR": "1", "NO_COLOR": "1"},
			args:        []string{"unknown-cmd"},
			wantColored: false,
		},
		{
			name:        "P4_FORCE_COLOR_enables_on_non_tty",
			env:         map[string]string{"FORCE_COLOR": "1"},
			args:        []string{"unknown-cmd"},
			wantColored: true,
		},
		{
			name:        "P1_auto_beats_P2_XOPS_COLOR_always_on_non_tty",
			env:         map[string]string{"XOPS_COLOR": "always"},
			args:        []string{"--color=auto", "unknown-cmd"},
			wantColored: false,
		},
		{
			name:        "P3_TERM_dumb_beats_P4_FORCE_COLOR",
			env:         map[string]string{"FORCE_COLOR": "1", "TERM": "dumb"},
			args:        []string{"unknown-cmd"},
			wantColored: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearProcessColorEnv(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			code, stdout, stderr := runCLIInProc(tc.args...)
			if code != clikit.ExitUsage || stdout != "" {
				t.Fatalf("%s 期望 ExitUsage 且 stdout 为空: code=%d stdout=%q stderr=%q", tc.name, code, stdout, stderr)
			}
			if tc.wantColored {
				assertSubstrings(t, tc.name, stderr, "\x1b[1;31mxops:\x1b[0m", "unknown-cmd")
			} else {
				assertNoANSI(t, tc.name, stderr)
				assertSubstrings(t, tc.name, stderr, "xops: ", "unknown-cmd")
			}
		})
	}
}

func TestRunProcess_NewAppErrorFallbackColor(t *testing.T) {
	defer goleak.VerifyNone(t)
	setupUnwritableNoTouchHome(t)
	setProcessLocaleEnv(t, "en", "", "", "en_US.UTF-8")

	t.Run("disabled_plain_prefix", func(t *testing.T) {
		clearProcessColorEnv(t)
		var stderr bytes.Buffer
		code := runProcessWithContext(context.Background(), []string{"version"}, strings.NewReader(""), nil, &stderr)
		if code != 1 {
			t.Fatalf("nil stdout 期望返回码 1: got=%d stderr=%q", code, stderr.String())
		}
		assertNoANSI(t, "NewApp error disabled", stderr.String())
		if !strings.HasPrefix(stderr.String(), "xops: ") {
			t.Fatalf("NewApp 错误禁用着色时必须以纯文本 xops: 开头: %q", stderr.String())
		}
	})

	t.Run("force_color_styled_prefix", func(t *testing.T) {
		clearProcessColorEnv(t)
		t.Setenv("FORCE_COLOR", "1")
		var stderr bytes.Buffer
		code := runProcessWithContext(context.Background(), []string{"version"}, strings.NewReader(""), nil, &stderr)
		if code != 1 {
			t.Fatalf("nil stdout 期望返回码 1: got=%d stderr=%q", code, stderr.String())
		}
		if !strings.HasPrefix(stderr.String(), "\x1b[1;31mxops:\x1b[0m ") {
			t.Fatalf("NewApp 错误在 FORCE_COLOR=1 下应以粗红 xops: 开头: %q", stderr.String())
		}
	})
}

func TestLiveRememberNoticeHandlerStyled(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("i18n.LoadCatalog: %v", err)
	}
	var locPtr atomic.Pointer[i18n.Localizer]
	locPtr.Store(cat.For(domi18n.LocaleEn))
	msg := domi18n.NewMessage(
		domi18n.KeyUCEngineRememberSavedNotice,
		domi18n.BoundStr("node", "color-web"),
		domi18n.BoundStr("summary", "password"),
	)
	expectedBody := strings.TrimSpace(cat.For(domi18n.LocaleEn).Render(msg))

	var coloredStderr bytes.Buffer
	coloredFn := buildLiveRememberNoticeHandlerStyled(&coloredStderr, &locPtr, termstyle.NewStyler(termstyle.ProfileANSI16), false)
	if coloredFn == nil {
		t.Fatal("启用着色且未抑制时必须返回非 nil 回调")
	}
	coloredFn(msg)
	wantColored := "\x1b[34mxops:\x1b[0m " + expectedBody + "\n"
	if coloredStderr.String() != wantColored {
		t.Fatalf("启用着色输出失配:\n got=%q\nwant=%q", coloredStderr.String(), wantColored)
	}

	var plainStderr bytes.Buffer
	plainFn := buildLiveRememberNoticeHandlerStyled(&plainStderr, &locPtr, termstyle.Disabled(), false)
	if plainFn == nil {
		t.Fatal("禁用着色且未抑制时必须返回非 nil 回调")
	}
	plainFn(msg)
	wantPlain := "xops: " + expectedBody + "\n"
	if plainStderr.String() != wantPlain {
		t.Fatalf("禁用着色输出失配:\n got=%q\nwant=%q", plainStderr.String(), wantPlain)
	}
	assertNoANSI(t, "disabled remember notice", plainStderr.String())

	var suppressed bytes.Buffer
	if buildLiveRememberNoticeHandlerStyled(&suppressed, &locPtr, termstyle.NewStyler(termstyle.ProfileANSI16), true) != nil {
		t.Fatal("suppress=true 时必须返回 nil")
	}
	if buildLiveRememberNoticeHandlerStyled(nil, &locPtr, termstyle.NewStyler(termstyle.ProfileANSI16), false) != nil {
		t.Fatal("stderr=nil 时必须返回 nil")
	}
}

func TestWireRuntimeWithColor_RememberNotice(t *testing.T) {
	defer goleak.VerifyNone(t)
	clearProcessColorEnv(t)
	setupInitializedRootEnv(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("i18n.LoadCatalog: %v", err)
	}
	loc := cat.For(domi18n.LocaleEn)
	ctx := context.Background()
	msg := domi18n.NewMessage(
		domi18n.KeyUCEngineRememberSavedNotice,
		domi18n.BoundStr("node", "wired-web"),
		domi18n.BoundStr("summary", "password"),
	)
	ttyHost := termstyle.HostCaps{
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}

	var alwaysStderr bytes.Buffer
	rtAlways, err := wireRuntimeWith(ctx, cli.EngineInitOptions{ColorMode: termstyle.ModeAlways}, runtimeModeCLI, strings.NewReader(""), io.Discard, runtimeWireExtra{
		stderr: &alwaysStderr,
		loc:    loc,
	})
	if err != nil {
		t.Fatalf("wireRuntimeWith(ModeAlways): %v", err)
	}
	defer func() { _ = rtAlways.Close(ctx) }()
	rtAlways.engineCfg.Storage.OnRememberNotice(msg)
	if !strings.HasPrefix(alwaysStderr.String(), "\x1b[34mxops:\x1b[0m ") {
		t.Fatalf("ModeAlways 应输出蓝色 xops: 前缀: %q", alwaysStderr.String())
	}

	var neverStderr bytes.Buffer
	rtNever, err := wireRuntimeWith(ctx, cli.EngineInitOptions{ColorMode: termstyle.ModeNever}, runtimeModeCLI, strings.NewReader(""), io.Discard, runtimeWireExtra{
		stderr:    &neverStderr,
		loc:       loc,
		hostColor: ttyHost,
	})
	if err != nil {
		t.Fatalf("wireRuntimeWith(ModeNever): %v", err)
	}
	defer func() { _ = rtNever.Close(ctx) }()
	rtNever.engineCfg.Storage.OnRememberNotice(msg)
	assertNoANSI(t, "wireRuntimeWith(ModeNever)", neverStderr.String())
	if !strings.HasPrefix(neverStderr.String(), "xops: ") {
		t.Fatalf("ModeNever 应输出纯文本 xops: 前缀: %q", neverStderr.String())
	}

	for _, opts := range []cli.EngineInitOptions{
		{ColorMode: termstyle.ModeAlways, JSONOut: true},
		{ColorMode: termstyle.ModeAlways, Quiet: true},
	} {
		var buf bytes.Buffer
		rtSup, err := wireRuntimeWith(ctx, opts, runtimeModeCLI, strings.NewReader(""), io.Discard, runtimeWireExtra{stderr: &buf, loc: loc, hostColor: ttyHost})
		if err != nil {
			t.Fatalf("wireRuntimeWith(suppressed %+v): %v", opts, err)
		}
		if rtSup.engineCfg.Storage.OnRememberNotice != nil {
			_ = rtSup.Close(ctx)
			t.Fatalf("suppressed opts=%+v 期望 OnRememberNotice==nil", opts)
		}
		_ = rtSup.Close(ctx)
	}

	var mcpBuf bytes.Buffer
	rtMCP, err := wireRuntimeWith(ctx, cli.EngineInitOptions{ColorMode: termstyle.ModeAlways}, runtimeModeMCP, strings.NewReader(""), io.Discard, runtimeWireExtra{
		stderr:    &mcpBuf,
		loc:       loc,
		hostColor: ttyHost,
	})
	if err != nil {
		t.Fatalf("wireRuntimeWith(MCP): %v", err)
	}
	defer func() { _ = rtMCP.Close(ctx) }()
	if rtMCP.engineCfg.Storage.OnRememberNotice != nil {
		t.Fatal("MCP 模式必须保持 OnRememberNotice==nil")
	}
}
