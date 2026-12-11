package clikit_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestCommonFlags_ColorParseMergeAndHelp(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertCommonColorOccurrences(t)
	assertCommonColorMergeAndPrefix(t)
	assertResolveHelpCommonColor(t)
}

func assertCommonColorOccurrences(t *testing.T) {
	t.Helper()
	var cf clikit.CommonFlags
	for _, tc := range []struct {
		raw  string
		want termstyle.Mode
	}{
		{"always", termstyle.ModeAlways},
		{"never", termstyle.ModeNever},
		{" AUTO ", termstyle.ModeAuto},
	} {
		handled, err := clikit.ApplyCommonOccurrence(cliflag.Occurrence{ID: "color", Value: tc.raw}, &cf)
		if err != nil || !handled {
			t.Fatalf("ApplyCommonOccurrence(--color=%q) 失败: handled=%v err=%v", tc.raw, handled, err)
		}
		if got, ok := cf.Color.Get(); !ok || got != tc.want {
			t.Fatalf("ApplyCommonOccurrence(--color=%q) got=(%v,%v) want=%v", tc.raw, got, ok, tc.want)
		}
	}

	for _, bad := range []string{"", "rainbow", "yes"} {
		var dst clikit.CommonFlags
		handled, err := clikit.ApplyCommonOccurrence(cliflag.Occurrence{ID: "color", Value: bad}, &dst)
		if !handled || !errors.Is(err, clikit.ErrUsage) || !errors.Is(err, termstyle.ErrInvalidMode) || !domi18n.HasErrorID(err, i18n.KeyCLIInvalidFlagValue) {
			t.Fatalf("非法 --color=%q 应返回 ErrUsage+ErrInvalidMode+KeyCLIInvalidFlagValue: handled=%v err=%v", bad, handled, err)
		}
		if dst.Color.IsSome() {
			t.Fatalf("非法 --color=%q 不得写入 dst.Color: %+v", bad, dst.Color)
		}
	}
}

func assertCommonColorMergeAndPrefix(t *testing.T) {
	t.Helper()
	base := clikit.CommonFlags{Color: algebraic.Some(termstyle.ModeAlways)}
	kept := clikit.MergeCommonFlags(base, clikit.CommonFlags{})
	if kept.Color.OrElse(termstyle.ModeUnset) != termstyle.ModeAlways {
		t.Fatalf("空 overlay 应保留 base.Color=always: %+v", kept.Color)
	}
	overridden := clikit.MergeCommonFlags(base, clikit.CommonFlags{Color: algebraic.Some(termstyle.ModeNever)})
	if overridden.Color.OrElse(termstyle.ModeUnset) != termstyle.ModeNever {
		t.Fatalf("overlay.Color 应末次覆写为 never: %+v", overridden.Color)
	}
	if badIgnored := clikit.MergeCommonFlags(base, clikit.CommonFlags{Color: algebraic.Some(termstyle.Mode(99))}); badIgnored.Color.OrElse(termstyle.ModeUnset) != termstyle.ModeAlways {
		t.Fatalf("非法 overlay.Color 不得覆写 base.Color: %+v", badIgnored.Color)
	}

	okCF, rest, err := clikit.ParseGlobalPrefix([]string{"--color=always", "--color", "never", "hosts", "list"})
	if err != nil || okCF.Color.OrElse(termstyle.ModeUnset) != termstyle.ModeNever || len(rest) != 2 {
		t.Fatalf("ParseGlobalPrefix --color 末次覆写异常: cf=%+v rest=%v err=%v", okCF, rest, err)
	}
	badCF, _, err := clikit.ParseGlobalPrefix([]string{"--color=always", "--color=rainbow", "hosts"})
	if !errors.Is(err, clikit.ErrUsage) || badCF.Color.OrElse(termstyle.ModeUnset) != termstyle.ModeNever {
		t.Fatalf("ParseGlobalPrefix 非法 --color 应失败关闭锁定 ModeNever: cf=%+v err=%v", badCF, err)
	}
	polBadCF, _, err := clikit.ParseGlobalPrefix([]string{"--policy=bad", "--color=always", "hosts"})
	if !errors.Is(err, clikit.ErrUsage) || polBadCF.Color.OrElse(termstyle.ModeUnset) != termstyle.ModeAlways {
		t.Fatalf("ParseGlobalPrefix 其他标志报错应保留有效 --color=always: cf=%+v err=%v", polBadCF, err)
	}
}

func assertResolveHelpCommonColor(t *testing.T) {
	t.Helper()
	cf, err := clikit.ResolveHelpCommon(clispec.SSH(), []string{"-h", "--color=never"}, clikit.CommonFlags{})
	if err != nil || !cf.ShowHelp || cf.Color.OrElse(termstyle.ModeUnset) != termstyle.ModeNever {
		t.Fatalf("ResolveHelpCommon 应保留后置 --color=never: cf=%+v err=%v", cf, err)
	}
	if _, err := clikit.ResolveHelpCommon(clispec.SSH(), []string{"-h", "--color=rainbow"}, clikit.CommonFlags{}); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("ResolveHelpCommon 非法 --color 应报 ErrUsage: err=%v", err)
	}
}

func TestRuntime_ColorPolicyIndependentStreamsAndMethods(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertNilRuntimeColorFailClosed(t)
	assertIndependentStreamTTYAndHooks(t)
	assertEnvColorPriority(t)
	assertRuntimeColorPropagation(t)
	assertDirectSubcommandColor(t)
}

func assertNilRuntimeColorFailClosed(t *testing.T) {
	t.Helper()
	var nilRT *clikit.Runtime
	if nilRT.EffectiveColorMode() != termstyle.ModeUnset || !nilRT.ColorPolicy(false).JSONOut ||
		nilRT.StdoutStyle(false).Enabled() || nilRT.StderrStyle(false).Enabled() || nilRT.IsStdoutTTY() {
		t.Fatalf("nil Runtime 必须 fail-closed 禁色且非 TTY")
	}
}

func assertIndependentStreamTTYAndHooks(t *testing.T) {
	t.Helper()
	ttyCap := termstyle.StreamCaps{IsTTY: true, VTEnabled: true}

	rtOutTTY := &clikit.Runtime{HostColor: termstyle.HostCaps{Stdout: ttyCap}}
	if !rtOutTTY.StdoutStyle(false).Enabled() || rtOutTTY.StderrStyle(false).Enabled() || !rtOutTTY.IsStdoutTTY() {
		t.Fatalf("stdout TTY + stderr 管道裁决异常: out=%v err=%v isTTY=%v",
			rtOutTTY.StdoutStyle(false).Enabled(), rtOutTTY.StderrStyle(false).Enabled(), rtOutTTY.IsStdoutTTY())
	}

	rtErrTTY := &clikit.Runtime{
		HostColor: termstyle.HostCaps{Stderr: ttyCap},
		Hooks:     clikit.SubEntryHooks{StdoutIsTTY: func() bool { return true }},
	}
	if rtErrTTY.StdoutStyle(false).Enabled() || !rtErrTTY.StderrStyle(false).Enabled() || !rtErrTTY.IsStdoutTTY() {
		t.Fatalf("stdout 管道 + stderr TTY 裁决异常: out=%v err=%v isTTY=%v",
			rtErrTTY.StdoutStyle(false).Enabled(), rtErrTTY.StderrStyle(false).Enabled(), rtErrTTY.IsStdoutTTY())
	}
	rtHookFalse := &clikit.Runtime{
		HostColor: termstyle.HostCaps{Stdout: ttyCap},
		Hooks:     clikit.SubEntryHooks{StdoutIsTTY: func() bool { return false }},
	}
	if rtHookFalse.IsStdoutTTY() {
		t.Fatalf("Hooks.StdoutIsTTY 返回 false 时必须优先于 HostColor.Stdout.IsTTY=true")
	}
}

func assertEnvColorPriority(t *testing.T) {
	t.Helper()
	ttyCap := termstyle.StreamCaps{IsTTY: true, VTEnabled: true}
	rtNoColor := &clikit.Runtime{
		HostColor: termstyle.HostCaps{Env: termstyle.EnvSnapshot{NoColor: "1"}, Stdout: ttyCap, Stderr: ttyCap},
	}
	if rtNoColor.StdoutStyle(false).Enabled() || rtNoColor.StderrStyle(false).Enabled() {
		t.Fatalf("NO_COLOR=1 下自动模式双流必须禁色")
	}
	rtAlways := rtNoColor.WithCommon(clikit.CommonFlags{Color: algebraic.Some(termstyle.ModeAlways)})
	if !rtAlways.StdoutStyle(false).Enabled() || !rtAlways.StderrStyle(false).Enabled() {
		t.Fatalf("--color=always 应覆盖 NO_COLOR=1")
	}
	if rtAlways.StdoutStyle(true).Enabled() || rtAlways.StderrStyle(true).Enabled() {
		t.Fatalf("jsonOut=true 必须强制双流禁色（压过 --color=always 与 TTY）")
	}
	rtNever := &clikit.Runtime{
		HostColor: termstyle.HostCaps{Env: termstyle.EnvSnapshot{ForceColor: "1"}, Stdout: ttyCap, Stderr: ttyCap},
		Global:    clikit.CommonFlags{Color: algebraic.Some(termstyle.ModeNever)},
	}
	if rtNever.StdoutStyle(false).Enabled() || rtNever.StderrStyle(false).Enabled() {
		t.Fatalf("--color=never 必须压过 FORCE_COLOR=1 与 TTY")
	}
}

func assertRuntimeColorPropagation(t *testing.T) {
	t.Helper()
	base := &clikit.Runtime{Global: clikit.CommonFlags{Color: algebraic.Some(termstyle.ModeAlways)}}
	p1 := base.WithPrefix(clikit.CommonFlags{Color: algebraic.Some(termstyle.ModeNever)})
	if p1.EffectiveColorMode() != termstyle.ModeNever || p1.PreScannedColor.OrElse(termstyle.ModeUnset) != termstyle.ModeNever {
		t.Fatalf("WithPrefix 应更新未锁定的 PreScannedColor: %+v", p1.EffectiveColorMode())
	}
	locked := &clikit.Runtime{
		Global:          clikit.CommonFlags{Color: algebraic.Some(termstyle.ModeAlways)},
		PreScannedColor: algebraic.Some(termstyle.ModeAuto),
	}
	p2 := locked.WithPrefix(clikit.CommonFlags{Color: algebraic.Some(termstyle.ModeNever)})
	if p2.EffectiveColorMode() != termstyle.ModeAuto {
		t.Fatalf("WithPrefix 不得覆盖已锁定的 PreScannedColor: got=%v", p2.EffectiveColorMode())
	}
	if c1 := p2.WithCommon(clikit.CommonFlags{Color: algebraic.Some(termstyle.ModeAlways)}); c1.EffectiveColorMode() != termstyle.ModeAlways {
		t.Fatalf("WithCommon 应更新 PreScannedColor=always: got=%v", c1.EffectiveColorMode())
	}
	if opts := p2.EffectiveInitOptionsFromCommon(clikit.CommonFlags{Color: algebraic.Some(termstyle.ModeNever)}); opts.ColorMode != termstyle.ModeNever {
		t.Fatalf("EffectiveInitOptionsFromCommon 局部覆盖失配: got=%v", opts.ColorMode)
	}
	if opts := p2.EffectiveInitOptionsFromCommon(clikit.CommonFlags{}); opts.ColorMode != termstyle.ModeAuto {
		t.Fatalf("EffectiveInitOptionsFromCommon 继承 EffectiveColorMode 失配: got=%v", opts.ColorMode)
	}
	invalidCF := clikit.CommonFlags{Color: algebraic.Some(termstyle.Mode(99))}
	if base.WithPrefix(invalidCF).EffectiveColorMode() != termstyle.ModeAlways ||
		p2.WithCommon(invalidCF).EffectiveColorMode() != termstyle.ModeAuto ||
		p2.EffectiveInitOptionsFromCommon(invalidCF).ColorMode != termstyle.ModeAuto {
		t.Fatalf("非法 Mode(99) 不得覆盖有效色彩模式")
	}
}

func assertDirectSubcommandColor(t *testing.T) {
	t.Helper()
	base := &clikit.Runtime{Global: clikit.CommonFlags{Color: algebraic.Some(termstyle.ModeAlways)}}
	if m := base.EffectiveColorForSpec(clispec.SSH(), []string{"web", "--color=never", "ls", "--color=always"}); m != termstyle.ModeNever {
		t.Fatalf("EffectiveColorForSpec 应取本机 --color=never 且忽略远端: got=%v", m)
	}
	var outBuf, errBuf bytes.Buffer
	directRT := &clikit.Runtime{
		Stdout:    &outBuf,
		Stderr:    &errBuf,
		HostColor: termstyle.HostCaps{Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true}},
	}
	disp := directRT.PrepareSubcommand("hosts", []string{"--color=never", "list", "--color=always"}, nil)
	if disp.Handled || disp.RT.EffectiveColorMode() != termstyle.ModeAlways {
		t.Fatalf("PrepareSubcommand 直调应捕获末次 --color=always: handled=%v mode=%v", disp.Handled, disp.RT.EffectiveColorMode())
	}
	badDisp := directRT.PrepareSubcommand("hosts", []string{"--color=rainbow", "list"}, nil)
	if !badDisp.Handled || badDisp.ExitCode != clikit.ExitUsage || strings.Contains(errBuf.String(), "\x1b[") {
		t.Fatalf("PrepareSubcommand 非法 --color 必须 fail-closed 禁色: disp=%+v stderr=%q", badDisp, errBuf.String())
	}
}

func TestRuntime_WriteErrWriteWarnAndFailHints(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertWriteErrAndWarnColorModes(t)
	assertWriteWarnSanitizesMultiLine(t)
	assertFailUnknownHintsColorModes(t)
	assertFailNilAndJSONStderrIsolation(t)
}

func assertWriteErrAndWarnColorModes(t *testing.T) {
	t.Helper()
	var plainErr bytes.Buffer
	plainRT := &clikit.Runtime{Stderr: &plainErr}
	plainRT.WriteErr("  boom  ")
	plainRT.WriteWarn("  careful  ")
	wantPlain := "xops: boom\nxops: careful\n"
	if plainErr.String() != wantPlain {
		t.Fatalf("禁用态 WriteErr/WriteWarn 输出漂移: got=%q want=%q", plainErr.String(), wantPlain)
	}

	var colErr bytes.Buffer
	colRT := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &bytes.Buffer{},
		Stderr:          &colErr,
		ShutdownTimeout: time.Second,
		PreScannedColor: algebraic.Some(termstyle.ModeAlways),
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{Session: noopRunner{}, LegacyConfigHintPath: "/srv/xops_config.yaml"}, nil
		},
	}
	colRT.WriteErr("boom")
	colRT.WriteWarn("careful")
	if !strings.Contains(colErr.String(), "\x1b[1;31mxops:\x1b[0m boom\n") {
		t.Fatalf("WriteErr 启用态缺少粗红前缀: %q", colErr.String())
	}
	if !strings.Contains(colErr.String(), "\x1b[33mxops: careful\x1b[0m\n") {
		t.Fatalf("WriteWarn 启用态缺少黄色整行渲染: %q", colErr.String())
	}
	colErr.Reset()
	code := colRT.WithEngine(context.Background(), clikit.EngineInitOptions{}, clikit.ExitGeneral, false, func(clikit.EngineClients) int {
		return clikit.ExitOK
	})
	if code != clikit.ExitOK || !strings.Contains(colErr.String(), "\x1b[33mxops: ") || !strings.Contains(colErr.String(), "/srv/xops_config.yaml") {
		t.Fatalf("WithEngine 旧版配置提示应经 WriteWarn 渲染黄色警告: code=%d stderr=%q", code, colErr.String())
	}

	colErr.Reset()
	colRT.PreScannedJSON = algebraic.Some(true)
	colRT.WriteErr("json-err")
	colRT.WriteWarn("json-warn")
	if strings.Contains(colErr.String(), "\x1b[") || colErr.String() != "xops: json-err\nxops: json-warn\n" {
		t.Fatalf("JSON 模式 WriteErr/WriteWarn 必须零 ANSI: %q", colErr.String())
	}
}

func assertFailUnknownHintsColorModes(t *testing.T) {
	t.Helper()
	unknownFlagErr := i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", "--bogus"))
	unknownSubErr := i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("group", "hosts"), i18n.BoundStr("sub", "lst"))

	var colored bytes.Buffer
	rtColor := (&clikit.Runtime{
		Stderr:          &colored,
		PreScannedColor: algebraic.Some(termstyle.ModeAlways),
	}).WithCommandPath("hosts list")
	rtColor.Fail(clikit.ExitUsage, false, unknownFlagErr)
	if !strings.Contains(colored.String(), "\x1b[1;31mxops:\x1b[0m") || !strings.Contains(colored.String(), "\x1b[36m") {
		t.Fatalf("未知选项报错与 --help 提示均应着色: %q", colored.String())
	}

	colored.Reset()
	rtColor.Fail(clikit.ExitUsage, false, unknownSubErr)
	if !strings.Contains(colored.String(), "\x1b[1;31mxops:\x1b[0m") || !strings.Contains(colored.String(), "\x1b[36m") {
		t.Fatalf("未知子命令报错与纠错建议均应着色: %q", colored.String())
	}

	var plain bytes.Buffer
	rtPlain := (&clikit.Runtime{Stderr: &plain}).WithCommandPath("hosts list")
	rtPlain.Fail(clikit.ExitUsage, false, unknownFlagErr)
	rtPlain.Fail(clikit.ExitUsage, false, unknownSubErr)
	if strings.Contains(plain.String(), "\x1b[") {
		t.Fatalf("禁色态 Fail 提示不得含 ANSI: %q", plain.String())
	}
}

func assertWriteWarnSanitizesMultiLine(t *testing.T) {
	t.Helper()
	malicious := "  \x1b[0mwarn1\x1b]52;c;YQ==\x07\nline2\u202e  "

	var colBuf bytes.Buffer
	colRT := &clikit.Runtime{Stderr: &colBuf, PreScannedColor: algebraic.Some(termstyle.ModeAlways)}
	colRT.WriteWarn(malicious)
	wantCol := "\x1b[33mxops: warn1\x1b[0m\n\x1b[33mline2\x1b[0m\n"
	if colBuf.String() != wantCol {
		t.Fatalf("WriteWarn 启用态多行净化与逐行着色失配: got=%q want=%q", colBuf.String(), wantCol)
	}

	var plainBuf bytes.Buffer
	plainRT := &clikit.Runtime{Stderr: &plainBuf}
	plainRT.WriteWarn(malicious)
	wantPlain := "xops: warn1\nline2\n"
	if plainBuf.String() != wantPlain || strings.Contains(plainBuf.String(), "\x1b") || strings.ContainsRune(plainBuf.String(), '\u202e') {
		t.Fatalf("WriteWarn 禁用态多行净化失配: got=%q want=%q", plainBuf.String(), wantPlain)
	}
}

func assertFailNilAndJSONStderrIsolation(t *testing.T) {
	t.Helper()
	unknownSubErr := i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("group", "hosts"), i18n.BoundStr("sub", "lst"))

	var nilRT *clikit.Runtime
	if code := nilRT.FailWithTrace(clikit.ExitUsage, false, clikit.OperationTrace{}, unknownSubErr); code != clikit.ExitUsage {
		t.Fatalf("nil Runtime FailWithTrace got=%d want=%d", code, clikit.ExitUsage)
	}
	if code := (&clikit.Runtime{}).FailWithTrace(clikit.ExitUsage, false, clikit.OperationTrace{}, unknownSubErr); code != clikit.ExitUsage {
		t.Fatalf("nil Stderr FailWithTrace got=%d want=%d", code, clikit.ExitUsage)
	}

	var consistentErr bytes.Buffer
	rtTextOverride := &clikit.Runtime{
		Stderr:          &consistentErr,
		Global:          clikit.CommonFlags{JSON: true},
		PreScannedColor: algebraic.Some(termstyle.ModeAlways),
	}
	rtTextOverride.FailWithTrace(clikit.ExitUsage, false, clikit.OperationTrace{}, unknownSubErr)
	if !strings.Contains(consistentErr.String(), "\x1b[1;31mxops:\x1b[0m") || !strings.Contains(consistentErr.String(), "\x1b[36m") {
		t.Fatalf("jsonOut=false FailWithTrace 前缀与提示须一致着色: %q", consistentErr.String())
	}

	var closeErrBuf bytes.Buffer
	rtJSONCalls := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &bytes.Buffer{},
		Stderr:          &closeErrBuf,
		ShutdownTimeout: time.Second,
		PreScannedColor: algebraic.Some(termstyle.ModeAlways),
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{
				Session: noopRunner{},
				Close:   func(context.Context) error { return context.DeadlineExceeded },
			}, nil
		},
	}
	if code := rtJSONCalls.WithEngine(context.Background(), clikit.EngineInitOptions{}, clikit.ExitGeneral, true, func(clikit.EngineClients) int {
		return clikit.ExitOK
	}); code != clikit.ExitGeneral || strings.Contains(closeErrBuf.String(), "\x1b[") || !strings.Contains(closeErrBuf.String(), "xops: ") {
		t.Fatalf("WithEngine(jsonOut=true) 关闭失败必须零 ANSI: code=%d stderr=%q", code, closeErrBuf.String())
	}
	closeErrBuf.Reset()
	if code := rtJSONCalls.WriteResult(true, func() {}, nil); code != clikit.ExitGeneral || strings.Contains(closeErrBuf.String(), "\x1b[") || !strings.Contains(closeErrBuf.String(), "xops: ") {
		t.Fatalf("WriteResult(true) 编组失败必须零 ANSI: code=%d stderr=%q", code, closeErrBuf.String())
	}
}

func TestDiagnosticWriter_ColorDisabledAndWithDiagnosticSink(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx := context.Background()
	tid, err := security.ParseTraceID("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("ParseTraceID: %v", err)
	}
	ev, err := engine.NewDiagnosticEvent(engine.DiagnosticEventSpec{
		Level:     1,
		Scope:     "conn",
		TraceID:   algebraic.Some(tid),
		HostLabel: "bastion",
		Message:   "connecting to 10.0.0.1:22",
	})
	if err != nil {
		t.Fatalf("NewDiagnosticEvent: %v", err)
	}

	var plainBuf, colorBuf bytes.Buffer
	plainW, err := clikit.NewDiagnosticWriter(ctx, clikit.DiagnosticWriterConfig{Writer: &plainBuf, MaxLevel: 3, ShowTraceID: true})
	if err != nil {
		t.Fatalf("NewDiagnosticWriter(plain): %v", err)
	}
	plainW.Emit(ctx, ev)
	_ = plainW.Close()
	if wantPlain := "debug1: [bastion] [trace=0123456789abcdef0123456789abcdef] connecting to 10.0.0.1:22\n"; plainBuf.String() != wantPlain {
		t.Fatalf("禁色诊断行失配: got=%q want=%q", plainBuf.String(), wantPlain)
	}
	colorW, err := clikit.NewDiagnosticWriter(ctx, clikit.DiagnosticWriterConfig{
		Writer: &colorBuf, MaxLevel: 3, ShowTraceID: true, Style: termstyle.NewStyler(termstyle.ProfileANSI16),
	})
	if err != nil {
		t.Fatalf("NewDiagnosticWriter(color): %v", err)
	}
	colorW.Emit(ctx, ev)
	_ = colorW.Close()
	if wantColor := "\x1b[2mdebug1:\x1b[0m \x1b[36m[bastion]\x1b[0m \x1b[2m[trace=0123456789abcdef0123456789abcdef]\x1b[0m connecting to 10.0.0.1:22\n"; colorBuf.String() != wantColor {
		t.Fatalf("着色诊断行失配:\n got=%q\nwant=%q", colorBuf.String(), wantColor)
	}

	assertDiagnosticDroppedColored(t, ctx, ev)

	assertWithDiagnosticSinkColorAndJSON(t, ctx, ev)
}

func assertDiagnosticDroppedColored(t *testing.T, ctx context.Context, ev engine.DiagnosticEvent) {
	t.Helper()
	sw := &slowWriter{blockCh: make(chan struct{})}
	w, err := clikit.NewDiagnosticWriter(ctx, clikit.DiagnosticWriterConfig{
		Writer:       sw,
		MaxLevel:     1,
		Buffer:       1,
		Backpressure: algebraic.Some(algebraic.FromStdDuration(1 * time.Millisecond)),
		Style:        termstyle.NewStyler(termstyle.ProfileANSI16),
	})
	if err != nil {
		t.Fatalf("NewDiagnosticWriter(drop): %v", err)
	}
	for range 6 {
		w.Emit(ctx, ev)
	}
	close(sw.blockCh)
	_ = w.Close()
	out := sw.buf.String()
	if !strings.Contains(out, "\x1b[33mdebug: dropped ") || !strings.Contains(out, " diagnostic events\x1b[0m\n") {
		t.Fatalf("丢弃提示应以 RoleWarn 渲染: %q", out)
	}
}

func assertWithDiagnosticSinkColorAndJSON(t *testing.T, ctx context.Context, ev engine.DiagnosticEvent) {
	t.Helper()
	var diag clikit.DiagnosticFlags
	diag.AddVerbose()

	var textStderr, jsonStderr bytes.Buffer
	rt := &clikit.Runtime{Stderr: &textStderr, PreScannedColor: algebraic.Some(termstyle.ModeAlways)}
	rt.WithDiagnosticSink(ctx, diag, clikit.ExitGeneral, false, func(_ *clikit.Runtime, sink engine.DiagnosticSink) int {
		sink.Emit(ctx, ev)
		return clikit.ExitOK
	})
	if !strings.Contains(textStderr.String(), "\x1b[2mdebug1:\x1b[0m \x1b[36m[bastion]\x1b[0m") {
		t.Fatalf("WithDiagnosticSink 文本模式应启用着色: %q", textStderr.String())
	}

	rtJSON := &clikit.Runtime{Stderr: &jsonStderr, PreScannedColor: algebraic.Some(termstyle.ModeAlways)}
	rtJSON.WithDiagnosticSink(ctx, diag, clikit.ExitGeneral, true, func(_ *clikit.Runtime, sink engine.DiagnosticSink) int {
		sink.Emit(ctx, ev)
		return clikit.ExitOK
	})
	if strings.Contains(jsonStderr.String(), "\x1b[") || !strings.Contains(jsonStderr.String(), "debug1: [bastion]") {
		t.Fatalf("WithDiagnosticSink JSON 模式必须零 ANSI: %q", jsonStderr.String())
	}
}
