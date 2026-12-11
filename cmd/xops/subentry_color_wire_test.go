package main

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type tuiColorCase struct {
	name        string
	args        []string
	host        termstyle.HostCaps
	wantMode    termstyle.Mode
	wantProfile termstyle.Profile
	wantAtLeast bool
}

func TestSubEntryColorWiring_TUIEndToEnd(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("i18n.LoadCatalog: %v", err)
	}
	ttyHost := termstyle.HostCaps{
		Env:    termstyle.EnvSnapshot{ColorTerm: "truecolor"},
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}
	noColorNonTTY := termstyle.HostCaps{
		Env: termstyle.EnvSnapshot{NoColor: "1"},
	}

	cases := []tuiColorCase{
		{
			name:        "tui_color_never_forces_profile_none",
			args:        []string{"tui", "--color=never"},
			host:        ttyHost,
			wantMode:    termstyle.ModeNever,
			wantProfile: termstyle.ProfileNone,
		},
		{
			name:        "tui_color_always_enables_on_non_tty_and_no_color",
			args:        []string{"tui", "--color=always"},
			host:        noColorNonTTY,
			wantMode:    termstyle.ModeAlways,
			wantProfile: termstyle.ProfileANSI16,
			wantAtLeast: true,
		},
		{
			name:        "tui_color_always_truecolor_env",
			args:        []string{"tui", "--color=always"},
			host:        termstyle.HostCaps{Env: termstyle.EnvSnapshot{ColorTerm: "truecolor"}},
			wantMode:    termstyle.ModeAlways,
			wantProfile: termstyle.ProfileTrueColor,
		},
		{
			name:        "tui_last_wins_never_beats_prefix_always",
			args:        []string{"--color=always", "tui", "--color=never"},
			host:        ttyHost,
			wantMode:    termstyle.ModeNever,
			wantProfile: termstyle.ProfileNone,
		},
		{
			name:        "tui_no_color_env_disables_on_tty",
			args:        []string{"tui"},
			host:        termstyle.HostCaps{Env: termstyle.EnvSnapshot{NoColor: "1"}, Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true}},
			wantMode:    termstyle.ModeUnset,
			wantProfile: termstyle.ProfileNone,
		},
		{
			name:        "tui_tty_auto_resolves_truecolor",
			args:        []string{"tui"},
			host:        ttyHost,
			wantMode:    termstyle.ModeUnset,
			wantProfile: termstyle.ProfileTrueColor,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertTUIColorCase(t, cat, tc)
		})
	}

	badMode := effectiveSubEntryColorMode(termstyle.Mode(99), termstyle.ModeAlways)
	badCfg := buildTUIRunConfig(nil, cli.TUIStartRequest{ColorMode: termstyle.Mode(99)}, cat, domi18n.LocaleEn, badMode, ttyHost)
	if badCfg.ColorProfile != algebraic.Some(termstyle.ProfileNone) {
		t.Fatalf("非法 ColorMode 必须失败关闭为 Some(ProfileNone)，实际=%v", badCfg.ColorProfile)
	}
}

func assertTUIColorCase(t *testing.T, cat *i18n.Catalog, tc tuiColorCase) {
	t.Helper()
	var captured cli.TUIStartRequest
	called := false
	var stdout, stderr bytes.Buffer
	app, appErr := cli.NewApp(cli.AppConfig{
		Catalog:       cat,
		DefaultLocale: domi18n.LocaleEn,
		HostColor:     tc.host,
		EngineFactory: func(context.Context, cli.EngineInitOptions) (cli.EngineHandle, error) {
			t.Fatal("tui 子入口不应调用主 CLI EngineFactory")
			return cli.EngineHandle{}, nil
		},
		Stdin:  strings.NewReader(""),
		Stdout: &stdout,
		Stderr: &stderr,
		RunTUI: func(_ context.Context, req cli.TUIStartRequest) error {
			called = true
			captured = req
			return nil
		},
	})
	if appErr != nil {
		t.Fatalf("cli.NewApp: %v", appErr)
	}
	if code := app.Run(context.Background(), tc.args); code != clikit.ExitOK || !called {
		t.Fatalf("app.Run(%v) code=%d called=%v stderr=%q", tc.args, code, called, stderr.String())
	}
	if captured.ColorMode != tc.wantMode || captured.InitOptions.ColorMode != tc.wantMode {
		t.Fatalf("TUIStartRequest ColorMode 失配: req=%v init=%v want=%v", captured.ColorMode, captured.InitOptions.ColorMode, tc.wantMode)
	}
	mode := effectiveSubEntryColorMode(captured.ColorMode, captured.InitOptions.ColorMode)
	cfg := buildTUIRunConfig(nil, captured, cat, domi18n.LocaleEn, mode, tc.host)
	gotProfile, ok := cfg.ColorProfile.Get()
	if !ok {
		t.Fatal("tui.Config.ColorProfile 必须显式为 Some")
	}
	if tc.wantAtLeast {
		if gotProfile < tc.wantProfile {
			t.Fatalf("tui.Config.ColorProfile = %v, want >= %v", gotProfile, tc.wantProfile)
		}
		return
	}
	if gotProfile != tc.wantProfile {
		t.Fatalf("tui.Config.ColorProfile = %v, want %v", gotProfile, tc.wantProfile)
	}
}

type sftpColorCase struct {
	name       string
	args       []string
	host       termstyle.HostCaps
	wantMode   termstyle.Mode
	wantOutOn  bool
	wantErrOn  bool
	wantIsDumb bool
}

func TestSubEntryColorWiring_SFTPShellEndToEnd(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("i18n.LoadCatalog: %v", err)
	}
	ttyBoth := termstyle.HostCaps{
		Env:    termstyle.EnvSnapshot{ForceColor: "1"},
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}
	noColorNonTTY := termstyle.HostCaps{
		Env: termstyle.EnvSnapshot{NoColor: "1"},
	}
	splitErrOnlyTTY := termstyle.HostCaps{
		Stdout: termstyle.StreamCaps{IsTTY: false, VTEnabled: false},
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}
	dumbTTY := termstyle.HostCaps{
		Env:    termstyle.EnvSnapshot{Term: "dumb"},
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}

	cases := []sftpColorCase{
		{
			name:      "sftp_color_never_disables_both_streams",
			args:      []string{"sftp", "web-01", "--color=never"},
			host:      ttyBoth,
			wantMode:  termstyle.ModeNever,
			wantOutOn: false,
			wantErrOn: false,
		},
		{
			name:      "sftp_color_always_enables_both_streams",
			args:      []string{"sftp", "web-01", "--color=always"},
			host:      noColorNonTTY,
			wantMode:  termstyle.ModeAlways,
			wantOutOn: true,
			wantErrOn: true,
		},
		{
			name:      "sftp_last_wins_always_beats_prefix_never",
			args:      []string{"--color=never", "sftp", "web-01", "--color=always"},
			host:      noColorNonTTY,
			wantMode:  termstyle.ModeAlways,
			wantOutOn: true,
			wantErrOn: true,
		},
		{
			name:      "sftp_independent_stdout_pipe_stderr_tty",
			args:      []string{"sftp", "web-01"},
			host:      splitErrOnlyTTY,
			wantMode:  termstyle.ModeUnset,
			wantOutOn: false,
			wantErrOn: true,
		},
		{
			name:       "sftp_term_dumb_disables_auto_and_sets_term_dumb",
			args:       []string{"sftp", "web-01"},
			host:       dumbTTY,
			wantMode:   termstyle.ModeUnset,
			wantOutOn:  false,
			wantErrOn:  false,
			wantIsDumb: true,
		},
		{
			name:       "sftp_term_dumb_with_color_always_keeps_term_dumb_true",
			args:       []string{"sftp", "web-01", "--color=always"},
			host:       dumbTTY,
			wantMode:   termstyle.ModeAlways,
			wantOutOn:  true,
			wantErrOn:  true,
			wantIsDumb: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertSFTPShellColorCase(t, cat, tc)
		})
	}
}

func assertSFTPShellColorCase(t *testing.T, cat *i18n.Catalog, tc sftpColorCase) {
	t.Helper()
	var captured cli.SFTPShellStartRequest
	called := false
	var stdout, stderr bytes.Buffer
	app, appErr := cli.NewApp(cli.AppConfig{
		Catalog:       cat,
		DefaultLocale: domi18n.LocaleEn,
		HostColor:     tc.host,
		EngineFactory: func(context.Context, cli.EngineInitOptions) (cli.EngineHandle, error) {
			t.Fatal("交互式 sftp 子入口不应调用主 CLI EngineFactory")
			return cli.EngineHandle{}, nil
		},
		Stdin:  strings.NewReader(""),
		Stdout: &stdout,
		Stderr: &stderr,
		RunSFTPShell: func(_ context.Context, req cli.SFTPShellStartRequest) error {
			called = true
			captured = req
			return nil
		},
	})
	if appErr != nil {
		t.Fatalf("cli.NewApp: %v", appErr)
	}
	if code := app.Run(context.Background(), tc.args); code != clikit.ExitOK || !called {
		t.Fatalf("app.Run(%v) code=%d called=%v stderr=%q", tc.args, code, called, stderr.String())
	}
	if captured.ColorMode != tc.wantMode || captured.InitOptions.ColorMode != tc.wantMode {
		t.Fatalf("SFTPShellStartRequest ColorMode 失配: req=%v init=%v want=%v", captured.ColorMode, captured.InitOptions.ColorMode, tc.wantMode)
	}
	mode := effectiveSubEntryColorMode(captured.ColorMode, captured.InitOptions.ColorMode)
	outSt, errSt, termDumb := resolveSFTPShellColor(mode, captured.InitOptions.JSONOut, tc.host)
	if outSt.Enabled() != tc.wantOutOn || errSt.Enabled() != tc.wantErrOn || termDumb != tc.wantIsDumb {
		t.Fatalf("resolveSFTPShellColor = (out=%v err=%v dumb=%v), want (%v %v %v)",
			outSt.Enabled(), errSt.Enabled(), termDumb, tc.wantOutOn, tc.wantErrOn, tc.wantIsDumb)
	}
}

func TestWireRuntimeWithColor_InteractionAndMCPIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	clearProcessColorEnv(t)
	setupInitializedRootEnv(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("i18n.LoadCatalog: %v", err)
	}
	loc := cat.For(domi18n.LocaleEn)
	ctx := context.Background()
	ttyHost := termstyle.HostCaps{
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}

	rtCLI, err := wireRuntimeWith(ctx, cli.EngineInitOptions{ColorMode: termstyle.ModeAlways}, runtimeModeCLI, strings.NewReader(""), io.Discard, runtimeWireExtra{
		stderr:    io.Discard,
		loc:       loc,
		hostColor: ttyHost,
	})
	if err != nil {
		t.Fatalf("wireRuntimeWith(CLI): %v", err)
	}
	defer func() { _ = rtCLI.Close(ctx) }()
	if rtCLI.interaction == nil || rtCLI.engineCfg.Runtime.Interaction == nil || rtCLI.engineCfg.Security.Approver == nil {
		t.Fatal("CLI 模式必须装配非 nil Interaction 与 Approver")
	}

	rtMCP, err := wireRuntimeWith(ctx, cli.EngineInitOptions{ColorMode: termstyle.ModeAlways}, runtimeModeMCP, strings.NewReader(""), io.Discard, runtimeWireExtra{
		stderr:    io.Discard,
		loc:       loc,
		hostColor: ttyHost,
	})
	if err != nil {
		t.Fatalf("wireRuntimeWith(MCP): %v", err)
	}
	defer func() { _ = rtMCP.Close(ctx) }()
	if rtMCP.interaction != nil || rtMCP.engineCfg.Runtime.Interaction != nil || rtMCP.engineCfg.Security.Approver != nil {
		t.Fatal("MCP 模式必须保持零 Interaction / Approver 物理隔离")
	}

	rtMux, err := wireRuntimeForMuxDaemon(ctx, cli.EngineInitOptions{ColorMode: termstyle.ModeAlways}, strings.NewReader(""), io.Discard, loc)
	if err != nil {
		t.Fatalf("wireRuntimeForMuxDaemon: %v", err)
	}
	defer func() { _ = rtMux.Close(ctx) }()
	if rtMux.engineCfg.Storage.OnRememberNotice != nil {
		t.Fatal("muxdaemon 必须保持 OnRememberNotice==nil")
	}
}
