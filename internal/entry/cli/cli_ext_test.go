package cli_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type fakeSessionRunner struct {
	runFn   func(ctx context.Context, req engine.RunSSHRequest) (execution.ExecutionOutcome, error)
	closeFn func(ctx context.Context) error

	gotReq    engine.RunSSHRequest
	runCalls  int
	closed    bool
	closeSeq  *[]string
	closeName string
}

func (f *fakeSessionRunner) RunSSH(ctx context.Context, req engine.RunSSHRequest) (execution.ExecutionOutcome, error) {
	f.runCalls++
	f.gotReq = req
	if f.runFn != nil {
		return f.runFn(ctx, req)
	}
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}

func (f *fakeSessionRunner) Close(ctx context.Context) error {
	f.closed = true
	if f.closeSeq != nil && f.closeName != "" {
		*f.closeSeq = append(*f.closeSeq, f.closeName)
	}
	if f.closeFn != nil {
		return f.closeFn(ctx)
	}
	return nil
}

func mustNewApp(t *testing.T, info cli.BuildInfo, factory cli.EngineFactory, stdin io.Reader) (*cli.App, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	app, err := cli.NewApp(cli.AppConfig{
		BuildInfo:     info,
		EngineFactory: factory,
		Stdin:         stdin,
		Stdout:        &stdout,
		Stderr:        &stderr,
	})
	if err != nil {
		t.Fatalf("NewApp 失败: %v", err)
	}
	return app, &stdout, &stderr
}

func TestApp_ZeroValueAndConfigValidation(t *testing.T) {
	defer goleak.VerifyNone(t)

	var zeroApp cli.App
	if code := zeroApp.Run(context.Background(), []string{"version"}); code == 0 {
		t.Fatalf("未初始化零值 App 必须失败关闭返回非零退出码，实际=%d", code)
	}
	var out, errBuf bytes.Buffer
	dummyFactory := func(context.Context, cli.EngineInitOptions) (cli.EngineHandle, error) {
		return cli.EngineHandle{}, errors.New("unused")
	}
	if _, err := cli.NewApp(cli.AppConfig{Stdout: &out, Stderr: &errBuf}); !errors.Is(err, cli.ErrInvalidConfig) {
		t.Fatalf("缺少 EngineFactory 应返回 ErrInvalidConfig，实际=%v", err)
	}
	if _, err := cli.NewApp(cli.AppConfig{EngineFactory: dummyFactory, Stderr: &errBuf}); !errors.Is(err, cli.ErrInvalidConfig) {
		t.Fatalf("缺少 Stdout 应返回 ErrInvalidConfig，实际=%v", err)
	}
	if _, err := cli.NewApp(cli.AppConfig{EngineFactory: dummyFactory, Stdout: &out}); !errors.Is(err, cli.ErrInvalidConfig) {
		t.Fatalf("缺少 Stderr 应返回 ErrInvalidConfig，实际=%v", err)
	}
	negDur := algebraic.FromStdDuration(-1)
	if _, err := cli.NewApp(cli.AppConfig{
		EngineFactory:   dummyFactory,
		Stdout:          &out,
		Stderr:          &errBuf,
		ShutdownTimeout: algebraic.Some(negDur),
	}); !errors.Is(err, cli.ErrInvalidConfig) {
		t.Fatalf("负数 ShutdownTimeout 应返回 ErrInvalidConfig，实际=%v", err)
	}
}

func TestApp_VersionAndHelpNeverInitializeEngine(t *testing.T) {
	defer goleak.VerifyNone(t)

	factoryCalled := 0
	factory := func(context.Context, cli.EngineInitOptions) (cli.EngineHandle, error) {
		factoryCalled++
		return cli.EngineHandle{}, errors.New("engine factory must not be called")
	}
	info := cli.BuildInfo{
		Version:   "v2.5.0-test",
		Commit:    "abc1234",
		BuildTime: "2026-11-25T12:00:00Z",
		GoVersion: "go1.27.0",
		Platform:  "linux/amd64",
	}

	assertVersionOutput(t, info, factory)
	assertHelpInvocations(t, info, factory)
	assertUsageErrorInvocations(t, info, factory)

	if factoryCalled != 0 {
		t.Fatalf("version/help/非法参数场景绝不应触发 EngineFactory，实际调用=%d", factoryCalled)
	}
}

func assertVersionOutput(t *testing.T, info cli.BuildInfo, factory cli.EngineFactory) {
	t.Helper()
	app, stdout, stderr := mustNewApp(t, info, factory, nil)
	if code := app.Run(context.Background(), []string{"version"}); code != 0 {
		t.Fatalf("xops version 退出码应为 0，实际=%d stderr=%q", code, stderr.String())
	}
	got := stdout.String()
	for _, want := range []string{"v2.5.0-test", "abc1234", "2026-11-25T12:00:00Z", "go1.27.0 (linux/amd64)"} {
		if !strings.Contains(got, want) {
			t.Fatalf("xops version 输出缺少 %q，实际=%q", want, got)
		}
	}
	appZero, outZero, _ := mustNewApp(t, cli.BuildInfo{}, factory, nil)
	if code := appZero.Run(context.Background(), []string{"version"}); code != 0 {
		t.Fatalf("空 BuildInfo xops version 退出码应为 0，实际=%d", code)
	}
	if !strings.Contains(outZero.String(), "xops version dev\ncommit: unknown\nbuilt:  unknown\ngo:     unknown\n") {
		t.Fatalf("零值 BuildInfo 回退格式不符: %q", outZero.String())
	}
}

func assertHelpInvocations(t *testing.T, info cli.BuildInfo, factory cli.EngineFactory) {
	t.Helper()
	helpCases := [][]string{
		nil,
		{"--help"},
		{"help", "ssh"},
		{"help", "version"},
		{"version", "--help"},
		{"ssh", "-h"},
		{"ssh", "--help"},
	}
	for _, args := range helpCases {
		a, out, errB := mustNewApp(t, info, factory, nil)
		if code := a.Run(context.Background(), args); code != 0 {
			t.Fatalf("help 命令 %v 应返回 0，实际=%d stderr=%q", args, code, errB.String())
		}
		if out.Len() == 0 {
			t.Fatalf("help 命令 %v 输出不应为空", args)
		}
	}
}

func assertUsageErrorInvocations(t *testing.T, info cli.BuildInfo, factory cli.EngineFactory) {
	t.Helper()
	badCases := [][]string{
		{"unknown-cmd"},
		{"version", "extra"},
		{"ssh"},
		{"ssh", "-z", "host"},
		{"ssh", "--bogus", "host"},
		{"ssh", "-o", "UnknownKey=1", "host"},
	}
	for _, badArgs := range badCases {
		a, _, errB := mustNewApp(t, info, factory, nil)
		if code := a.Run(context.Background(), badArgs); code != 2 {
			t.Fatalf("非法用法 %v 应返回退出码 2，实际=%d", badArgs, code)
		}
		if errB.Len() == 0 {
			t.Fatalf("非法用法 %v 应向 stderr 输出诊断信息", badArgs)
		}
	}
}

func TestParseSSHArgs_AllOpenSSHFlagsAndSeparator(t *testing.T) {
	defer goleak.VerifyNone(t)

	parsed, err := cli.ParseSSHArgs([]string{
		"-p", "2222",
		"-l", "deploy",
		"-i", "/home/alice/my keys/id_ed25519",
		"-i/home/alice/.ssh/id_ecdsa",
		"-J", "bastion1:2201,jump@bastion2",
		"-o", "StrictHostKeyChecking=accept-new",
		"-oBatchMode=yes",
		"-o", "SendEnv LANG LC_ALL LC_TIME",
		"-o", "SendEnv -LC_TIME",
		"-tt",
		"--",
		"app.internal",
		"echo", "-n", "--raw-flag",
	})
	if err != nil {
		t.Fatalf("ParseSSHArgs 失败: %v", err)
	}
	assertParsedSSHBase(t, parsed)
	assertParsedSSHTier1Options(t, parsed.CLIOptions)
	if _, err := cli.ParseSSHArgs([]string{"-F", "/tmp/custom_ssh_config", "app.internal"}); !errors.Is(err, cli.ErrUsage) {
		t.Fatalf("已移除的 ssh -F 必须返回 ErrUsage，实际=%v", err)
	}
}

func assertParsedSSHBase(t *testing.T, parsed cli.SSHCommandArgs) {
	t.Helper()
	if parsed.TargetSpec != "app.internal" {
		t.Fatalf("TargetSpec=%q，期望 app.internal", parsed.TargetSpec)
	}
	if !slices.Equal(parsed.CommandArgs, []string{"echo", "-n", "--raw-flag"}) {
		t.Fatalf("CommandArgs=%v，远端命令参数未被完整透传", parsed.CommandArgs)
	}
	if parsed.RequestTTY != engine.RequestTTYForce {
		t.Fatalf("RequestTTY=%v，期望 RequestTTYForce", parsed.RequestTTY)
	}
}

func assertParsedSSHTier1Options(t *testing.T, layer option.OptionLayer) {
	t.Helper()
	if port, ok := layer.Port().Get(); !ok || port != 2222 {
		t.Fatalf("Port=(%d,%v)，期望 (2222,true)", port, ok)
	}
	if user, ok := layer.User().Get(); !ok || user.String() != "deploy" {
		t.Fatalf("User=(%q,%v)，期望 (deploy,true)", user, ok)
	}
	wantKeys := []string{"/home/alice/my keys/id_ed25519", "/home/alice/.ssh/id_ecdsa"}
	if gotKeys := layer.IdentityFiles().RawItems(); !slices.Equal(gotKeys, wantKeys) {
		t.Fatalf("IdentityFiles=%v，期望 %v", gotKeys, wantKeys)
	}
	if shkc, ok := layer.StrictHostKeyChecking().Get(); !ok || shkc != option.StrictHostKeyCheckingAcceptNew {
		t.Fatalf("StrictHostKeyChecking=(%v,%v)，期望 accept-new", shkc, ok)
	}
	if bm, ok := layer.BatchMode().Get(); !ok || !bm {
		t.Fatalf("BatchMode=(%v,%v)，期望 true", bm, ok)
	}
	jump, ok := layer.Proxy().(*option.ProxyJumpChain)
	if !ok || !jump.IsValid() || len(jump.Hops().Slice()) != 2 {
		t.Fatalf("ProxyJump 未正确解析: %#v", layer.Proxy())
	}
	filtered := layer.SendEnv().Filter(map[string]string{
		"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "LC_TIME": "en_US", "OTHER": "x",
	})
	if filtered["LANG"] != "C.UTF-8" || filtered["LC_ALL"] != "C.UTF-8" || filtered["LC_TIME"] != "" || filtered["OTHER"] != "" {
		t.Fatalf("SendEnv 折叠结果异常: %v", filtered)
	}
}

func TestParseSSHArgs_TTYModesAndErrors(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name    string
		args    []string
		wantTTY engine.RequestTTYMode
		wantErr bool
	}{
		{name: "default_unset", args: []string{"host"}, wantTTY: engine.RequestTTYUnset},
		{name: "single_t", args: []string{"-t", "host"}, wantTTY: engine.RequestTTYYes},
		{name: "double_t_separate", args: []string{"-t", "-t", "host"}, wantTTY: engine.RequestTTYForce},
		{name: "double_t_clustered", args: []string{"-tt", "host"}, wantTTY: engine.RequestTTYForce},
		{name: "disable_T", args: []string{"-T", "host"}, wantTTY: engine.RequestTTYNo},
		{name: "t_then_T", args: []string{"-t", "-T", "host"}, wantTTY: engine.RequestTTYNo},
		{name: "T_then_t", args: []string{"-T", "-t", "host"}, wantTTY: engine.RequestTTYYes},
		{name: "T_then_tt", args: []string{"-T", "-tt", "host"}, wantTTY: engine.RequestTTYForce},
		{name: "combined_tp", args: []string{"-tp", "2200", "host"}, wantTTY: engine.RequestTTYYes},
		{name: "attached_p", args: []string{"-p2200", "host"}, wantTTY: engine.RequestTTYUnset},
		{name: "missing_p_arg", args: []string{"-p"}, wantErr: true},
		{name: "invalid_port", args: []string{"-p", "70000", "host"}, wantErr: true},
		{name: "empty_F", args: []string{"-F", "   ", "host"}, wantErr: true},
		{name: "empty_target", args: []string{"--", "   "}, wantErr: true},
		{name: "bad_option", args: []string{"-o", "Port=notaport", "host"}, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := cli.ParseSSHArgs(tc.args)
			if tc.wantErr {
				if !errors.Is(err, cli.ErrUsage) {
					t.Fatalf("期望 ErrUsage，实际 err=%v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("未预期错误: %v", err)
			}
			if got.RequestTTY != tc.wantTTY {
				t.Fatalf("RequestTTY=%v，期望 %v", got.RequestTTY, tc.wantTTY)
			}
		})
	}
}

func TestParseSSHArgs_UTF8UnknownShortFlag(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, rawArgs := range [][]string{{"-中", "host"}, {"-t中", "host"}} {
		_, err := cli.ParseSSHArgs(rawArgs)
		if !errors.Is(err, cli.ErrUsage) || !strings.Contains(err.Error(), "-中") {
			t.Fatalf("UTF-8 未知短选项 %v 应返回包含 -中 的 ErrUsage，实际=%v", rawArgs, err)
		}
	}
}

type exitMappingCase struct {
	name           string
	outcome        execution.ExecutionOutcome
	runErr         error
	closeErr       error
	wantCode       int
	wantStderrPart string
}

func TestApp_SSHExitCodeMappingAndShutdown(t *testing.T) {
	defer goleak.VerifyNone(t)

	okZero, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	exit42, _ := execution.NewOutcomeCompleted(execution.NewExitCode(42), false)
	exit256, _ := execution.NewOutcomeCompleted(execution.NewExitCode(256), false)
	exit257, _ := execution.NewOutcomeCompleted(execution.NewExitCode(257), false)
	exitNeg1, _ := execution.NewOutcomeCompleted(execution.NewExitCode(-1), false)
	sigTerm, _ := execution.NewExitSignal("TERM", false, "terminated")
	outSigTerm, _ := execution.NewOutcomeCompleted(sigTerm, false)
	sigCustom, _ := execution.NewExitSignal("CUSTOMSIG", true, "")
	outSigCustom, _ := execution.NewOutcomeCompleted(sigCustom, false)
	outExitUnknown, _ := execution.NewOutcomeCompleted(execution.NewExitUnknown("missing exit-status"), false)
	outNotStarted, _ := execution.NewOutcomeNotStarted(execution.StartPhaseDial, "dial_failed", "connection refused")
	outUnknown, _ := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, "transport_lost", "broken pipe")

	cases := []exitMappingCase{
		{name: "completed_zero", outcome: okZero, wantCode: 0},
		{name: "completed_42", outcome: exit42, wantCode: 42},
		{name: "completed_256_never_wraps_zero", outcome: exit256, wantCode: 1},
		{name: "completed_257_masked_low_byte", outcome: exit257, wantCode: 1},
		{name: "completed_neg1_masked_255", outcome: exitNeg1, wantCode: 255},
		{name: "completed_zero_with_audit_error_failclosed", outcome: okZero, runErr: engine.ErrEngineHalted, wantCode: 255, wantStderrPart: "Halted"},
		{name: "completed_signal_term", outcome: outSigTerm, wantCode: 143, wantStderrPart: "signal TERM"},
		{name: "completed_signal_unknown_nonzero", outcome: outSigCustom, wantCode: 255, wantStderrPart: "CUSTOMSIG"},
		{name: "completed_exit_unknown", outcome: outExitUnknown, wantCode: 255, wantStderrPart: "missing exit-status"},
		{name: "not_started", outcome: outNotStarted, runErr: errors.New("dial tcp refused"), wantCode: 255, wantStderrPart: "dial tcp refused"},
		{name: "outcome_unknown", outcome: outUnknown, runErr: errors.New("eof"), wantCode: 255, wantStderrPart: "outcome unknown"},
		{name: "nil_outcome_error", outcome: nil, runErr: errors.New("boom"), wantCode: 255, wantStderrPart: "boom"},
		{name: "close_error_failclosed", outcome: okZero, closeErr: errors.New("audit flush failed"), wantCode: 1, wantStderrPart: "audit flush failed"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runExitMappingCase(t, tc)
		})
	}
}

func runExitMappingCase(t *testing.T, tc exitMappingCase) {
	t.Helper()
	var gotOpts cli.EngineInitOptions
	var closeCalled bool
	runner := &fakeSessionRunner{
		runFn: func(context.Context, engine.RunSSHRequest) (execution.ExecutionOutcome, error) {
			return tc.outcome, tc.runErr
		},
	}
	factory := func(_ context.Context, opts cli.EngineInitOptions) (cli.EngineHandle, error) {
		gotOpts = opts
		return cli.EngineHandle{
			Session: runner,
			Close: func(closeCtx context.Context) error {
				closeCalled = true
				if closeCtx.Err() != nil {
					t.Errorf("关闭上下文不应已取消: %v", closeCtx.Err())
				}
				return tc.closeErr
			},
		}, nil
	}
	app, _, stderr := mustNewApp(t, cli.BuildInfo{}, factory, strings.NewReader("in"))
	code := app.Run(context.Background(), []string{"ssh", "--policy", "strict_operator", "-p", "2202", "alice@127.0.0.1", "uptime"})
	if code != tc.wantCode {
		t.Fatalf("退出码=%d，期望=%d stderr=%q", code, tc.wantCode, stderr.String())
	}
	if !closeCalled {
		t.Fatalf("必须调用 EngineHandle.Close 完成资源关闭")
	}
	if gotOpts.PolicyProfile != engine.PolicyProfileStrictOperator {
		t.Fatalf("PolicyProfile=%v，期望 strict_operator", gotOpts.PolicyProfile)
	}
	if tc.wantStderrPart != "" && !strings.Contains(stderr.String(), tc.wantStderrPart) {
		t.Fatalf("stderr=%q 未包含 %q", stderr.String(), tc.wantStderrPart)
	}
}

func TestApp_LegacyConfigHintAndScanPreFlags(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	assertLegacyHintOnAppConfig(t, cat)
	assertLegacyHintOnEngineHandle(t, cat)
	assertPreFlagScan(t)
}

func assertLegacyHintOnAppConfig(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	legacyPath := "/home/ops/.xops/xops_config.yaml"
	var gotDoctorReq engine.InventoryDoctorRequest
	h := newFullAppHarness(t, func(cfg *cli.AppConfig) {
		cfg.LegacyConfigHintPath = legacyPath
		cfg.Catalog = cat
	}, nil)
	h.eng.invDoctorFn = func(_ context.Context, req engine.InventoryDoctorRequest) (engine.InventoryDoctorRep, error) {
		gotDoctorReq = req
		return engine.InventoryDoctorRep{Healthy: true}, nil
	}

	if code := h.app.Run(context.Background(), []string{"--lang", "en", "hosts", "list"}); code != 0 {
		t.Fatalf("hosts list (en) 失败: code=%d stderr=%q", code, h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), "legacy configuration detected at") || !strings.Contains(h.stderr.String(), legacyPath) {
		t.Fatalf("EN 旧配置提示缺失: %q", h.stderr.String())
	}
	h.stdout.Reset()
	h.stderr.Reset()
	if code := h.app.Run(context.Background(), []string{"--lang", "zh", "hosts", "list"}); code != 0 {
		t.Fatalf("hosts list (zh) 失败: code=%d stderr=%q", code, h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), "xops-migrate") || !strings.Contains(h.stderr.String(), "检测到旧版配置文件") {
		t.Fatalf("ZH 旧配置提示缺失: %q", h.stderr.String())
	}

	assertLegacyHintSuppressedPaths(t, h, legacyPath, &gotDoctorReq)
}

func assertLegacyHintSuppressedPaths(t *testing.T, h *appHarness, legacyPath string, gotDoctorReq *engine.InventoryDoctorRequest) {
	t.Helper()
	h.stdout.Reset()
	h.stderr.Reset()
	if code := h.app.Run(context.Background(), []string{"hosts", "list", "--json"}); code != 0 || h.stderr.Len() != 0 {
		t.Fatalf("--json 模式下不得输出旧配置提示: code=%d stderr=%q", code, h.stderr.String())
	}
	hNoInit := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.LegacyConfigHintPath = legacyPath }, nil)
	if code := hNoInit.app.Run(context.Background(), []string{"version"}); code != 0 || hNoInit.factoryCalls != 0 || hNoInit.stderr.Len() != 0 {
		t.Fatalf("version 不得触发引擎或旧配置提示: code=%d calls=%d err=%q", code, hNoInit.factoryCalls, hNoInit.stderr.String())
	}
	h.stdout.Reset()
	h.stderr.Reset()
	if code := h.app.Run(context.Background(), []string{"doctor", "--scope", "inventory"}); code != 0 {
		t.Fatalf("doctor 失败: code=%d stderr=%q", code, h.stderr.String())
	}
	if h.stderr.Len() != 0 || gotDoctorReq.LegacyConfigDetectedPath != legacyPath {
		t.Fatalf("doctor 提示抑制或路径透传异常: stderr=%q req=%+v", h.stderr.String(), *gotDoctorReq)
	}
}

func assertLegacyHintOnEngineHandle(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	eng := &fakeFullEngine{}
	appDyn, err := cli.NewApp(cli.AppConfig{
		Stdin:           strings.NewReader(""),
		Stdout:          &outBuf,
		Stderr:          &errBuf,
		Catalog:         cat,
		ShutdownTimeout: algebraic.Some(algebraic.FromStdDuration(time.Second)),
		EngineFactory: func(context.Context, cli.EngineInitOptions) (clikit.EngineHandle, error) {
			h := fullEngineHandle(eng)
			h.LegacyConfigHintPath = "/srv/legacy/xops_config.yaml"
			return h, nil
		},
	})
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	if code := appDyn.Run(context.Background(), []string{"hosts", "list"}); code != 0 || !strings.Contains(errBuf.String(), "/srv/legacy/xops_config.yaml") {
		t.Fatalf("EngineHandle.LegacyConfigHintPath 未生效: code=%d stderr=%q", code, errBuf.String())
	}
}

func assertPreFlagScan(t *testing.T) {
	t.Helper()
	cases := []struct {
		name     string
		args     []string
		wantLoc  domi18n.Locale
		hasLoc   bool
		wantJSON bool
	}{
		{
			name:     "mcp_value_flags_do_not_swallow_lang_json",
			args:     []string{"mcp", "serve", "--public-url", "https://a.test", "--token-file", "/tmp/tok", "--max-sessions", "16", "--lang", "zh", "--json"},
			wantLoc:  domi18n.LocaleZh,
			hasLoc:   true,
			wantJSON: true,
		},
		{
			name:     "playbook_privilege_value_flags",
			args:     []string{"playbook", "run", "--privilege", "su", "--privilege-prompt-pattern", "--lang", "--json", "--lang", "zh", "p.yaml"},
			wantLoc:  domi18n.LocaleZh,
			hasLoc:   true,
			wantJSON: true,
		},
		{
			name:     "exec_stops_at_remote_target_after_privilege",
			args:     []string{"exec", "--privilege", "sudo", "web-1", "mycmd", "--lang", "zh", "--json"},
			hasLoc:   false,
			wantJSON: false,
		},
	}
	for _, tc := range cases {
		res, err := clikit.ScanPreFlags(tc.args)
		if err != nil {
			t.Fatalf("%s ScanPreFlags 失败: %v", tc.name, err)
		}
		gotLoc, gotHas := res.Locale.Get()
		if gotHas != tc.hasLoc || (tc.hasLoc && gotLoc != tc.wantLoc) || res.JSON != tc.wantJSON {
			t.Fatalf("%s ScanPreFlags 失配: got=(%v,%v,json=%v) want=(%v,%v,json=%v)", tc.name, gotHas, gotLoc, res.JSON, tc.hasLoc, tc.wantLoc, tc.wantJSON)
		}
	}
}
