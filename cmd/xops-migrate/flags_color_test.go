package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func assertColorOption(t *testing.T, label string, got, want algebraic.Option[termstyle.Mode]) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: colorMode=%+v want=%+v", label, got, want)
	}
}

func assertInvalidColorErr(t *testing.T, label string, err error) {
	t.Helper()
	assertMigrateUsageErrID(t, label, err, i18n.KeyCLIInvalidFlagValue)
	if !errors.Is(err, termstyle.ErrInvalidMode) {
		t.Fatalf("%s: 期望包装 termstyle.ErrInvalidMode，实际=%v", label, err)
	}
}

type migrateColorPreScanCase struct {
	name       string
	args       []string
	wantMode   algebraic.Option[termstyle.Mode]
	wantErrID  domi18n.MessageID
	wantBadMod bool
}

func assertColorPreScanResult(t *testing.T, tc migrateColorPreScanCase) {
	t.Helper()
	res, err := scanPreFlags(tc.args)
	best := scanSubPreFlagsBestEffort(preScanGlobal, tc.args)
	if res != best {
		t.Fatalf("%s: scanPreFlags 与 scanSubPreFlagsBestEffort 结果漂移: res=%+v best=%+v", tc.name, res, best)
	}
	assertColorOption(t, tc.name, res.colorMode, tc.wantMode)
	if tc.wantErrID == "" {
		if err != nil {
			t.Fatalf("%s: 未预期错误: %v", tc.name, err)
		}
		return
	}
	assertMigrateUsageErrID(t, tc.name, err, tc.wantErrID)
	if tc.wantBadMod && !errors.Is(err, termstyle.ErrInvalidMode) {
		t.Fatalf("%s: 期望包装 termstyle.ErrInvalidMode，实际=%v", tc.name, err)
	}
}

func TestPreScan_ColorFlagAndLastWins(t *testing.T) {
	defer goleak.VerifyNone(t)

	noneMode := algebraic.None[termstyle.Mode]()
	someAuto := algebraic.Some(termstyle.ModeAuto)
	someAlways := algebraic.Some(termstyle.ModeAlways)
	someNever := algebraic.Some(termstyle.ModeNever)

	cases := []migrateColorPreScanCase{
		{"global_never_version", []string{"--color=never", "version"}, someNever, "", false},
		{"plan_always", []string{"plan", "--color=always"}, someAlways, "", false},
		{"global_auto_help", []string{"--color=auto", "help"}, someAuto, "", false},
		{"space_upper_auto_apply", []string{"--color", "AUTO", "apply"}, someAuto, "", false},
		{"last_wins_always_plan_never", []string{"--color=always", "plan", "--color=never"}, someNever, "", false},
		{"last_wins_never_apply_auto", []string{"--color=never", "apply", "--color=auto"}, someAuto, "", false},
		{"last_wins_always_version_never", []string{"--color=always", "version", "--color=never"}, someNever, "", false},
		{"last_wins_always_short_V_never", []string{"--color=always", "-V", "--color=never"}, someNever, "", false},
		{"last_wins_always_help_never", []string{"--color=always", "help", "--color=never"}, someNever, "", false},
		{"dash_stops_prescan", []string{"playbook", "--", "--color=always"}, noneMode, "", false},
		{"invalid_plan_fail_closed", []string{"--color=invalid", "plan"}, someNever, i18n.KeyCLIInvalidFlagValue, true},
		{"valid_then_invalid_fail_closed", []string{"--color=always", "plan", "--color=invalid"}, someNever, i18n.KeyCLIInvalidFlagValue, true},
		{"invalid_then_valid_fail_closed", []string{"--color=invalid", "plan", "--color=always"}, someNever, i18n.KeyCLIInvalidFlagValue, true},
		{"empty_eq_fail_closed", []string{"--color=", "plan"}, someNever, i18n.KeyCLIInvalidFlagValue, true},
		{"missing_value_fail_closed", []string{"plan", "--color"}, someNever, i18n.KeyCLIMissingLongValue, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertColorPreScanResult(t, tc)
		})
	}

	subRes, subErr := scanSubPreFlags(preScanConfig, []string{"--color=always", "--color=never"})
	subBest := scanSubPreFlagsBestEffort(preScanConfig, []string{"--color=always", "--color=never"})
	if subErr != nil || subRes != subBest {
		t.Fatalf("scanSubPreFlags(plan) 异常: res=%+v best=%+v err=%v", subRes, subBest, subErr)
	}
	assertColorOption(t, "sub_plan_last_wins", subRes.colorMode, someNever)

	invRes, invErr := scanSubPreFlags(preScanInvalid, []string{"--color=always"})
	if invErr == nil || invRes.colorMode.IsSome() {
		t.Fatalf("preScanInvalid 应失败关闭清空 colorMode: res=%+v err=%v", invRes, invErr)
	}
}

func TestFlags_ColorParsingAndLastWins(t *testing.T) {
	defer goleak.VerifyNone(t)

	someAuto := algebraic.Some(termstyle.ModeAuto)
	someAlways := algebraic.Some(termstyle.ModeAlways)
	someNever := algebraic.Some(termstyle.ModeNever)

	gfVer, cmdVer, restVer, err := parseGlobalArgs([]string{"--color=never", "version"})
	if err != nil || cmdVer != "version" || len(restVer) != 0 {
		t.Fatalf("parseGlobalArgs(--color=never version) 异常: cmd=%q rest=%v err=%v", cmdVer, restVer, err)
	}
	assertColorOption(t, "global_version", gfVer.common.colorMode, someNever)

	gfHelp, cmdHelp, restHelp, err := parseGlobalArgs([]string{"--color=auto", "help"})
	if err != nil || cmdHelp != "help" || len(restHelp) != 0 {
		t.Fatalf("parseGlobalArgs(--color=auto help) 异常: cmd=%q rest=%v err=%v", cmdHelp, restHelp, err)
	}
	assertColorOption(t, "global_help", gfHelp.common.colorMode, someAuto)

	gfLast, cmdLast, _, err := parseGlobalArgs([]string{"--color=always", "--color=never", "plan"})
	if err != nil || cmdLast != "plan" {
		t.Fatalf("parseGlobalArgs(last-wins) 异常: cmd=%q err=%v", cmdLast, err)
	}
	assertColorOption(t, "global_last_wins", gfLast.common.colorMode, someNever)

	vf, err := parseVersionFlags([]string{"--color=always", "--color=never"})
	if err != nil {
		t.Fatalf("parseVersionFlags 异常: %v", err)
	}
	assertColorOption(t, "version_last_wins", vf.common.colorMode, someNever)

	hf, err := parseHelpFlags([]string{"--color=auto", "plan"})
	if err != nil || len(hf.topics) != 1 || hf.topics[0] != "plan" {
		t.Fatalf("parseHelpFlags 异常: flags=%+v err=%v", hf, err)
	}
	assertColorOption(t, "help_auto", hf.common.colorMode, someAuto)

	planF, err := parseConfigCmdFlags([]string{"--color=always"}, false)
	if err != nil {
		t.Fatalf("parseConfigCmdFlags(plan) 异常: %v", err)
	}
	assertColorOption(t, "plan_always", planF.common.colorMode, someAlways)

	planLast, err := parseConfigCmdFlags([]string{"--color=always", "--color=never"}, false)
	if err != nil {
		t.Fatalf("parseConfigCmdFlags(plan last-wins) 异常: %v", err)
	}
	assertColorOption(t, "plan_last_wins", planLast.common.colorMode, someNever)

	applyF, err := parseConfigCmdFlags([]string{"--color=always"}, true)
	if err != nil {
		t.Fatalf("parseConfigCmdFlags(apply) 异常: %v", err)
	}
	assertColorOption(t, "apply_always", applyF.common.colorMode, someAlways)

	pbF, err := parsePlaybookCmdFlags([]string{"--color=always", "-i", "deploy.yaml", "--color=never"})
	if err != nil {
		t.Fatalf("parsePlaybookCmdFlags 异常: %v", err)
	}
	assertColorOption(t, "playbook_last_wins", pbF.common.colorMode, someNever)

	for _, bad := range []string{"--color=invalid", "--color="} {
		_, _, _, err = parseGlobalArgs([]string{bad, "plan"})
		assertInvalidColorErr(t, "global "+bad, err)
		_, err = parseVersionFlags([]string{bad})
		assertInvalidColorErr(t, "version "+bad, err)
		_, err = parseHelpFlags([]string{bad})
		assertInvalidColorErr(t, "help "+bad, err)
		_, err = parseConfigCmdFlags([]string{bad}, false)
		assertInvalidColorErr(t, "plan "+bad, err)
		_, err = parseConfigCmdFlags([]string{bad}, true)
		assertInvalidColorErr(t, "apply "+bad, err)
		_, err = parsePlaybookCmdFlags([]string{bad, "-i", "deploy.yaml"})
		assertInvalidColorErr(t, "playbook "+bad, err)
	}
}

func TestCLI_ColorFlagEndToEnd(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name    string
		args    []string
		wantSub string
	}{
		{"global_never_version", []string{"--color=never", "version"}, "xops-migrate version v2.6.0-test"},
		{"sub_always_version", []string{"version", "--color=always"}, "xops-migrate version v2.6.0-test"},
		{"global_auto_help", []string{"--color=auto", "help"}, "xops-migrate [global flags]"},
		{"sub_never_help_plan", []string{"help", "--color=never", "plan"}, "xops-migrate plan [flags]"},
		{"last_wins_plan_help", []string{"--color=always", "plan", "--color=never", "-h"}, "xops-migrate plan [flags]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runMigrateTestCLI(t, tc.args)
			if code != exitOK || !strings.Contains(out, tc.wantSub) {
				t.Fatalf("args=%v code=%d out=%q err=%q wantSub=%q", tc.args, code, out, errOut, tc.wantSub)
			}
		})
	}

	for _, tc := range []struct {
		name     string
		args     []string
		wantJSON bool
		wantSub  string
	}{
		{"invalid_global_plan", []string{"--color=invalid", "plan"}, false, "--color"},
		{"invalid_sub_plan", []string{"plan", "--color=invalid"}, false, "--color"},
		{"valid_then_invalid_plan", []string{"--color=always", "plan", "--color=invalid"}, false, "--color"},
		{"dash_sub_invalid_plan", []string{"--", "plan", "--color=invalid"}, false, "--color"},
		{"invalid_plan_json", []string{"--color=invalid", "plan", "--json"}, true, "usage_error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runMigrateTestCLI(t, tc.args)
			assertUsageOutput(t, tc.args, code, out, errOut, tc.wantJSON, tc.wantSub)
		})
	}

	assertMigrateColorSubcommandsOK(t)
}

func TestCLI_PostDashInvalidColorLocalePreservation(t *testing.T) {
	defer goleak.VerifyNone(t)

	const (
		zhInvalidColor = "选项 --color 的取值 invalid 非法"
		enInvalidColor = "invalid --color value invalid"
		zhMissingColor = "选项 --color 缺少参数值"
		enMissingColor = "option --color requires a value"
	)

	cases := []struct {
		name       string
		defaultEnv string
		args       []string
		wantSub    string
		forbidSub  string
	}{
		{
			name:       "pre_dash_zh_preserved_on_invalid_color",
			defaultEnv: "en",
			args:       []string{"--lang=zh", "--", "plan", "--color=invalid"},
			wantSub:    zhInvalidColor,
			forbidSub:  enInvalidColor,
		},
		{
			name:       "post_dash_zh_applied_on_invalid_color",
			defaultEnv: "en",
			args:       []string{"--", "plan", "--lang=zh", "--color=invalid"},
			wantSub:    zhInvalidColor,
			forbidSub:  enInvalidColor,
		},
		{
			name:       "post_dash_zh_after_invalid_color_applied",
			defaultEnv: "en",
			args:       []string{"--", "plan", "--color=invalid", "--lang=zh"},
			wantSub:    zhInvalidColor,
			forbidSub:  enInvalidColor,
		},
		{
			name:       "post_dash_invalid_lang_resets_to_default_en",
			defaultEnv: "en",
			args:       []string{"--lang=zh", "--", "plan", "--color=invalid", "--lang=fr"},
			wantSub:    enInvalidColor,
			forbidSub:  zhInvalidColor,
		},
		{
			name:       "post_dash_invalid_lang_resets_to_default_zh",
			defaultEnv: "zh",
			args:       []string{"--lang=en", "--", "plan", "--color=invalid", "--lang=fr"},
			wantSub:    zhInvalidColor,
			forbidSub:  enInvalidColor,
		},
		{
			name:       "post_dash_en_overrides_pre_dash_zh_on_invalid_color",
			defaultEnv: "en",
			args:       []string{"--lang=zh", "--", "plan", "--lang=en", "--color=invalid"},
			wantSub:    enInvalidColor,
			forbidSub:  zhInvalidColor,
		},
		{
			name:       "pre_dash_zh_preserved_on_missing_color_value",
			defaultEnv: "en",
			args:       []string{"--lang=zh", "--", "plan", "--color"},
			wantSub:    zhMissingColor,
			forbidSub:  enMissingColor,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var outBuf, errBuf bytes.Buffer
			code := runCLI(context.Background(), tc.args, cliDeps{
				Stdout:    &outBuf,
				Stderr:    &errBuf,
				Env:       newTestEnv(t, map[string]string{"XOPS_LANG": tc.defaultEnv}),
				ScopedFS:  failOnTouchFS{t: t},
				BuildInfo: testBuildInfo(),
			})
			assertUsageOutput(t, tc.args, code, outBuf.String(), errBuf.String(), false, tc.wantSub)
			if strings.Contains(errBuf.String(), tc.forbidSub) {
				t.Fatalf("args=%v 不应包含 %q，实际 stderr=%q", tc.args, tc.forbidSub, errBuf.String())
			}
		})
	}

	for _, tc := range []struct {
		name        string
		args        []string
		wantInvalid bool
	}{
		{"color_invalid_only", []string{"--color=invalid"}, false},
		{"color_and_lang_invalid", []string{"--color=invalid", "--lang=fr"}, true},
		{"lang_valid_and_color_invalid", []string{"--lang=zh", "--color=invalid"}, false},
	} {
		t.Run("prescan_"+tc.name, func(t *testing.T) {
			res, err := scanSubPreFlags(preScanConfig, tc.args)
			best := scanSubPreFlagsBestEffort(preScanConfig, tc.args)
			if err == nil || res != best || res.localeInvalid != tc.wantInvalid {
				t.Fatalf("%s: res=%+v best=%+v err=%v wantInvalid=%v", tc.name, res, best, err, tc.wantInvalid)
			}
		})
	}
}

func assertMigrateColorSubcommandsOK(t *testing.T) {
	t.Helper()
	workDir := t.TempDir()
	wd := mustParseLocalDir(t, workDir)
	const cfgYAML = "schema_version: 2\nhosts:\n  h1:\n    address: 192.0.2.10\nidentities:\n  i1:\n    user: ops\n    auth_type: agent\nnodes:\n  n1:\n    host_ref: h1\n    identity_ref: i1\n"
	cfgPath := filepath.Join(workDir, "xops_config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("写测试配置失败: %v", err)
	}
	const pbYAML = "name: color-pb\ntargets:\n  nodes: [n1]\nsteps:\n  - name: s1\n    shell: \"echo ok\"\n"
	pbPath := filepath.Join(workDir, "deploy.yaml")
	if err := os.WriteFile(pbPath, []byte(pbYAML), 0o600); err != nil {
		t.Fatalf("写测试 Playbook 失败: %v", err)
	}

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"plan_always", []string{"plan", "--color=always", "--source", cfgPath}},
		{"plan_last_wins_never", []string{"--color=always", "plan", "--color=never", "--source", cfgPath}},
		{"apply_never", []string{"apply", "--color=never", "--source", cfgPath, "--target-dir", filepath.Join(workDir, "v2"), "--yes"}},
		{"playbook_auto", []string{"playbook", "--color=auto", "-i", pbPath, "-o-"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var outBuf, errBuf bytes.Buffer
			code := runCLI(context.Background(), tc.args, cliDeps{
				Stdout: &outBuf, Stderr: &errBuf, WorkDir: wd, Env: newTestEnv(t, nil),
			})
			if code != exitOK {
				t.Fatalf("args=%v code=%d out=%q err=%q", tc.args, code, outBuf.String(), errBuf.String())
			}
		})
	}
}
