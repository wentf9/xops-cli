package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// TestCLI_RootDashTwoStagePreScanAndRouting 覆盖 ADR-022 v1.4 R-M15：
// 验证根级 `--` 禁用 `--` 后 `-h`/`-V` 快捷开关、按两段组合式 PreScan 合并 `--json`/`--lang` 并遵守 R-M9 回退。
func TestCLI_RootDashTwoStagePreScanAndRouting(t *testing.T) {
	defer goleak.VerifyNone(t)

	okCases := []struct {
		name     string
		args     []string
		wantJSON bool
		wantSub  string
	}{
		{"dash_empty_root_help", []string{"--"}, false, "xops-migrate [global flags]"},
		{"dash_empty_zh_root_help", []string{"--lang", "zh", "--"}, false, "xops-migrate [全局选项]"},
		{"dash_version_json", []string{"--", "version", "--json"}, true, `"version":"v2.6.0-test"`},
		{"json_dash_version_inherits", []string{"--json", "--", "version"}, true, `"version":"v2.6.0-test"`},
		{"json_dash_version_false", []string{"--json", "--", "version", "--json=false"}, false, "xops-migrate version v2.6.0-test"},
		{"lang_override_across_dash", []string{"--lang", "zh", "--", "version", "--lang", "en"}, false, "xops-migrate version v2.6.0-test"},
		{"dash_plan_help_zh", []string{"--", "plan", "-h", "--lang", "zh"}, false, "xops-migrate plan [选项]"},
	}
	for _, tc := range okCases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runMigrateTestCLI(t, tc.args)
			if code != exitOK {
				t.Fatalf("args=%v code=%d out=%q err=%q", tc.args, code, out, errOut)
			}
			isJSON := strings.HasPrefix(strings.TrimSpace(out), "{")
			if isJSON != tc.wantJSON || !strings.Contains(out, tc.wantSub) {
				t.Fatalf("args=%v isJSON=%v wantJSON=%v out=%q wantSub=%q", tc.args, isJSON, tc.wantJSON, out, tc.wantSub)
			}
		})
	}
}

// TestCLI_RootDashErrorIsolationAndR9Fallback 验证根级 `--` 后的字面命令拒收、三态 JSON 与 R-M9 非法语种回退。
func TestCLI_RootDashErrorIsolationAndR9Fallback(t *testing.T) {
	defer goleak.VerifyNone(t)

	errCases := []struct {
		name     string
		args     []string
		wantJSON bool
		wantSub  string
	}{
		{"dash_short_h_literal", []string{"--", "-h"}, false, "unknown command -h"},
		{"dash_long_help_literal", []string{"--", "--help"}, false, "unknown command --help"},
		{"dash_short_V_literal", []string{"--", "-V"}, false, "unknown command -V"},
		{"dash_long_version_literal", []string{"--", "--version"}, false, "unknown command --version"},
		{"dash_json_literal", []string{"--", "--json"}, false, "unknown command --json"},
		{"dash_lang_literal", []string{"--", "--lang", "fr"}, false, "unknown command --lang"},
		{"stage1_invalid_lang", []string{"--lang", "fr", "--", "version"}, false, "--lang"},
		{"stage2_invalid_lang_resets_default", []string{"--lang", "zh", "--", "plan", "--lang", "fr"}, false, "invalid value fr for flag --lang"},
		{"stage2_invalid_lang_json", []string{"--lang", "zh", "--", "plan", "--lang", "fr", "--json"}, true, "usage_error"},
		{"dash_plan_lang_zh_badflag", []string{"--", "plan", "--lang", "zh", "--badflag"}, false, "未知选项 --badflag"},
		{"dash_version_badflag_lang_zh", []string{"--", "version", "--badflag", "--lang", "zh"}, false, "未知选项 --badflag"},
		{"json_dash_plan_false_badflag", []string{"--json", "--", "plan", "--json=false", "--badflag"}, false, "--badflag"},
		{"json_dash_version_false_badflag", []string{"--json", "--", "version", "--json=false", "--badflag"}, false, "--badflag"},
		{"json_dash_plan_badflag_inherits", []string{"--json", "--", "plan", "--badflag"}, true, "usage_error"},
		{"json_dash_unknown_false", []string{"--json", "--", "unknown", "--json=false"}, false, "unknown command unknown"},
		{"dash_unknown_false", []string{"--", "unknown", "--json=false"}, false, "unknown command unknown"},
		{"dash_unknown_json", []string{"--", "unknown", "--json"}, true, "usage_error"},
		{"double_dash_playbook_keeps_json", []string{"--json", "--", "playbook", "--", "--json=false", "extra"}, true, "usage_error"},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runMigrateTestCLI(t, tc.args)
			assertUsageOutput(t, tc.args, code, out, errOut, tc.wantJSON, tc.wantSub)
		})
	}
}

// TestCLI_RootDashSubcommandLocaleAndDirectCalls 验证 plan/apply/playbook 在根级 `--` 后及直调路径下
// 正确应用 `flags.common.locale`（浅拷贝不污染原 cliRuntime）与 R-M9 早退语种隔离。
func TestCLI_RootDashSubcommandLocaleAndDirectCalls(t *testing.T) {
	defer goleak.VerifyNone(t)

	workDir := t.TempDir()
	wd := mustParseLocalDir(t, workDir)
	const cfgYAML = "schema_version: 2\nhosts:\n  h1:\n    address: 192.0.2.10\nidentities:\n  i1:\n    user: ops\n    auth_type: agent\nnodes:\n  n1:\n    host_ref: h1\n    identity_ref: i1\n"
	cfgPath := filepath.Join(workDir, "xops_config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("写测试配置失败: %v", err)
	}
	const pbYAML = "name: zh-pb\ntargets:\n  nodes: [n1]\nsteps:\n  - name: s1\n    shell: \"echo ok\"\n"
	pbPath := filepath.Join(workDir, "deploy.yaml")
	if err := os.WriteFile(pbPath, []byte(pbYAML), 0o600); err != nil {
		t.Fatalf("写测试 Playbook 失败: %v", err)
	}

	// 1. 根级 `--` 后 plan/apply/playbook 传入 `--lang zh` 须渲染中文输出。
	assertDashSubcmdChinese(t, wd, []string{"--", "plan", "--source", cfgPath, "--lang", "zh"}, "迁移计划已就绪", false)
	assertDashSubcmdChinese(t, wd, []string{"--", "apply", "--source", cfgPath, "--target-dir", filepath.Join(workDir, "v2"), "--yes", "--lang", "zh"}, "迁移已完成", false)
	assertDashSubcmdChinese(t, wd, []string{"--", "playbook", "-i", pbPath, "--lang", "zh"}, "Playbook 转换完成", true)

	// 2. 直调 rt.runPlan / rt.runApply / rt.runPlaybook / rt.runHelp 验证 withCommonLocale 浅拷贝与 failSubParseError。
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	assertDirectSubcmdLocale(t, cat, cfgPath, pbPath)
}

func assertDashSubcmdChinese(t *testing.T, wd pathalg.LocalDir, args []string, wantSub string, checkStderr bool) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := runCLI(context.Background(), args, cliDeps{
		Stdout: &stdout, Stderr: &stderr, WorkDir: wd, Env: newTestEnv(t, nil),
	})
	target := stdout.String()
	if checkStderr {
		target = stderr.String()
	}
	if code != exitOK || !strings.Contains(target, wantSub) {
		t.Fatalf("args=%v 期望中文输出含 %q: code=%d stdout=%q stderr=%q", args, wantSub, code, stdout.String(), stderr.String())
	}
}

func assertDirectSubcmdLocale(t *testing.T, cat *i18n.Catalog, cfgPath, pbPath string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	rt := &cliRuntime{
		deps:          cliDeps{Env: newTestEnv(t, nil)},
		stdin:         strings.NewReader(""),
		stdout:        &outBuf,
		stderr:        &errBuf,
		env:           newTestEnv(t, nil),
		catalog:       cat,
		defaultLocale: domi18n.LocaleEn,
		loc:           cat.For(domi18n.LocaleEn),
		jsonOut:       true,
	}

	// 直调 runPlan(--json=false --badflag --lang zh)：不继承 rt.jsonOut=true，输出中文纯文本错误且不污染 rt.loc。
	if code := rt.runPlan(context.Background(), []string{"--json=false", "--badflag", "--lang", "zh"}); code != exitUsage || outBuf.Len() != 0 || !strings.Contains(errBuf.String(), "未知选项 --badflag") {
		t.Fatalf("直调 runPlan 解析早退异常: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
	// 直调 runHelp(--lang zh --badflag) 与 R-M9 防污染 (--lang zh --lang fr)。
	outBuf.Reset()
	errBuf.Reset()
	if code := rt.runHelp([]string{"--json=false", "--lang", "zh", "--badflag"}); code != exitUsage || !strings.Contains(errBuf.String(), "未知选项 --badflag") {
		t.Fatalf("直调 runHelp 中文早退失败: code=%d err=%q", code, errBuf.String())
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := rt.runHelp([]string{"--json=false", "--lang", "zh", "--lang", "fr"}); code != exitUsage || !strings.Contains(errBuf.String(), "invalid value fr for flag --lang") {
		t.Fatalf("直调 runHelp 非法 --lang 应按 R-M9 回退英文: code=%d err=%q", code, errBuf.String())
	}
	// 直调 runPlan / runApply / runPlaybook 成功路径应用中文且不修改原 rt.loc。
	outBuf.Reset()
	errBuf.Reset()
	if code := rt.runPlan(context.Background(), []string{"--source", cfgPath, "--json=false", "--lang", "zh"}); code != exitOK || !strings.Contains(outBuf.String(), "迁移计划已就绪") {
		t.Fatalf("直调 runPlan 中文渲染失败: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := rt.runApply(context.Background(), []string{"--source", cfgPath, "--target-dir", t.TempDir(), "--yes", "--json=false", "--lang", "zh"}); code != exitOK || !strings.Contains(outBuf.String(), "迁移已完成") {
		t.Fatalf("直调 runApply 中文渲染失败: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := rt.runPlaybook(context.Background(), []string{"-i", pbPath, "--json=false", "--lang", "zh"}); code != exitOK || !strings.Contains(errBuf.String(), "Playbook 转换完成") {
		t.Fatalf("直调 runPlaybook 中文渲染失败: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
	if rt.loc.Locale() != domi18n.LocaleEn {
		t.Fatalf("withCommonLocale 严禁修改原 cliRuntime.loc，实际=%v", rt.loc.Locale())
	}
}

// TestFlags_EmptyInputSlotAndWhitespaceFailClosed 覆盖 ADR-022 v1.4 R-M16：
// 统一校验空白必填值返回 KeyMigrateCLIMissingFlagValue，且 playbook 显式 hasInputFlag 杜绝空位置参数被覆盖。
func TestFlags_EmptyInputSlotAndWhitespaceFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name string
		args []string
		want domi18n.MessageID
	}{
		{"pb_empty_pos_then_file", []string{"", "deploy.yaml"}, i18n.KeyCLIUnexpectedArg},
		{"pb_blank_pos_then_file", []string{"   ", "deploy.yaml"}, i18n.KeyCLIUnexpectedArg},
		{"pb_dash_empty_pos_then_file", []string{"--", "", "deploy.yaml"}, i18n.KeyCLIUnexpectedArg},
		{"pb_single_empty_pos", []string{""}, i18n.KeyMigrateCLIMissingInput},
		{"pb_single_blank_pos", []string{"   "}, i18n.KeyMigrateCLIMissingInput},
		{"pb_dash_empty_pos", []string{"--", ""}, i18n.KeyMigrateCLIMissingInput},
		{"pb_short_i_empty_next", []string{"-i", "", "deploy.yaml"}, i18n.KeyMigrateCLIMissingFlagValue},
		{"pb_short_i_blank_next", []string{"-i", "   ", "deploy.yaml"}, i18n.KeyMigrateCLIMissingFlagValue},
		{"pb_short_i_blank_attached", []string{"-i   ", "deploy.yaml"}, i18n.KeyMigrateCLIMissingFlagValue},
		{"pb_long_input_empty_next", []string{"--input", "", "deploy.yaml"}, i18n.KeyMigrateCLIMissingFlagValue},
		{"pb_long_input_empty_eq", []string{"--input=", "deploy.yaml"}, i18n.KeyMigrateCLIMissingFlagValue},
		{"pb_long_input_blank_eq", []string{"--input=   "}, i18n.KeyMigrateCLIMissingFlagValue},
		{"pb_flag_input_and_pos", []string{"-i", "a.yaml", "deploy.yaml"}, i18n.KeyCLIUnexpectedArg},
		{"pb_flag_input_and_dash_pos", []string{"-i", "a.yaml", "--", "deploy.yaml"}, i18n.KeyCLIUnexpectedArg},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parsePlaybookCmdFlags(tc.args)
			assertMigrateUsageErrID(t, tc.name, err, tc.want)
		})
	}

	// plan/apply 必填值标志同样拒绝分离空串/纯空白值。
	for _, tc := range []struct {
		name  string
		args  []string
		apply bool
	}{
		{"plan_source_empty_next", []string{"--source", ""}, false},
		{"plan_source_blank_next", []string{"--source", "   "}, false},
		{"apply_target_dir_blank_next", []string{"--target-dir", "   "}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseConfigCmdFlags(tc.args, tc.apply)
			assertMigrateUsageErrID(t, tc.name, err, i18n.KeyMigrateCLIMissingFlagValue)
		})
	}
}

// TestFlags_DeferredPositionalTrailingHelpAndPreScanInvalid 覆盖 ADR-022 v1.4 R-N8 与 R-M15(preScanInvalid)：
// 验证后置 `-h` 在多余位置参数之后仍短路帮助（同时保护 `-- -h` 拒绝），且 preScanInvalid 失败关闭记错。
func TestFlags_DeferredPositionalTrailingHelpAndPreScanInvalid(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name    string
		args    []string
		wantSub string
	}{
		{"version_extra_then_h", []string{"version", "extra", "-h"}, "xops-migrate version [--json]"},
		{"version_extra_lang_zh_h", []string{"version", "extra", "--lang", "zh", "-h"}, "输出 xops-migrate 版本"},
		{"plan_extra_then_h", []string{"plan", "extra", "-h"}, "xops-migrate plan [flags]"},
		{"apply_extra_then_h_zh", []string{"apply", "extra", "-h", "--lang", "zh"}, "xops-migrate apply [选项]"},
		{"playbook_two_pos_then_h", []string{"playbook", "a.yaml", "b.yaml", "-h"}, "xops-migrate playbook [flags]"},
		{"playbook_empty_pos_then_h", []string{"playbook", "", "-h"}, "xops-migrate playbook [flags]"},
		{"playbook_flag_and_pos_then_h_zh", []string{"playbook", "-i", "a.yaml", "b.yaml", "-h", "--lang", "zh"}, "xops-migrate playbook [选项]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runMigrateTestCLI(t, tc.args)
			if code != exitOK || !strings.Contains(out, tc.wantSub) {
				t.Fatalf("args=%v 期望短路帮助含 %q: code=%d out=%q err=%q", tc.args, tc.wantSub, code, out, errOut)
			}
		})
	}

	// `-- -h` 仍须拒绝而非短路帮助。
	if _, err := parseConfigCmdFlags([]string{"--", "-h"}, false); err == nil {
		t.Fatal("plan -- -h 应拒绝多余位置参数而非短路帮助")
	}
	if _, err := parseConfigCmdFlags([]string{"--", "-h"}, true); err == nil {
		t.Fatal("apply -- -h 应拒绝多余位置参数而非短路帮助")
	}

	// preScanInvalid 须在有错轨道记录 KeyCommonFieldInvalid 并与无错轨道严格值等价（R-M9/R-M10/R-M15）。
	res, err := scanSubPreFlags(preScanInvalid, []string{"--json", "--lang", "zh"})
	best := scanSubPreFlagsBestEffort(preScanInvalid, []string{"--json", "--lang", "zh"})
	if err == nil || res != best || res.jsonOut || res.jsonExplicit.IsSome() || res.locale.IsSome() {
		t.Fatalf("preScanInvalid 失败关闭异常: res=%+v best=%+v err=%v", res, best, err)
	}
	view, ok := domi18n.InspectNode(err)
	if !ok || view.Message.ID() != domi18n.KeyCommonFieldInvalid {
		t.Fatalf("preScanInvalid 期望 KeyCommonFieldInvalid，实际=%v", err)
	}
}
