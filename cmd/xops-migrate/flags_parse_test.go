package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func testBuildInfo() *buildInfo {
	return &buildInfo{
		Version:   "v2.6.0-test",
		Commit:    "deadbeef",
		BuildTime: "2026-12-03T00:00:00Z",
		GoVersion: "go1.27.0",
		Platform:  "linux/amd64",
	}
}

func runMigrateTestCLI(t *testing.T, args []string) (code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	code = runCLI(context.Background(), args, cliDeps{
		Stdout:    &outBuf,
		Stderr:    &errBuf,
		Env:       newTestEnv(t, nil),
		ScopedFS:  failOnTouchFS{t: t},
		BuildInfo: testBuildInfo(),
	})
	return code, outBuf.String(), errBuf.String()
}

func assertMigrateUsageErrID(t *testing.T, label string, err error, wantID domi18n.MessageID) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: 期望返回错误，实际为 nil", label)
	}
	if !errors.Is(err, errCLIUsage) {
		t.Fatalf("%s: 期望包装 errCLIUsage，实际=%v", label, err)
	}
	view, ok := domi18n.InspectNode(err)
	if !ok {
		t.Fatalf("%s: 期望实现 LocalizableNode，实际=%T (%v)", label, err, err)
	}
	if got := view.Message.ID(); got != wantID {
		t.Fatalf("%s: MessageID=%q want=%q (err=%v)", label, got, wantID, err)
	}
}

// TestCLI_JSONFalseOverridesLeadingJSON 覆盖 ADR-022 R-M8 main.go 缺陷 ①（成功路径）：
// 验证后置 --json=false / --json=0 / --json=no 不会被前置 gFlags.jsonOut 错误覆写为 true。
func TestCLI_JSONFalseOverridesLeadingJSON(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"global_then_sub_false", []string{"--json", "version", "--json=false"}},
		{"global_then_sub_zero", []string{"--json", "version", "--json=0"}},
		{"global_then_sub_no", []string{"--json", "version", "--json=no"}},
		{"global_double_override", []string{"--json", "--json=false", "version"}},
		{"global_then_short_V_false", []string{"--json", "-V", "--json=false"}},
		{"sub_double_override", []string{"version", "--json", "--json=false"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runMigrateTestCLI(t, tc.args)
			if code != exitOK {
				t.Fatalf("args=%v code=%d out=%q err=%q", tc.args, code, out, errOut)
			}
			if !strings.Contains(out, "xops-migrate version v2.6.0-test") || strings.HasPrefix(strings.TrimSpace(out), "{") {
				t.Fatalf("args=%v 期望纯文本版本输出，实际 out=%q", tc.args, out)
			}
		})
	}
}

// TestCLI_JSONFalseOverridesLeadingJSONOnError 覆盖 ADR-022 R-M8 main.go 缺陷 ①（早退报错路径）：
// 前置 --json 被后置 --json=false 关闭时，错误须输出纯文本至 stderr 而非 JSON 至 stdout。
func TestCLI_JSONFalseOverridesLeadingJSONOnError(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"plan_json_false_before_badflag", []string{"--json", "plan", "--json=false", "--badflag"}},
		{"plan_badflag_before_json_false", []string{"--json", "plan", "--badflag", "--json=false"}},
		{"global_badflag_before_json_false", []string{"--json", "--badflag", "--json=false"}},
		{"short_V_badflag_before_json_false", []string{"--json", "-V", "--badflag", "--json=false"}},
		{"help_json_false_unknown_topic", []string{"--json", "help", "--json=false", "bogus"}},
		{"help_badflag_before_json_false", []string{"--json", "help", "--badflag", "--json=false"}},
		{"lang_err_before_json_false", []string{"--json", "--lang", "fr", "--json=false"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runMigrateTestCLI(t, tc.args)
			if code != exitUsage {
				t.Fatalf("args=%v code=%d want=%d out=%q err=%q", tc.args, code, exitUsage, out, errOut)
			}
			if out != "" || errOut == "" {
				t.Fatalf("args=%v 关闭 --json 后错误应输出纯文本至 stderr（stdout 须为空）: out=%q err=%q", tc.args, out, errOut)
			}
		})
	}
}

// TestCLI_ShortVersionValidatesRestArgs 覆盖 ADR-022 R-M8 main.go 缺陷 ②：
// 验证 -V / --version 保留后续切片并严格校验未知标志、`--`、`-h` 与 `--lang`/`--json`。
func TestCLI_ShortVersionValidatesRestArgs(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name     string
		args     []string
		wantCode int
		wantJSON bool
		wantSub  string
	}{
		{"short_V_badflag", []string{"-V", "--badflag"}, exitUsage, false, "--badflag"},
		{"long_version_badflag", []string{"--version", "--badflag"}, exitUsage, false, "--badflag"},
		{"short_V_badflag_json", []string{"-V", "--badflag", "--json"}, exitUsage, true, "usage_error"},
		{"short_V_dash_extra", []string{"-V", "--", "extra"}, exitUsage, false, "extra"},
		{"short_V_help_eq", []string{"-V", "--help=1"}, exitUsage, false, "--help"},
		{"short_V_short_cluster", []string{"-V", "-hi"}, exitUsage, false, "-hi"},
		{"short_V_dash_empty", []string{"-V", "--"}, exitOK, false, "xops-migrate version v2.6.0-test"},
		{"short_V_lang_zh", []string{"-V", "--lang", "zh"}, exitOK, false, "xops-migrate 版本 v2.6.0-test"},
		{"short_V_lang_override", []string{"--lang", "en", "-V", "--lang", "zh"}, exitOK, false, "xops-migrate 版本 v2.6.0-test"},
		{"short_V_help_zh", []string{"-V", "-h", "--lang", "zh"}, exitOK, false, "输出 xops-migrate 版本"},
		{"short_V_json_yes", []string{"-V", "--json=yes"}, exitOK, true, "v2.6.0-test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runMigrateTestCLI(t, tc.args)
			if code != tc.wantCode {
				t.Fatalf("args=%v code=%d want=%d out=%q err=%q", tc.args, code, tc.wantCode, out, errOut)
			}
			if tc.wantJSON {
				if !strings.Contains(out, tc.wantSub) || !strings.HasPrefix(strings.TrimSpace(out), "{") {
					t.Fatalf("args=%v 期望 JSON 输出含 %q: out=%q err=%q", tc.args, tc.wantSub, out, errOut)
				}
				return
			}
			combined := out + errOut
			if !strings.Contains(combined, tc.wantSub) {
				t.Fatalf("args=%v 期望文本输出含 %q: out=%q err=%q", tc.args, tc.wantSub, out, errOut)
			}
		})
	}
}

// TestCLI_RunHelpValidFlagParsingAndDirectCall 覆盖 ADR-022 R-M8 main.go 缺陷 ③（正向与直调）：
// 验证 runHelp（经 runCLI 及直调）完整解析 --lang / --json / -- 并尊重后置 --lang 末次覆盖。
func TestCLI_RunHelpValidFlagParsingAndDirectCall(t *testing.T) {
	defer goleak.VerifyNone(t)

	okCases := []struct {
		name    string
		args    []string
		wantSub string
	}{
		{"help_lang_only", []string{"help", "--lang", "zh"}, "xops-migrate [全局选项]"},
		{"help_lang_before_topic", []string{"help", "--lang", "zh", "apply"}, "xops-migrate apply [选项]"},
		{"help_trailing_lang_override", []string{"help", "--lang", "en", "apply", "--lang", "zh"}, "xops-migrate apply [选项]"},
		{"help_json_only", []string{"help", "--json"}, "xops-migrate [global flags]"},
		{"help_dash_topic", []string{"help", "--", "plan"}, "xops-migrate plan [flags]"},
		{"help_dash_empty", []string{"help", "--"}, "xops-migrate [global flags]"},
		{"help_topic_then_short_h", []string{"help", "playbook", "-h", "--lang", "zh"}, "xops-migrate playbook [选项]"},
		{"help_topic_help", []string{"help", "help", "--lang", "zh"}, "xops-migrate [全局选项]"},
		{"root_help_flag_with_topic_zh", []string{"--help", "plan", "--lang", "zh"}, "xops-migrate plan [选项]"},
		{"root_short_h_lang_override", []string{"--lang", "en", "-h", "--lang", "zh"}, "xops-migrate [全局选项]"},
	}
	for _, tc := range okCases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runMigrateTestCLI(t, tc.args)
			if code != exitOK || !strings.Contains(out, tc.wantSub) {
				t.Fatalf("args=%v code=%d out=%q err=%q wantSub=%q", tc.args, code, out, errOut, tc.wantSub)
			}
		})
	}

	// 直调 rt.runHelp 验证绕过 runCLI 时依然校验非法 --lang 与尊重后置 --lang 末次覆盖。
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	var outDirect, errDirect bytes.Buffer
	rtDirect := &cliRuntime{stdout: &outDirect, stderr: &errDirect, catalog: cat, loc: cat.For(domi18n.LocaleEn)}
	if code := rtDirect.runHelp([]string{"--lang", "en", "apply", "--lang", "zh"}); code != exitOK || !strings.Contains(outDirect.String(), "xops-migrate apply [选项]") {
		t.Fatalf("直调 runHelp 后置 --lang 末次覆盖失败: code=%d out=%q err=%q", code, outDirect.String(), errDirect.String())
	}
	outDirect.Reset()
	errDirect.Reset()
	if code := rtDirect.runHelp([]string{"apply", "--lang", "fr"}); code != exitUsage {
		t.Fatalf("直调 runHelp 非法 --lang 应返回 exitUsage: code=%d out=%q err=%q", code, outDirect.String(), errDirect.String())
	}
}

// TestCLI_RunHelpRejectsInvalidFlagsAndExtraTopics 覆盖 ADR-022 R-M8 main.go 缺陷 ③（负向边界）：
// 验证非法 --lang、多余主题参数、未知标志、--help=... 与 -h 混写均失败关闭返回 exitUsage。
func TestCLI_RunHelpRejectsInvalidFlagsAndExtraTopics(t *testing.T) {
	defer goleak.VerifyNone(t)

	errCases := []struct {
		name     string
		args     []string
		wantJSON bool
		wantSub  string
	}{
		{"invalid_lang", []string{"help", "plan", "--lang", "fr"}, false, "--lang"},
		{"missing_lang_val", []string{"help", "--lang"}, false, "--lang"},
		{"extra_topic", []string{"help", "plan", "extra"}, false, "plan extra"},
		{"extra_topic_after_dash", []string{"help", "plan", "--", "extra"}, false, "plan extra"},
		{"dash_prevents_flag_parse", []string{"help", "--", "--lang"}, false, "--lang"},
		{"unknown_flag", []string{"help", "--badflag"}, false, "--badflag"},
		{"help_eq_forbidden", []string{"help", "--help=1"}, false, "--help"},
		{"short_help_cluster", []string{"help", "-hi"}, false, "-hi"},
		{"unknown_topic_json", []string{"help", "--json", "bogus"}, true, "usage_error"},
		{"root_help_extra_topic", []string{"--help", "plan", "extra"}, false, "plan extra"},
		{"root_help_badflag", []string{"--help", "--badflag"}, false, "--badflag"},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runMigrateTestCLI(t, tc.args)
			assertUsageOutput(t, tc.args, code, out, errOut, tc.wantJSON, tc.wantSub)
		})
	}
}

func assertUsageOutput(t *testing.T, args []string, code int, out, errOut string, wantJSON bool, wantSub string) {
	t.Helper()
	if code != exitUsage {
		t.Fatalf("args=%v code=%d want=%d out=%q err=%q", args, code, exitUsage, out, errOut)
	}
	if wantJSON {
		var errView cliErrorJSON
		if err := jsonv2.Unmarshal([]byte(out), &errView); err != nil || errView.ErrorCode != wantSub {
			t.Fatalf("args=%v JSON 错误异常: err=%v view=%+v raw=%q", args, err, errView, out)
		}
		return
	}
	if out != "" || !strings.Contains(errOut, wantSub) {
		t.Fatalf("args=%v 期望纯文本错误含 %q: out=%q err=%q", args, wantSub, out, errOut)
	}
}

// TestPreScan_AttachedShortValuesAndShortClusters 验证 scanPreFlags 同步对齐 -i<path>/-o<path>、
// 短簇 4 步表与 -h 不短路吞参。
func TestPreScan_AttachedShortValuesAndShortClusters(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name      string
		args      []string
		wantJSON  bool
		wantLoc   domi18n.Locale
		wantErr   bool
		wantExpl  bool
		wantExVal bool
	}{
		{"attached_i_does_not_skip_json", []string{"playbook", "-i/tmp/a.yaml", "--json"}, true, domi18n.LocaleInvalid, false, true, true},
		{"attached_o_dash_does_not_skip_lang", []string{"playbook", "-o-", "--lang", "zh"}, false, domi18n.LocaleZh, false, false, false},
		{"attached_ih_does_not_skip_lang", []string{"playbook", "-ih", "--lang", "zh"}, false, domi18n.LocaleZh, false, false, false},
		{"separated_i_skips_json_value", []string{"playbook", "-i", "--json", "--lang", "zh"}, false, domi18n.LocaleZh, false, false, false},
		{"short_hi_stops_cluster_keeps_lang", []string{"playbook", "-hi", "--lang", "zh"}, false, domi18n.LocaleZh, false, false, false},
		{"short_ho_stops_cluster_keeps_json", []string{"playbook", "-ho", "--json"}, true, domi18n.LocaleInvalid, false, true, true},
		{"short_zi_stops_cluster_keeps_lang", []string{"playbook", "-zi", "--lang", "zh"}, false, domi18n.LocaleZh, false, false, false},
		{"short_h_never_short_circuits_lang", []string{"playbook", "-h", "--lang", "zh"}, false, domi18n.LocaleZh, false, false, false},
		{"apply_yh_stops_cluster_keeps_lang", []string{"apply", "-yh", "--lang", "zh"}, false, domi18n.LocaleZh, false, false, false},
		{"plan_i_not_value_keeps_json", []string{"plan", "-i", "--json"}, true, domi18n.LocaleInvalid, false, true, true},
		{"json_then_json_false", []string{"--json", "plan", "--json=false"}, false, domi18n.LocaleInvalid, false, true, false},
		{"dash_stops_prescan", []string{"playbook", "--", "--json", "--lang", "fr"}, false, domi18n.LocaleInvalid, false, false, false},
		{"invalid_lang_clears_locale_keeps_json", []string{"--lang", "zh", "--lang", "fr", "--json"}, true, domi18n.LocaleInvalid, true, true, true},
		{"bool_t_rejected_in_prescan", []string{"--json=t", "version"}, false, domi18n.LocaleInvalid, false, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := scanPreFlags(tc.args)
			if (err != nil) != tc.wantErr {
				t.Fatalf("scanPreFlags(%v) err=%v wantErr=%v", tc.args, err, tc.wantErr)
			}
			if res.jsonOut != tc.wantJSON {
				t.Fatalf("scanPreFlags(%v) jsonOut=%v want=%v", tc.args, res.jsonOut, tc.wantJSON)
			}
			gotLoc, _ := res.locale.Get()
			if gotLoc != tc.wantLoc {
				t.Fatalf("scanPreFlags(%v) locale=%v want=%v", tc.args, gotLoc, tc.wantLoc)
			}
			gotExVal, gotExpl := res.jsonExplicit.Get()
			if gotExpl != tc.wantExpl || (tc.wantExpl && gotExVal != tc.wantExVal) {
				t.Fatalf("scanPreFlags(%v) jsonExplicit=(%v,%v) want=(%v,%v)", tc.args, gotExpl, gotExVal, tc.wantExpl, tc.wantExVal)
			}
		})
	}
}

// TestFlags_ShortHelpNoCluster 验证独立 -h 禁混写（KeyCLIShortHelpNoCluster）与 playbook -ih 紧贴值。
func TestFlags_ShortHelpNoCluster(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tok := range []string{"-hV", "-Vh", "-hh", "-hi"} {
		_, _, _, err := parseGlobalArgs([]string{tok})
		assertMigrateUsageErrID(t, "global "+tok, err, i18n.KeyCLIShortHelpNoCluster)
	}
	for _, tok := range []string{"-hi", "-hh"} {
		_, err := parseVersionFlags([]string{tok})
		assertMigrateUsageErrID(t, "version "+tok, err, i18n.KeyCLIShortHelpNoCluster)
		_, err = parseHelpFlags([]string{tok})
		assertMigrateUsageErrID(t, "help "+tok, err, i18n.KeyCLIShortHelpNoCluster)
		_, err = parseConfigCmdFlags([]string{tok}, false)
		assertMigrateUsageErrID(t, "plan "+tok, err, i18n.KeyCLIShortHelpNoCluster)
	}
	for _, tok := range []string{"-yh", "-hy", "-hh"} {
		_, err := parseConfigCmdFlags([]string{tok}, true)
		assertMigrateUsageErrID(t, "apply "+tok, err, i18n.KeyCLIShortHelpNoCluster)
	}
	for _, tok := range []string{"-hi", "-ho", "-hh"} {
		_, err := parsePlaybookCmdFlags([]string{tok})
		assertMigrateUsageErrID(t, "playbook "+tok, err, i18n.KeyCLIShortHelpNoCluster)
	}
	// 无 -i 标志命令遇 -ih 须失败关闭报未知标志；playbook 遇 -ih 按带值短标紧贴值解析为 inputPath="h"（对齐 ssh -lh）。
	if _, err := parseConfigCmdFlags([]string{"-ih"}, false); !errors.Is(err, errCLIUsage) {
		t.Fatalf("plan -ih 应报 errCLIUsage，实际=%v", err)
	}
	if _, err := parseVersionFlags([]string{"-ih"}); !errors.Is(err, errCLIUsage) {
		t.Fatalf("version -ih 应报 errCLIUsage，实际=%v", err)
	}
	pbIH, err := parsePlaybookCmdFlags([]string{"-ih", "-oh"})
	if err != nil || pbIH.inputPath != "h" || pbIH.outputPath != "h" {
		t.Fatalf("playbook -ih -oh 应解析为紧贴值 h: flags=%+v err=%v", pbIH, err)
	}
	code, out, errOut := runMigrateTestCLI(t, []string{"playbook", "-hi", "--lang", "zh"})
	if code != exitUsage || out != "" || !strings.Contains(errOut, "-h 不能与其他短标志混写于 -hi") {
		t.Fatalf("playbook -hi --lang zh 应输出中文短簇禁混写错误: code=%d out=%q err=%q", code, out, errOut)
	}
}

// TestFlags_BoolGrammarAndDashTerminator 验证统一布尔文法（true/1/yes 与 false/0/no，拒绝 t/f/invalid）与 `--` 终止符。
func TestFlags_BoolGrammarAndDashTerminator(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, raw := range []string{"true", "TRUE", "1", "yes", "YES", " true "} {
		if v, bErr := parseBoolFlag("--json", raw, true); bErr != nil || !v {
			t.Fatalf("parseBoolFlag(%q) 应为 true: v=%v err=%v", raw, v, bErr)
		}
	}
	for _, raw := range []string{"false", "FALSE", "0", "no", "NO", " false "} {
		if v, bErr := parseBoolFlag("--json", raw, true); bErr != nil || v {
			t.Fatalf("parseBoolFlag(%q) 应为 false: v=%v err=%v", raw, v, bErr)
		}
	}
	for _, bad := range []string{"t", "T", "f", "F", "invalid", "2", "y", "n", ""} {
		_, bErr := parseBoolFlag("--allow-lossy", bad, true)
		assertMigrateUsageErrID(t, "bool "+bad, bErr, i18n.KeyMigrateCLIInvalidFlagValue)
	}
	if _, err := parseVersionFlags([]string{"--"}); err != nil {
		t.Fatalf("version -- 应成功: %v", err)
	}
	if _, err := parseVersionFlags([]string{"--", "-h"}); err == nil {
		t.Fatal("version -- -h 不应触发帮助，应拒绝多余参数")
	}
	if _, err := parseConfigCmdFlags([]string{"--allow-lossy=yes", "--"}, false); err != nil {
		t.Fatalf("plan --allow-lossy=yes -- 应成功: %v", err)
	}
	_, err := parseConfigCmdFlags([]string{"--", "--source"}, false)
	assertMigrateUsageErrID(t, "plan -- --source", err, i18n.KeyCLIUnexpectedArg)
	if fApply, aErr := parseConfigCmdFlags([]string{"-yy", "--"}, true); aErr != nil || !fApply.yes {
		t.Fatalf("apply -yy -- 应成功设置 yes: flags=%+v err=%v", fApply, aErr)
	}
	_, err = parseConfigCmdFlags([]string{"--", "-y"}, true)
	assertMigrateUsageErrID(t, "apply -- -y", err, i18n.KeyCLIUnexpectedArg)
}

// TestPlaybook_AttachedInputOutputAndDashPassthrough 验证 playbook -i<path> / -o<path> 紧贴值、
// `-o-` 写出 stdout 与 `-- -weird.yaml` 透传端到端闭环。
func TestPlaybook_AttachedInputOutputAndDashPassthrough(t *testing.T) {
	defer goleak.VerifyNone(t)

	workDir := t.TempDir()
	wd := mustParseLocalDir(t, workDir)
	const pbYAML = "name: attached-pb\ntargets:\n  nodes: [n1]\nsteps:\n  - name: s1\n    shell: \"echo ok\"\n"
	dashFile := filepath.Join(workDir, "-dash-pb.yaml")
	if err := os.WriteFile(dashFile, []byte(pbYAML), 0o600); err != nil {
		t.Fatalf("写测试 Playbook 失败: %v", err)
	}
	outFile := filepath.Join(workDir, "out-attached.yaml")

	// 1. -i<path> 与 -o<path> 紧贴值转换并落盘。
	var out1, err1 bytes.Buffer
	code := runCLI(context.Background(), []string{
		"playbook", "-i" + dashFile, "-o" + outFile, "--expand-vars=no",
	}, cliDeps{
		Stdout: &out1, Stderr: &err1, WorkDir: wd, Env: newTestEnv(t, nil),
	})
	if code != exitOK {
		t.Fatalf("playbook -i<path> -o<path> 失败: code=%d out=%q err=%q", code, out1.String(), err1.String())
	}
	rawOut, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("读取 -o<path> 输出文件失败: %v", err)
	}
	if pb := decodeV2PlaybookStrict(t, rawOut); pb.Steps().Len() != 1 {
		t.Fatalf("-o<path> 写出 Playbook 异常: steps=%d", pb.Steps().Len())
	}

	// 2. `--` 透传以 '-' 开头的位置输入文件，并配合 `-o-` 输出至 stdout（不创建 '-' 文件）。
	if pbDashH, dErr := parsePlaybookCmdFlags([]string{"--", "-h"}); dErr != nil || pbDashH.showHelp || pbDashH.inputPath != "-h" {
		t.Fatalf("playbook -- -h 不应触发帮助而应作为输入路径: flags=%+v err=%v", pbDashH, dErr)
	}
	var out2, err2 bytes.Buffer
	code = runCLI(context.Background(), []string{
		"playbook", "-o-", "--", "-dash-pb.yaml",
	}, cliDeps{
		Stdout: &out2, Stderr: &err2, WorkDir: wd, Env: newTestEnv(t, nil),
	})
	if code != exitOK {
		t.Fatalf("playbook -o- -- -dash-pb.yaml 失败: code=%d out=%q err=%q", code, out2.String(), err2.String())
	}
	if pb := decodeV2PlaybookStrict(t, out2.Bytes()); pb.Steps().Len() != 1 {
		t.Fatalf("-o- 输出 Playbook 异常: steps=%d", pb.Steps().Len())
	}
	assertNoDashFileCreated(t, workDir)

	// 3. 验证新增引用的 CLI 错误键保持 enLoc.RenderError(err) == err.Error() 不变量。
	enLoc, err := i18n.DefaultLocalizer()
	if err != nil {
		t.Fatalf("DefaultLocalizer: %v", err)
	}
	for _, e := range []error{
		i18n.EF(errCLIUsage, i18n.KeyCLIShortHelpNoCluster, i18n.BoundStr("flag", "-hi")),
		i18n.EF(errCLIUsage, i18n.KeyCLIHelpNoValue),
		i18n.EF(errCLIUsage, i18n.KeyCLIHelpTooManyTopics, i18n.BoundStr("args", "plan apply")),
		i18n.EF(errCLIUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", "extra")),
	} {
		if got := enLoc.RenderError(e); got != e.Error() {
			t.Fatalf("enLoc.RenderError != err.Error(): got=%q want=%q", got, e.Error())
		}
	}
}
