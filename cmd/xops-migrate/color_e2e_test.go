package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func ttyHostCaps(env termstyle.EnvSnapshot) *termstyle.HostCaps {
	tty := termstyle.StreamCaps{IsTTY: true, VTEnabled: true}
	return &termstyle.HostCaps{Env: env, Stdout: tty, Stderr: tty}
}

func writeColorTestFixtures(t *testing.T) (workDir, cfgPath, blockedCfgPath, pbPath string) {
	t.Helper()
	workDir = t.TempDir()
	const cleanCfg = `
schema_version: 2
hosts:
  h1:
    address: 192.0.2.10
identities:
  i1:
    user: ops
    auth_type: agent
nodes:
  n1:
    host_ref: h1
    identity_ref: i1
`
	const blockedCfg = `
schema_version: 2
guardrail:
  disabled: true
hosts:
  "生产 01":
    address: 192.0.2.11
identities:
  i1:
    user: ops
    auth_type: agent
nodes:
  n1:
    host_ref: "生产 01"
    identity_ref: i1
`
	const pbYAML = `
name: color-deploy
targets:
  nodes: [n1]
vars:
  Dir: /opt/app
steps:
  - name: s1
    shell: "cd {{ .Dir }} && echo ok"
`
	cfgPath = filepath.Join(workDir, "clean.yaml")
	blockedCfgPath = filepath.Join(workDir, "blocked.yaml")
	pbPath = filepath.Join(workDir, "deploy.yaml")
	for p, content := range map[string]string{
		cfgPath:        cleanCfg,
		blockedCfgPath: blockedCfg,
		pbPath:         pbYAML,
	} {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("写测试夹具 %s 失败: %v", p, err)
		}
	}
	return workDir, cfgPath, blockedCfgPath, pbPath
}

func TestCLI_PlanColorMatrixAndStripParity(t *testing.T) {
	defer goleak.VerifyNone(t)

	workDir, _, blockedCfgPath, _ := writeColorTestFixtures(t)
	wd := mustParseLocalDir(t, workDir)

	var alwaysOut, alwaysErr bytes.Buffer
	code := runCLI(context.Background(), []string{"plan", "--color=always", "--source", blockedCfgPath}, cliDeps{
		Stdout: &alwaysOut, Stderr: &alwaysErr, WorkDir: wd, Env: newTestEnv(t, nil),
	})
	if code != exitGeneral {
		t.Fatalf("阻断 plan 应返回 exitGeneral: code=%d out=%q err=%q", code, alwaysOut.String(), alwaysErr.String())
	}
	assertMigrateBalancedSGR(t, alwaysOut.String())
	for _, want := range []string{"\x1b[1mmigration plan ready:\x1b[0m", "\x1b[1;31m[blocking]\x1b[0m", "\x1b[31mnon-interactive migration blocked"} {
		if !strings.Contains(alwaysOut.String(), want) {
			t.Fatalf("plan --color=always 缺少语义着色 %q:\n%s", want, alwaysOut.String())
		}
	}

	var neverOut, neverErr bytes.Buffer
	code = runCLI(context.Background(), []string{"plan", "--color=never", "--source", blockedCfgPath}, cliDeps{
		Stdout: &neverOut, Stderr: &neverErr, WorkDir: wd, Env: newTestEnv(t, nil),
		HostColor: ttyHostCaps(termstyle.EnvSnapshot{ForceColor: "1"}),
	})
	if code != exitGeneral || strings.Contains(neverOut.String(), "\x1b") || strings.Contains(neverErr.String(), "\x1b") {
		t.Fatalf("plan --color=never 在 TTY+FORCE_COLOR 下必须零 ANSI: code=%d out=%q err=%q", code, neverOut.String(), neverErr.String())
	}
	if stripMigrateSGR(alwaysOut.String()) != neverOut.String() {
		t.Fatalf("plan --color=always 与 --color=never 剥离 SGR 不一致:\nalways=%q\nnever=%q", stripMigrateSGR(alwaysOut.String()), neverOut.String())
	}

	var noColorOut bytes.Buffer
	code = runCLI(context.Background(), []string{"plan", "--source", blockedCfgPath}, cliDeps{
		Stdout: &noColorOut, Stderr: &bytes.Buffer{}, WorkDir: wd, Env: newTestEnv(t, nil),
		HostColor: ttyHostCaps(termstyle.EnvSnapshot{NoColor: "1"}),
	})
	if code != exitGeneral || strings.Contains(noColorOut.String(), "\x1b") {
		t.Fatalf("NO_COLOR=1 下 TTY 自动模式必须零 ANSI: code=%d out=%q", code, noColorOut.String())
	}

	var ttyAutoOut bytes.Buffer
	code = runCLI(context.Background(), []string{"plan", "--source", blockedCfgPath}, cliDeps{
		Stdout: &ttyAutoOut, Stderr: &bytes.Buffer{}, WorkDir: wd, Env: newTestEnv(t, nil),
		HostColor: ttyHostCaps(termstyle.EnvSnapshot{}),
	})
	if code != exitGeneral || !strings.Contains(ttyAutoOut.String(), "\x1b[1mmigration plan ready:\x1b[0m") {
		t.Fatalf("TTY HostColor 自动模式应启用着色: code=%d out=%q", code, ttyAutoOut.String())
	}

	var jsonOut, jsonErr bytes.Buffer
	code = runCLI(context.Background(), []string{"plan", "--json", "--color=always", "--source", blockedCfgPath}, cliDeps{
		Stdout: &jsonOut, Stderr: &jsonErr, WorkDir: wd, Env: newTestEnv(t, nil),
		HostColor: ttyHostCaps(termstyle.EnvSnapshot{}),
	})
	if code != exitGeneral || strings.Contains(jsonOut.String(), "\x1b") || strings.Contains(jsonErr.String(), "\x1b") {
		t.Fatalf("plan --json --color=always 严禁输出 ANSI: code=%d out=%q err=%q", code, jsonOut.String(), jsonErr.String())
	}
	var rep wizard.ConfigReportJSON
	if err := jsonv2.Unmarshal(jsonOut.Bytes(), &rep); err != nil || !rep.HasBlocking {
		t.Fatalf("plan --json 解码异常: err=%v rep=%+v", err, rep)
	}
}

func TestCLI_ApplyColorProgressOverwriteAndJSONIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)

	workDir, cfgPath, _, _ := writeColorTestFixtures(t)
	wd := mustParseLocalDir(t, workDir)
	dstColor := filepath.Join(workDir, "v2-color")
	dstPlain := filepath.Join(workDir, "v2-plain")
	dstColorCanon := mustParseLocalDir(t, dstColor).String()
	dstPlainCanon := mustParseLocalDir(t, dstPlain).String()

	var alwaysOut, alwaysErr bytes.Buffer
	code := runCLI(context.Background(), []string{"apply", "--color=always", "--source", cfgPath, "--target-dir", dstColor, "--yes"}, cliDeps{
		Stdout: &alwaysOut, Stderr: &alwaysErr, WorkDir: wd, Env: newTestEnv(t, nil),
	})
	if code != exitOK {
		t.Fatalf("apply --color=always 失败: code=%d out=%q err=%q", code, alwaysOut.String(), alwaysErr.String())
	}
	assertMigrateBalancedSGR(t, alwaysOut.String())
	assertMigrateBalancedSGR(t, alwaysErr.String())
	if !strings.Contains(alwaysOut.String(), "\x1b[32mmigration applied:\x1b[0m") || !strings.Contains(alwaysOut.String(), "\x1b[36m"+dstColorCanon+"/config.yaml\x1b[0m") {
		t.Fatalf("apply stdout 缺少语义着色: %q", alwaysOut.String())
	}
	if !strings.Contains(alwaysErr.String(), "\x1b[34m[phase 2/3]\x1b[0m") || !strings.Contains(alwaysErr.String(), "\x1b[34m[phase 3/3]\x1b[0m") {
		t.Fatalf("apply stderr 进度行缺少语义着色: %q", alwaysErr.String())
	}

	var plainOut, plainErr bytes.Buffer
	code = runCLI(context.Background(), []string{"apply", "--color=never", "--source", cfgPath, "--target-dir", dstPlain, "--yes"}, cliDeps{
		Stdout: &plainOut, Stderr: &plainErr, WorkDir: wd, Env: newTestEnv(t, nil),
		HostColor: ttyHostCaps(termstyle.EnvSnapshot{}),
	})
	if code != exitOK || strings.Contains(plainOut.String(), "\x1b") || strings.Contains(plainErr.String(), "\x1b") {
		t.Fatalf("apply --color=never 必须零 ANSI: code=%d out=%q err=%q", code, plainOut.String(), plainErr.String())
	}
	normDst := func(s, raw, canon string) string {
		s = strings.ReplaceAll(s, canon, "<DST>")
		return strings.ReplaceAll(s, raw, "<DST>")
	}
	normAlwaysOut := normDst(stripMigrateSGR(alwaysOut.String()), dstColor, dstColorCanon)
	normPlainOut := normDst(plainOut.String(), dstPlain, dstPlainCanon)
	if normAlwaysOut != normPlainOut {
		t.Fatalf("apply stdout Strip-SGR 不一致:\nalways=%q\nplain=%q", normAlwaysOut, normPlainOut)
	}
	normAlwaysErr := normDst(stripMigrateSGR(alwaysErr.String()), dstColor, dstColorCanon)
	normPlainErr := normDst(plainErr.String(), dstPlain, dstPlainCanon)
	if normAlwaysErr != normPlainErr {
		t.Fatalf("apply stderr Strip-SGR 不一致:\nalways=%q\nplain=%q", normAlwaysErr, normPlainErr)
	}

	var overOut, overErr bytes.Buffer
	code = runCLI(context.Background(), []string{"apply", "--color=always", "--source", cfgPath, "--target-dir", dstColor, "--yes", "--overwrite"}, cliDeps{
		Stdout: &overOut, Stderr: &overErr, WorkDir: wd, Env: newTestEnv(t, nil),
	})
	if code != exitOK || !strings.Contains(overErr.String(), "\x1b[33mWARNING: --overwrite is enabled") {
		t.Fatalf("apply --overwrite --color=always 缺少黄色告警: code=%d err=%q", code, overErr.String())
	}
	assertMigrateBalancedSGR(t, overErr.String())

	var jsonOut, jsonErr bytes.Buffer
	code = runCLI(context.Background(), []string{"apply", "--json", "--color=always", "--source", cfgPath, "--target-dir", dstColor, "--yes", "--overwrite"}, cliDeps{
		Stdout: &jsonOut, Stderr: &jsonErr, WorkDir: wd, Env: newTestEnv(t, nil),
		HostColor: ttyHostCaps(termstyle.EnvSnapshot{}),
	})
	if code != exitOK || strings.Contains(jsonOut.String(), "\x1b") || strings.Contains(jsonErr.String(), "\x1b") {
		t.Fatalf("apply --json --color=always 必须双流零 ANSI: code=%d out=%q err=%q", code, jsonOut.String(), jsonErr.String())
	}
	var rep wizard.ConfigReportJSON
	if err := jsonv2.Unmarshal(jsonOut.Bytes(), &rep); err != nil || !rep.OK || rep.ApplySummary == nil {
		t.Fatalf("apply --json 解码异常: err=%v rep=%+v", err, rep)
	}
}

func TestCLI_PlaybookColorIndependentStreamsAndJSONIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)

	workDir, _, _, pbPath := writeColorTestFixtures(t)
	wd := mustParseLocalDir(t, workDir)
	outFile := filepath.Join(workDir, "v2-pb.yaml")

	var alwaysOut, neverOut bytes.Buffer
	code := runCLI(context.Background(), []string{"playbook", "--color=always", "-i", pbPath, "-o", outFile, "--expand-vars"}, cliDeps{
		Stdout: &alwaysOut, Stderr: &bytes.Buffer{}, WorkDir: wd, Env: newTestEnv(t, nil),
	})
	if code != exitOK {
		t.Fatalf("playbook -o --color=always 失败: code=%d out=%q", code, alwaysOut.String())
	}
	assertMigrateBalancedSGR(t, alwaysOut.String())
	if !strings.Contains(alwaysOut.String(), "\x1b[32mplaybook migrated:\x1b[0m") || !strings.Contains(alwaysOut.String(), "\x1b[33m[warning]\x1b[0m") {
		t.Fatalf("playbook -o --color=always 缺少语义着色: %q", alwaysOut.String())
	}

	code = runCLI(context.Background(), []string{"playbook", "--color=never", "-i", pbPath, "-o", outFile, "--expand-vars", "--overwrite"}, cliDeps{
		Stdout: &neverOut, Stderr: &bytes.Buffer{}, WorkDir: wd, Env: newTestEnv(t, nil),
		HostColor: ttyHostCaps(termstyle.EnvSnapshot{}),
	})
	if code != exitOK || strings.Contains(neverOut.String(), "\x1b") {
		t.Fatalf("playbook -o --color=never 必须零 ANSI: code=%d out=%q", code, neverOut.String())
	}
	if stripMigrateSGR(alwaysOut.String()) != neverOut.String() {
		t.Fatalf("playbook Strip-SGR 不一致:\nalways=%q\nnever=%q", stripMigrateSGR(alwaysOut.String()), neverOut.String())
	}

	var yamlOut, reportErr bytes.Buffer
	code = runCLI(context.Background(), []string{"playbook", "-i", pbPath, "-o-", "--expand-vars"}, cliDeps{
		Stdout: &yamlOut, Stderr: &reportErr, WorkDir: wd, Env: newTestEnv(t, nil),
		HostColor: &termstyle.HostCaps{
			Stdout: termstyle.StreamCaps{IsTTY: false, VTEnabled: false},
			Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		},
	})
	if code != exitOK || strings.Contains(yamlOut.String(), "\x1b") {
		t.Fatalf("playbook -o- stdout 必须为纯净 YAML 零 ANSI: code=%d out=%q err=%q", code, yamlOut.String(), reportErr.String())
	}
	if pb := decodeV2PlaybookStrict(t, yamlOut.Bytes()); pb.Steps().Len() != 1 {
		t.Fatalf("playbook -o- 产出的 YAML 校验异常: steps=%d", pb.Steps().Len())
	}
	assertMigrateBalancedSGR(t, reportErr.String())
	if !strings.Contains(reportErr.String(), "\x1b[32mplaybook migrated:\x1b[0m") {
		t.Fatalf("stdout 管道 + stderr TTY 时 stderr 报告应独立启用着色: %q", reportErr.String())
	}

	var jsonOut, jsonErr bytes.Buffer
	code = runCLI(context.Background(), []string{"playbook", "--json", "--color=always", "-i", pbPath, "--expand-vars"}, cliDeps{
		Stdout: &jsonOut, Stderr: &jsonErr, WorkDir: wd, Env: newTestEnv(t, nil),
		HostColor: ttyHostCaps(termstyle.EnvSnapshot{}),
	})
	if code != exitOK || strings.Contains(jsonOut.String(), "\x1b") || strings.Contains(jsonErr.String(), "\x1b") {
		t.Fatalf("playbook --json --color=always 必须零 ANSI: code=%d out=%q err=%q", code, jsonOut.String(), jsonErr.String())
	}
	var pbRep wizard.PlaybookReportJSON
	if err := jsonv2.Unmarshal(jsonOut.Bytes(), &pbRep); err != nil || !pbRep.OK {
		t.Fatalf("playbook --json 解码异常: err=%v rep=%+v", err, pbRep)
	}
}

func TestCLI_ErrorPrefixFailClosedPostDashAndImmutability(t *testing.T) {
	defer goleak.VerifyNone(t)

	workDir, cfgPath, _, _ := writeColorTestFixtures(t)
	wd := mustParseLocalDir(t, workDir)

	assertUnknownCmdPrefixParity(t)
	assertInvalidColorFailClosedCases(t)
	assertPostDashAndHelpColor(t, wd, cfgPath)
	assertWithCommonColorImmutability(t)
}

func assertUnknownCmdPrefixParity(t *testing.T) {
	t.Helper()
	var colErr, plainErr bytes.Buffer
	if code := runCLI(context.Background(), []string{"--color=always", "unknown-cmd"}, cliDeps{
		Stdout: &bytes.Buffer{}, Stderr: &colErr, Env: newTestEnv(t, nil),
	}); code != exitUsage || !strings.HasPrefix(colErr.String(), "\x1b[1;31mxops-migrate:\x1b[0m ") {
		t.Fatalf("unknown-cmd --color=always 缺少粗红前缀: code=%d err=%q", code, colErr.String())
	}
	assertMigrateBalancedSGR(t, colErr.String())
	if code := runCLI(context.Background(), []string{"--color=never", "unknown-cmd"}, cliDeps{
		Stdout: &bytes.Buffer{}, Stderr: &plainErr, Env: newTestEnv(t, nil),
		HostColor: ttyHostCaps(termstyle.EnvSnapshot{ForceColor: "1"}),
	}); code != exitUsage || strings.Contains(plainErr.String(), "\x1b") || stripMigrateSGR(colErr.String()) != plainErr.String() {
		t.Fatalf("unknown-cmd Strip-SGR 不一致: code=%d col=%q plain=%q", code, colErr.String(), plainErr.String())
	}
}

func assertInvalidColorFailClosedCases(t *testing.T) {
	t.Helper()
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"stage1_invalid_color", []string{"--color=invalid", "plan"}},
		{"stage1_always_then_invalid", []string{"--color=always", "plan", "--color=invalid"}},
		{"stage2_post_dash_invalid", []string{"--color=always", "--", "plan", "--color=invalid"}},
		{"last_wins_bad_flag_never", []string{"--color=always", "plan", "--bad-flag", "--color=never"}},
		{"help_last_wins_never_err", []string{"--color=always", "help", "--color=never", "unknown-topic"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var outBuf, errBuf bytes.Buffer
			code := runCLI(context.Background(), tc.args, cliDeps{
				Stdout: &outBuf, Stderr: &errBuf, Env: newTestEnv(t, map[string]string{"FORCE_COLOR": "1"}),
				HostColor: ttyHostCaps(termstyle.EnvSnapshot{ForceColor: "1"}),
			})
			if code != exitUsage || strings.Contains(outBuf.String(), "\x1b") || strings.Contains(errBuf.String(), "\x1b") {
				t.Fatalf("%s 必须 fail-closed 零 ANSI: code=%d out=%q err=%q", tc.name, code, outBuf.String(), errBuf.String())
			}
		})
	}
}

func assertPostDashAndHelpColor(t *testing.T, wd pathalg.LocalDir, cfgPath string) {
	t.Helper()
	var dashNeverOut, dashAlwaysOut, helpErr bytes.Buffer
	if code := runCLI(context.Background(), []string{"--color=always", "--", "plan", "--color=never", "--source", cfgPath}, cliDeps{
		Stdout: &dashNeverOut, Stderr: &bytes.Buffer{}, WorkDir: wd, Env: newTestEnv(t, nil),
		HostColor: ttyHostCaps(termstyle.EnvSnapshot{}),
	}); code != exitOK || strings.Contains(dashNeverOut.String(), "\x1b") {
		t.Fatalf("根级 -- 后置 --color=never 应覆盖前置 always: code=%d out=%q", code, dashNeverOut.String())
	}
	if code := runCLI(context.Background(), []string{"--", "plan", "--color=always", "--source", cfgPath}, cliDeps{
		Stdout: &dashAlwaysOut, Stderr: &bytes.Buffer{}, WorkDir: wd, Env: newTestEnv(t, nil),
	}); code != exitOK || !strings.Contains(dashAlwaysOut.String(), "\x1b[1mmigration plan ready:\x1b[0m") {
		t.Fatalf("根级 -- 后置 --color=always 应生效: code=%d out=%q", code, dashAlwaysOut.String())
	}
	if code := runCLI(context.Background(), []string{"help", "--color=always", "unknown-topic"}, cliDeps{
		Stdout: &bytes.Buffer{}, Stderr: &helpErr, Env: newTestEnv(t, nil),
	}); code != exitUsage || !strings.HasPrefix(helpErr.String(), "\x1b[1;31mxops-migrate:\x1b[0m ") {
		t.Fatalf("help --color=always 报错应着色前缀: code=%d err=%q", code, helpErr.String())
	}
}

func assertWithCommonColorImmutability(t *testing.T) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	baseRT := &cliRuntime{
		stdin:         strings.NewReader(""),
		stdout:        &bytes.Buffer{},
		stderr:        &bytes.Buffer{},
		env:           newTestEnv(t, nil),
		catalog:       cat,
		defaultLocale: domi18n.LocaleEn,
		loc:           cat.For(domi18n.LocaleEn),
		colorMode:     algebraic.Some(termstyle.ModeNever),
	}
	derived := baseRT.withCommon(commonFlagVals{colorMode: algebraic.Some(termstyle.ModeAlways)})
	if baseRT.effectiveColorMode() != termstyle.ModeNever || derived.effectiveColorMode() != termstyle.ModeAlways {
		t.Fatalf("withCommon 浅拷贝隔离失配: base=%v derived=%v", baseRT.effectiveColorMode(), derived.effectiveColorMode())
	}
}

func TestWire_BuildInteractionColorPolicyAndInjection(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	loc := cat.For(domi18n.LocaleEn)
	req := newBuildInteractionConfirmReq(t)

	jsonOutStr := assertBuildInteractionJSONOutDisablesColor(t, loc, req)
	plainOutStr := assertBuildInteractionLeafOverrideEnablesColor(t, loc, req)
	if stripMigrateSGR(plainOutStr) != jsonOutStr {
		t.Fatalf("buildInteraction(false) 与 buildInteraction(true) 剥离 SGR 不一致:\nstyled=%q\nplain=%q", stripMigrateSGR(plainOutStr), jsonOutStr)
	}
	assertBuildInteractionDoesNotMutateInjected(t, loc, req)
}

func newBuildInteractionConfirmReq(t *testing.T) ports.ConfirmRequest {
	t.Helper()
	req, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{
		Title:   "Vault unlock",
		Subject: "local",
		Message: "Proceed?",
		Risk:    security.RiskDangerous,
	})
	if err != nil {
		t.Fatalf("NewConfirmRequest: %v", err)
	}
	return req
}

func assertBuildInteractionJSONOutDisablesColor(t *testing.T, loc *i18n.Localizer, req ports.ConfirmRequest) string {
	t.Helper()
	isTTY := true
	var errBuf bytes.Buffer
	rt := &cliRuntime{
		deps:      cliDeps{IsTTY: &isTTY},
		stdin:     strings.NewReader("y\n"),
		stderr:    &errBuf,
		loc:       loc,
		jsonOut:   false,
		hostColor: *ttyHostCaps(termstyle.EnvSnapshot{ForceColor: "1"}),
		colorMode: algebraic.Some(termstyle.ModeAlways),
	}
	ui, err := rt.buildInteraction(true)
	if err != nil {
		t.Fatalf("buildInteraction(true) 失败: %v", err)
	}
	if _, ok := ui.(*interact.Interaction); !ok {
		t.Fatalf("buildInteraction(true) 应返回 *interact.Interaction，实际=%T", ui)
	}
	v, err := ui.Confirm(context.Background(), req)
	if err != nil || v != security.VerdictAllow {
		t.Fatalf("buildInteraction(true) Confirm = (%v, %v), want (VerdictAllow, nil)", v, err)
	}
	got := errBuf.String()
	if strings.Contains(got, "\x1b") || !strings.Contains(got, "Vault unlock") {
		t.Fatalf("buildInteraction(true) 在 ModeAlways+rt.jsonOut=false 下必须零 ANSI 且输出纯文本提示: %q", got)
	}
	return got
}

func assertBuildInteractionLeafOverrideEnablesColor(t *testing.T, loc *i18n.Localizer, req ports.ConfirmRequest) string {
	t.Helper()
	isTTY := true
	var errBuf bytes.Buffer
	rt := &cliRuntime{
		deps:      cliDeps{IsTTY: &isTTY},
		stdin:     strings.NewReader("y\n"),
		stderr:    &errBuf,
		loc:       loc,
		jsonOut:   true,
		colorMode: algebraic.Some(termstyle.ModeAlways),
	}
	ui, err := rt.buildInteraction(false)
	if err != nil {
		t.Fatalf("buildInteraction(false) 失败: %v", err)
	}
	if _, ok := ui.(*interact.Interaction); !ok {
		t.Fatalf("buildInteraction(false) 应返回 *interact.Interaction，实际=%T", ui)
	}
	v, err := ui.Confirm(context.Background(), req)
	if err != nil || v != security.VerdictAllow {
		t.Fatalf("buildInteraction(false) Confirm = (%v, %v), want (VerdictAllow, nil)", v, err)
	}
	got := errBuf.String()
	assertMigrateBalancedSGR(t, got)
	if !strings.Contains(got, "\x1b[1mVault unlock\x1b[0m") || !strings.Contains(got, "\x1b[1;31m[dangerous]\x1b[0m") {
		t.Fatalf("buildInteraction(false) 在 ModeAlways+rt.jsonOut=true 下应启用语义着色: %q", got)
	}
	return got
}

func assertBuildInteractionDoesNotMutateInjected(t *testing.T, loc *i18n.Localizer, req ports.ConfirmRequest) {
	t.Helper()

	var plainBuf bytes.Buffer
	injectedPlain, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader("y\n"),
		Out:         &plainBuf,
		Interactive: true,
		Localizer:   loc,
		ColorPolicy: termstyle.Policy{Mode: termstyle.ModeNever},
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction(plain) 失败: %v", err)
	}
	rtAlways := &cliRuntime{
		deps:      cliDeps{Interaction: injectedPlain},
		loc:       loc,
		colorMode: algebraic.Some(termstyle.ModeAlways),
	}
	gotPlain, err := rtAlways.buildInteraction(false)
	if err != nil || gotPlain != injectedPlain {
		t.Fatalf("buildInteraction(false) 必须原样返回注入实例: got=%v err=%v", gotPlain, err)
	}
	if v, cErr := injectedPlain.Confirm(context.Background(), req); cErr != nil || v != security.VerdictAllow {
		t.Fatalf("injectedPlain.Confirm = (%v, %v), want (VerdictAllow, nil)", v, cErr)
	}
	if strings.Contains(plainBuf.String(), "\x1b") {
		t.Fatalf("注入的 ModeNever Interaction 被 buildInteraction(false) 意外篡改着色策略: %q", plainBuf.String())
	}

	var colorBuf bytes.Buffer
	injectedColor, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader("y\n"),
		Out:         &colorBuf,
		Interactive: true,
		Localizer:   loc,
		ColorPolicy: termstyle.Policy{Mode: termstyle.ModeAlways},
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction(color) 失败: %v", err)
	}
	rtNever := &cliRuntime{
		deps:      cliDeps{Interaction: injectedColor},
		loc:       loc,
		jsonOut:   true,
		colorMode: algebraic.Some(termstyle.ModeNever),
	}
	gotColor, err := rtNever.buildInteraction(true)
	if err != nil || gotColor != injectedColor {
		t.Fatalf("buildInteraction(true) 必须原样返回注入实例: got=%v err=%v", gotColor, err)
	}
	if v, cErr := injectedColor.Confirm(context.Background(), req); cErr != nil || v != security.VerdictAllow {
		t.Fatalf("injectedColor.Confirm = (%v, %v), want (VerdictAllow, nil)", v, cErr)
	}
	assertMigrateBalancedSGR(t, colorBuf.String())
	if !strings.Contains(colorBuf.String(), "\x1b[1mVault unlock\x1b[0m") {
		t.Fatalf("注入的 ModeAlways Interaction 被 buildInteraction(true) 意外篡改着色策略: %q", colorBuf.String())
	}
}

func parseMigrateSGRSeqAt(s string, pos int) (seq string, next int, ok bool) {
	if pos+2 >= len(s) || s[pos] != '\x1b' || s[pos+1] != '[' {
		return "", pos, false
	}
	end := pos + 2
	for end < len(s) && ((s[end] >= '0' && s[end] <= '9') || s[end] == ';') {
		end++
	}
	if end >= len(s) || s[end] != 'm' {
		return "", pos, false
	}
	return s[pos : end+1], end + 1, true
}

func assertMigrateBalancedSGR(t *testing.T, s string) {
	t.Helper()
	depth := 0
	for i := 0; i < len(s); {
		if s[i] != '\x1b' {
			i++
			continue
		}
		seq, next, ok := parseMigrateSGRSeqAt(s, i)
		if !ok {
			t.Fatalf("发现非法或未闭合转义序列位置 %d: %q", i, s)
		}
		depth = stepMigrateSGRDepth(t, depth, seq, s)
		i = next
	}
	if depth != 0 {
		t.Fatalf("尾部存在未闭合 SGR（depth=%d）: %q", depth, s)
	}
}

func stepMigrateSGRDepth(t *testing.T, depth int, seq, full string) int {
	t.Helper()
	if seq == "\x1b[0m" {
		if depth != 1 {
			t.Fatalf("失衡 SGR 复位（depth=%d）: %q", depth, full)
		}
		return 0
	}
	if depth != 0 {
		t.Fatalf("禁止 SGR 嵌套（depth=%d）: %q", depth, full)
	}
	return 1
}

func stripMigrateSGR(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if _, next, ok := parseMigrateSGRSeqAt(s, i); ok {
			i = next
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
