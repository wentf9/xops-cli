package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
)

func TestCLI_FlagErrorsAndMutualExclusion(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name     string
		args     []string
		wantCode int
		wantErr  string
	}{
		{"unknown_cmd", []string{"bogus"}, exitUsage, "usage_error"},
		{"unknown_flag_plan", []string{"plan", "--nope"}, exitUsage, "usage_error"},
		{"invalid_lang", []string{"version", "--json", "--lang", "fr"}, exitUsage, "usage_error"},
		{"missing_lang_val", []string{"version", "--json", "--lang"}, exitUsage, "usage_error"},
		{"mutually_exclusive_source_cfg", []string{"plan", "--json", "--source", "a.yaml", "--config", "b.yaml"}, exitUsage, "usage_error"},
		{"playbook_missing_input", []string{"playbook", "--json"}, exitUsage, "usage_error"},
		{"plan_forbids_overwrite", []string{"plan", "--json", "--overwrite"}, exitUsage, "usage_error"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			args := tc.args
			if !strings.Contains(strings.Join(args, " "), "--json") {
				args = append(args, "--json")
			}
			code := runCLI(context.Background(), args, cliDeps{
				Stdout: &stdout,
				Stderr: &stderr,
				Env:    newTestEnv(t, nil),
			})
			if code != tc.wantCode {
				t.Fatalf("args=%v code=%d want=%d stdout=%s stderr=%s", tc.args, code, tc.wantCode, stdout.String(), stderr.String())
			}
			var errView cliErrorJSON
			if err := jsonv2.Unmarshal(stdout.Bytes(), &errView); err != nil {
				t.Fatalf("JSON 错误输出解码失败: %v\nraw=%s", err, stdout.String())
			}
			if errView.OK || errView.ErrorCode != tc.wantErr || errView.Message == "" {
				t.Fatalf("JSON 错误内容异常: %+v", errView)
			}
		})
	}
}

func TestCLI_PlanDetectsLegacyEnvAndDefaultConfigDir(t *testing.T) {
	defer goleak.VerifyNone(t)

	legacyDir := t.TempDir()
	const minimalYAML = `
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
	if err := os.WriteFile(filepath.Join(legacyDir, "xops_config.yaml"), []byte(minimalYAML), 0o600); err != nil {
		t.Fatalf("写测试配置失败: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runCLI(context.Background(), []string{"plan", "--json"}, cliDeps{
		Stdout: &stdout,
		Stderr: &stderr,
		Env: newTestEnv(t, map[string]string{
			"XOPS_CONFIG_DIR": legacyDir,
			"XOPS_HOME":       t.TempDir(),
		}),
	})
	if code != exitOK {
		t.Fatalf("plan 应通过 XOPS_CONFIG_DIR 自动定位配置: code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	var rep wizard.ConfigReportJSON
	if err := jsonv2.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("解析 ConfigReportJSON 失败: %v", err)
	}
	if !rep.OK || rep.NodesCount != 1 || len(rep.LegacyEnvNotices) == 0 || rep.LegacyEnvNotices[0].EnvVar != "XOPS_CONFIG_DIR" {
		t.Fatalf("期望输出 XOPS_CONFIG_DIR 迁移提示: %+v", rep)
	}
}

func TestCLI_ApplyOverwriteProtectionAndTTYCancel(t *testing.T) {
	defer goleak.VerifyNone(t)

	srcDir := t.TempDir()
	dstDir := t.TempDir()
	const minimalYAML = `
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
	srcCfg := filepath.Join(srcDir, "xops_config.yaml")
	if err := os.WriteFile(srcCfg, []byte(minimalYAML), 0o600); err != nil {
		t.Fatalf("写旧配置失败: %v", err)
	}

	isTTY := true
	var outCancel, errCancel bytes.Buffer
	code := runCLI(context.Background(), []string{"apply", "--source", srcCfg, "--target-dir", dstDir}, cliDeps{
		Stdin:  strings.NewReader("n\n"),
		Stdout: &outCancel,
		Stderr: &errCancel,
		IsTTY:  &isTTY,
		Env:    newTestEnv(t, nil),
	})
	if code == exitOK {
		t.Fatalf("TTY 拒绝确认必须返回非 0 退出码: stdout=%s stderr=%s", outCancel.String(), errCancel.String())
	}
	if _, err := os.Stat(filepath.Join(dstDir, "config.yaml")); err == nil {
		t.Fatal("取消迁移绝不允许写出 config.yaml")
	}

	var outApply, errApply bytes.Buffer
	code = runCLI(context.Background(), []string{"apply", "--source", srcCfg, "--target-dir", dstDir, "--yes"}, cliDeps{
		Stdout: &outApply,
		Stderr: &errApply,
		Env:    newTestEnv(t, nil),
	})
	if code != exitOK {
		t.Fatalf("首次 apply 失败: code=%d stdout=%s stderr=%s", code, outApply.String(), errApply.String())
	}

	var outDup, errDup bytes.Buffer
	code = runCLI(context.Background(), []string{"apply", "--source", srcCfg, "--target-dir", dstDir, "--yes", "--json"}, cliDeps{
		Stdout: &outDup,
		Stderr: &errDup,
		Env:    newTestEnv(t, nil),
	})
	if code == exitOK {
		t.Fatalf("重复 apply 不带 --overwrite 应拒载: stdout=%s", outDup.String())
	}
	var errView cliErrorJSON
	if err := jsonv2.Unmarshal(outDup.Bytes(), &errView); err != nil || errView.ErrorCode != "target_exists" {
		t.Fatalf("期望 target_exists JSON 错误: err=%v view=%+v", err, errView)
	}

	var outOver, errOver bytes.Buffer
	code = runCLI(context.Background(), []string{"apply", "--source", srcCfg, "--target-dir", dstDir, "--yes", "--overwrite", "--json"}, cliDeps{
		Stdout: &outOver,
		Stderr: &errOver,
		Env:    newTestEnv(t, nil),
	})
	if code != exitOK {
		t.Fatalf("显式 --overwrite 应成功: code=%d stdout=%s stderr=%s", code, outOver.String(), errOver.String())
	}

	for _, tc := range []struct {
		lang string
		want string
	}{
		{"zh", "警告：已启用 --overwrite"},
		{"en", "WARNING: --overwrite is enabled"},
	} {
		var outWarn, errWarn bytes.Buffer
		wCode := runCLI(context.Background(), []string{"apply", "--source", srcCfg, "--target-dir", dstDir, "--yes", "--overwrite", "--lang", tc.lang}, cliDeps{
			Stdout: &outWarn,
			Stderr: &errWarn,
			Env:    newTestEnv(t, nil),
		})
		if wCode != exitOK || !strings.Contains(errWarn.String(), tc.want) {
			t.Fatalf("--overwrite(%s) 须在 stderr 输出显式风险告警: code=%d stderr=%s", tc.lang, wCode, errWarn.String())
		}
	}
}

func TestCLI_CanonicalEnglishErrorParity(t *testing.T) {
	defer goleak.VerifyNone(t)

	enLoc, err := i18n.DefaultLocalizer()
	if err != nil {
		t.Fatalf("DefaultLocalizer: %v", err)
	}
	errs := []error{
		i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownCommand, i18n.BoundStr("cmd", "bad")),
		i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownFlag, i18n.BoundStr("flag", "--bad")),
		i18n.EF(errCLIUsage, i18n.KeyMigrateCLIMissingFlagValue, i18n.BoundStr("flag", "--lang")),
		i18n.EF(errCLIUsage, i18n.KeyMigrateCLIMissingInput, i18n.Str("cmd", "playbook")),
		i18n.EF(errCLIUsage, i18n.KeyMigrateCLIMutuallyExclusive, i18n.Str("flag_a", "--source"), i18n.Str("flag_b", "--config")),
		i18n.EF(ports.ErrNotFound, i18n.KeyMigrateCLISourceNotFound, i18n.BoundStr("path", "/tmp/missing.yaml")),
	}
	for _, e := range errs {
		if got := enLoc.RenderError(e); got != e.Error() {
			t.Fatalf("enLoc.RenderError != err.Error(): got=%q want=%q", got, e.Error())
		}
	}
}

func TestCLI_RehomeAndKeepHelpersCombined(t *testing.T) {
	defer goleak.VerifyNone(t)

	srcDir := t.TempDir()
	const mixedYAML = `
schema_version: 2
credential:
  default_store: local
  stores:
    local:
      type: encrypted-file
      path: credentials
      unlock: prompt
    pstore:
      type: pass
      prefix: xops
    hstore:
      type: helper
      command: /usr/local/bin/xops-helper
hosts:
  h1:
    address: 192.0.2.10
identities:
  id_pass:
    user: ops
    auth_type: password
    login_password_ref: { store_id: pstore, item_id: pass_pw }
  id_helper:
    user: ops
    auth_type: password
    login_password_ref: { store_id: hstore, item_id: helper_pw }
nodes:
  n1:
    host_ref: h1
    identity_ref: id_pass
  n2:
    host_ref: h1
    identity_ref: id_helper
`
	if err := os.WriteFile(filepath.Join(srcDir, "xops_config.yaml"), []byte(mixedYAML), 0o600); err != nil {
		t.Fatalf("写测试配置失败: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runCLI(context.Background(), []string{
		"plan", "--source-dir", srcDir,
		"--rehome-legacy-stores", "local", "--keep-helpers-as-v2",
		"--non-interactive", "--json",
	}, cliDeps{
		Stdout: &stdout,
		Stderr: &stderr,
		Env:    newTestEnv(t, nil),
	})
	if code != exitOK {
		t.Fatalf("组合 --rehome-legacy-stores 与 --keep-helpers-as-v2 应通过: code=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}
	var rep wizard.ConfigReportJSON
	if err := jsonv2.Unmarshal(stdout.Bytes(), &rep); err != nil || !rep.OK || rep.HasBlocking || rep.SecretMigrationsCount != 2 {
		t.Fatalf("组合策略报告异常: err=%v rep=%+v", err, rep)
	}
}

func TestCLI_RelativePathsAnchoredToWorkDir(t *testing.T) {
	defer goleak.VerifyNone(t)

	root := t.TempDir()
	workSub := filepath.Join(root, "work")
	oldSub := filepath.Join(root, "old")
	if err := os.MkdirAll(workSub, 0o700); err != nil {
		t.Fatalf("MkdirAll(work): %v", err)
	}
	if err := os.MkdirAll(oldSub, 0o700); err != nil {
		t.Fatalf("MkdirAll(old): %v", err)
	}
	const cfgYAML = "schema_version: 2\nhosts:\n  h1:\n    address: 192.0.2.10\nidentities:\n  i1:\n    user: ops\n    auth_type: agent\nnodes:\n  n1:\n    host_ref: h1\n    identity_ref: i1\n"
	if err := os.WriteFile(filepath.Join(workSub, "xops_config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write ./xops_config.yaml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(oldSub, "xops_config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write ../old/xops_config.yaml: %v", err)
	}
	const pbYAML = "name: rel-pb\ntargets:\n  nodes: [n1]\nsteps:\n  - name: s1\n    shell: \"echo ok\"\n"
	if err := os.WriteFile(filepath.Join(workSub, "deploy.yaml"), []byte(pbYAML), 0o600); err != nil {
		t.Fatalf("write ./deploy.yaml: %v", err)
	}

	wd := mustParseLocalDir(t, workSub)
	for _, srcArg := range []string{"./xops_config.yaml", "../old/xops_config.yaml"} {
		var out, errBuf bytes.Buffer
		code := runCLI(context.Background(), []string{"plan", "--source", srcArg, "--target-dir", "./v2-out", "--json"}, cliDeps{
			Stdout: &out, Stderr: &errBuf, WorkDir: wd, Env: newTestEnv(t, nil),
		})
		if code != exitOK {
			t.Fatalf("相对路径 %q 失败: code=%d out=%s err=%s", srcArg, code, out.String(), errBuf.String())
		}
	}

	var pbOut, pbErr bytes.Buffer
	pbCode := runCLI(context.Background(), []string{"playbook", "./deploy.yaml", "-o", "./out.yaml"}, cliDeps{
		Stdout: &pbOut, Stderr: &pbErr, WorkDir: wd, Env: newTestEnv(t, nil),
	})
	if pbCode != exitOK {
		t.Fatalf("playbook 相对路径失败: code=%d out=%s err=%s", pbCode, pbOut.String(), pbErr.String())
	}
	rawOut, err := os.ReadFile(filepath.Join(workSub, "out.yaml"))
	if err != nil {
		t.Fatalf("未在 WorkDir 下写出 ./out.yaml: %v", err)
	}
	if pb := decodeV2PlaybookStrict(t, rawOut); pb.Steps().Len() != 1 {
		t.Fatalf("相对路径写出 Playbook 校验异常: steps=%d", pb.Steps().Len())
	}
}

func TestClassifyCLIErrorCode_DelegatesSharedCoreSentinels(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		err  error
		want string
	}{
		{legacyschema.ErrLegacySchemaV1Unsupported, "legacy_schema_v1_unsupported"},
		{wizard.ErrCanceled, "migration_canceled"},
		{ports.ErrInteractionCanceled, "migration_canceled"},
		{apply.ErrDryLoadFailed, "dry_load_failed"},
		{errCLIUsage, "usage_error"},
		{ports.ErrNotFound, "not_found"},
		{ports.ErrPermissionDenied, "authorization_denied"},
		{ports.ErrSymlinkRejected, "symlink_rejected"},
		{ports.ErrCorruptData, "corrupt_data"},
		{ports.ErrLimitExceeded, "limit_exceeded"},
		{context.Canceled, "canceled"},
		{context.DeadlineExceeded, "timeout"},
		{errors.New("unclassified migrate failure"), "migration_error"},
	}
	for _, tc := range cases {
		if got := classifyCLIErrorCode(tc.err); got != tc.want {
			t.Fatalf("classifyCLIErrorCode(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func newTestEnv(t *testing.T, vars map[string]string) ports.EnvPort {
	t.Helper()
	home := t.TempDir()
	cloned := make(map[string]string, len(vars)+2)
	maps.Copy(cloned, vars)
	if _, ok := cloned["HOME"]; !ok {
		cloned["HOME"] = home
	}
	if _, ok := cloned["USERPROFILE"]; !ok {
		cloned["USERPROFILE"] = home
	}
	id, err := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "test-host",
		LocalUser: "tester",
		LocalUID:  "1000",
		HomeDir:   home,
	})
	if err != nil {
		t.Fatalf("NewLocalIdentityInfo: %v", err)
	}
	return &stubEnvPort{vars: cloned, id: id}
}

func mustParseLocalDir(t *testing.T, raw string) pathalg.LocalDir {
	t.Helper()
	d, err := pathalg.ParseLocalDir(raw)
	if err != nil {
		t.Fatalf("ParseLocalDir(%q): %v", raw, err)
	}
	return d
}

func mustParseLocalDest(t *testing.T, raw string) pathalg.LocalRootedDest {
	t.Helper()
	d, err := pathalg.ParseLocalRootedDest(raw)
	if err != nil {
		t.Fatalf("ParseLocalRootedDest(%q): %v", raw, err)
	}
	return d
}
