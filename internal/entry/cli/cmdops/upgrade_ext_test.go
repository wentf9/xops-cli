package cmdops_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdops"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func newUpgradeTestRT(t *testing.T, loc domi18n.Locale, runner clikit.UpgradeRunner) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	var out, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:     strings.NewReader(""),
		Stdout:    &out,
		Stderr:    &errBuf,
		Catalog:   cat,
		Localizer: cat.For(loc),
		Hooks: clikit.SubEntryHooks{
			RunUpgrade: runner,
		},
	}
	return rt, &out, &errBuf
}

func TestRunUpgrade_HelpAndArgumentValidation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	called := false
	spy := func(context.Context, clikit.UpgradeRequest) (clikit.UpgradeResult, error) {
		called = true
		return clikit.UpgradeResult{}, nil
	}

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--help"}, "xops upgrade [flags]"},
		{[]string{"-h", "--lang", "zh"}, "xops upgrade [选项]"},
	} {
		rt, out, errBuf := newUpgradeTestRT(t, domi18n.LocaleEn, spy)
		if code := cmdops.RunUpgrade(ctx, rt, tc.args); code != clikit.ExitOK || errBuf.Len() != 0 || !strings.Contains(out.String(), tc.want) || strings.Contains(out.String(), "--with-migrate") {
			t.Fatalf("args=%v: code=%d out=%q err=%q", tc.args, code, out.String(), errBuf.String())
		}
	}
	if called {
		t.Fatal("--help must never invoke RunUpgrade hook")
	}

	assertUpgradeUsageErrors(t, ctx, spy)
	if called {
		t.Fatal("syntax validation errors must fail before invoking RunUpgrade hook")
	}

	rtNil, _, errNil := newUpgradeTestRT(t, domi18n.LocaleEn, nil)
	if code := cmdops.RunUpgrade(ctx, rtNil, nil); code != clikit.ExitGeneral || !strings.Contains(errNil.String(), "RunUpgrade") {
		t.Fatalf("nil hook expected ExitGeneral, got code=%d err=%q", code, errNil.String())
	}
}

func assertUpgradeUsageErrors(t *testing.T, ctx context.Context, spy clikit.UpgradeRunner) {
	t.Helper()
	badArgs := [][]string{
		{"extra"},
		{"--unknown"},
		{"--with-migrate"},
		{"--policy", "strict_agent"},
		{"--version", "   "},
		{"--version", "not-a-semver"},
		{"--version", "v01.2.3"},
		{"--version", "v1.2"},
		{"--repo", ""},
		{"--repo", "noslash"},
		{"--repo", "a/b/c"},
		{"--repo", "../evil"},
	}
	for _, args := range badArgs {
		rt, _, errBuf := newUpgradeTestRT(t, domi18n.LocaleEn, spy)
		if code := cmdops.RunUpgrade(ctx, rt, args); code != clikit.ExitUsage || errBuf.Len() == 0 {
			t.Fatalf("args=%v: expected ExitUsage, got code=%d err=%q", args, code, errBuf.String())
		}
	}
	for _, args := range [][]string{{"--version", "bad-ver", "--json"}, {"--repo", "badrepo", "--json"}} {
		rt, out, errBuf := newUpgradeTestRT(t, domi18n.LocaleEn, spy)
		if code := cmdops.RunUpgrade(ctx, rt, args); code != clikit.ExitUsage || errBuf.Len() != 0 {
			t.Fatalf("args=%v: expected ExitUsage JSON, got code=%d out=%q err=%q", args, code, out.String(), errBuf.String())
		}
		var env clikit.ErrorEnvelope
		if err := jsonv2.Unmarshal(out.Bytes(), &env); err != nil || env.OK || env.ExitCode != clikit.ExitUsage || env.ErrorCode != "usage_error" {
			t.Fatalf("args=%v: expected usage_error envelope, got err=%v env=%+v raw=%q", args, err, env, out.String())
		}
	}
}

func makeFakeUpgradeRunner(gotReq *clikit.UpgradeRequest) clikit.UpgradeRunner {
	return func(_ context.Context, req clikit.UpgradeRequest) (clikit.UpgradeResult, error) {
		*gotReq = req
		if req.CheckOnly {
			return clikit.UpgradeResult{
				Action:                "check",
				Channel:               "homebrew",
				CurrentVersion:        "v2.0.0",
				TargetVersion:         "v2.1.0",
				UpdateAvailable:       true,
				Repo:                  "wentf9/xops-cli",
				BinaryPath:            "/opt/homebrew/Cellar/xops/2.0.0/bin/xops",
				AssetName:             "xops-darwin-arm64.tar.gz",
				SHA256:                strings.Repeat("a", 64),
				ReleaseURL:            "https://github.com/wentf9/xops-cli/releases/tag/v2.1.0",
				PackageManagerCommand: "brew upgrade wentf9/tap/xops",
			}, nil
		}
		if req.Version == "v2.0.0" {
			return clikit.UpgradeResult{
				Action:         "up_to_date",
				Channel:        "script",
				CurrentVersion: "v2.0.0",
				TargetVersion:  "v2.0.0",
				Repo:           "wentf9/xops-cli",
			}, nil
		}
		return clikit.UpgradeResult{
			Action:          "upgraded",
			Channel:         "script",
			CurrentVersion:  "v2.0.0",
			TargetVersion:   "v2.1.0",
			UpdateAvailable: true,
			Repo:            req.Repo,
			BinaryPath:      "/home/u/.local/bin/xops",
			AssetName:       "xops-linux-amd64.tar.gz",
			SHA256:          strings.Repeat("b", 64),
			ReleaseURL:      "https://github.com/wentf9/xops-cli/releases/tag/v2.1.0",
		}, nil
	}
}

func TestRunUpgrade_CheckUpToDateAndUpgradedBilingualAndJSON(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var gotReq clikit.UpgradeRequest
	runner := makeFakeUpgradeRunner(&gotReq)

	rtChkEn, outChkEn, _ := newUpgradeTestRT(t, domi18n.LocaleEn, runner)
	if code := cmdops.RunUpgrade(ctx, rtChkEn, []string{"--check"}); code != clikit.ExitOK {
		t.Fatalf("--check EN failed: code=%d", code)
	}
	if !strings.Contains(outChkEn.String(), "Update available: v2.0.0 -> v2.1.0") || !strings.Contains(outChkEn.String(), "brew upgrade wentf9/tap/xops") {
		t.Fatalf("--check EN text mismatch: %q", outChkEn.String())
	}

	rtChkZh, outChkZh, _ := newUpgradeTestRT(t, domi18n.LocaleZh, runner)
	if code := cmdops.RunUpgrade(ctx, rtChkZh, []string{"--check", "--json"}); code != clikit.ExitOK {
		t.Fatalf("--check --json failed: code=%d", code)
	}
	var chkView clikit.UpgradeResult
	if err := jsonv2.Unmarshal(outChkZh.Bytes(), &chkView); err != nil || chkView.Action != "check" || chkView.PackageManagerCommand != "brew upgrade wentf9/tap/xops" {
		t.Fatalf("--check --json mismatch: err=%v view=%+v raw=%q", err, chkView, outChkZh.String())
	}
	assertUpgradeJSON11Fields(t, outChkZh.Bytes())

	rtSame, outSame, _ := newUpgradeTestRT(t, domi18n.LocaleZh, runner)
	if code := cmdops.RunUpgrade(ctx, rtSame, []string{"--version", "v2.0.0"}); code != clikit.ExitOK || !strings.Contains(outSame.String(), "已是最新版本") {
		t.Fatalf("up_to_date ZH mismatch: code=%d out=%q", code, outSame.String())
	}

	rtUp, outUp, _ := newUpgradeTestRT(t, domi18n.LocaleZh, runner)
	if code := cmdops.RunUpgrade(ctx, rtUp, []string{"--version", "v2.1.0", "--repo", "org/xops", "--force"}); code != clikit.ExitOK {
		t.Fatalf("upgrade ZH failed: code=%d", code)
	}
	if gotReq.Version != "v2.1.0" || gotReq.Repo != "org/xops" || !gotReq.Force {
		t.Fatalf("request flags not forwarded: %+v", gotReq)
	}
	if !strings.Contains(outUp.String(), "已完成 xops 升级") || strings.Contains(outUp.String(), "xops-migrate") {
		t.Fatalf("upgrade ZH text mismatch: %q", outUp.String())
	}
}

func assertUpgradeJSON11Fields(t *testing.T, raw []byte) {
	t.Helper()
	var fields map[string]any
	if err := jsonv2.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("unmarshal upgrade JSON: %v (raw=%q)", err, string(raw))
	}
	wantKeys := []string{
		"action", "channel", "current_version", "target_version",
		"update_available", "repo", "binary_path", "asset_name",
		"sha256", "release_url", "package_manager_command",
	}
	if len(fields) != len(wantKeys) {
		t.Fatalf("upgrade JSON field count=%d want=%d (raw=%q)", len(fields), len(wantKeys), string(raw))
	}
	for _, k := range wantKeys {
		if _, ok := fields[k]; !ok {
			t.Fatalf("upgrade JSON missing key %q (raw=%q)", k, string(raw))
		}
	}
}

func TestRunUpgrade_ManagedExternallyAndRuntimeErrorExitCodes(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	managedRunner := func(context.Context, clikit.UpgradeRequest) (clikit.UpgradeResult, error) {
		return clikit.UpgradeResult{
			Action:                "managed_externally",
			Channel:               "homebrew",
			CurrentVersion:        "v2.0.0",
			Repo:                  "wentf9/xops-cli",
			BinaryPath:            "/opt/homebrew/Cellar/xops/2.0.0/bin/xops",
			PackageManagerCommand: "brew upgrade wentf9/tap/xops",
		}, i18n.EF(i18n.Sentinel(i18n.KeyHostUpdaterManagedByPM), i18n.KeyHostUpdaterManagedHint, i18n.Str("channel", "homebrew"), i18n.BoundStr("command", "brew upgrade wentf9/tap/xops"))
	}

	rtTxt, outTxt, errTxt := newUpgradeTestRT(t, domi18n.LocaleZh, managedRunner)
	if code := cmdops.RunUpgrade(ctx, rtTxt, nil); code != clikit.ExitGeneral || outTxt.Len() != 0 || !strings.Contains(errTxt.String(), "brew upgrade wentf9/tap/xops") {
		t.Fatalf("managed text mismatch: code=%d out=%q err=%q", code, outTxt.String(), errTxt.String())
	}

	rtJSON, outJSON, errJSON := newUpgradeTestRT(t, domi18n.LocaleEn, managedRunner)
	if code := cmdops.RunUpgrade(ctx, rtJSON, []string{"--json"}); code != clikit.ExitGeneral || errJSON.Len() != 0 {
		t.Fatalf("managed JSON mismatch: code=%d out=%q err=%q", code, outJSON.String(), errJSON.String())
	}
	var mgdView clikit.UpgradeResult
	if err := jsonv2.Unmarshal(outJSON.Bytes(), &mgdView); err != nil || mgdView.Action != "managed_externally" || mgdView.PackageManagerCommand != "brew upgrade wentf9/tap/xops" {
		t.Fatalf("managed JSON payload mismatch: err=%v view=%+v raw=%q", err, mgdView, outJSON.String())
	}

	failRunner := func(context.Context, clikit.UpgradeRequest) (clikit.UpgradeResult, error) {
		return clikit.UpgradeResult{}, i18n.Sentinel(i18n.KeyHostUpdaterDevBuildGuard)
	}
	rtFail, outFail, errFail := newUpgradeTestRT(t, domi18n.LocaleEn, failRunner)
	if code := cmdops.RunUpgrade(ctx, rtFail, []string{"--json"}); code != clikit.ExitGeneral || errFail.Len() != 0 {
		t.Fatalf("fail JSON mismatch: code=%d out=%q err=%q", code, outFail.String(), errFail.String())
	}
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(outFail.Bytes(), &env); err != nil || env.OK || env.ExitCode != clikit.ExitGeneral {
		t.Fatalf("fail JSON ErrorEnvelope mismatch: err=%v env=%+v", err, env)
	}

	usageRunner := func(context.Context, clikit.UpgradeRequest) (clikit.UpgradeResult, error) {
		return clikit.UpgradeResult{}, i18n.EF(clikit.ErrUsage, i18n.KeyHostUpdaterInvalidVersion, i18n.BoundStr("version", "bad"))
	}
	rtUsage, outUsage, errUsage := newUpgradeTestRT(t, domi18n.LocaleEn, usageRunner)
	if code := cmdops.RunUpgrade(ctx, rtUsage, []string{"--json"}); code != clikit.ExitUsage || errUsage.Len() != 0 {
		t.Fatalf("hook ErrUsage mismatch: code=%d out=%q err=%q", code, outUsage.String(), errUsage.String())
	}
	var usageEnv clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(outUsage.Bytes(), &usageEnv); err != nil || usageEnv.ErrorCode != "usage_error" || usageEnv.ExitCode != clikit.ExitUsage {
		t.Fatalf("hook ErrUsage envelope mismatch: err=%v env=%+v", err, usageEnv)
	}
}

func TestRunUpgrade_CheckHintsForScriptPinnedAndUnknownChannels(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	cases := []struct {
		name      string
		loc       domi18n.Locale
		channel   string
		curVer    string
		args      []string
		wantSub   string
		forbidSub string
	}{
		{"unknown_en", domi18n.LocaleEn, "unknown", "v2.0.0", []string{"--check"}, "--force", "Run 'xops upgrade'"},
		{"unknown_zh", domi18n.LocaleZh, "unknown", "v2.0.0", []string{"--check"}, "--force", "运行 'xops upgrade'"},
		{
			"script_pinned_en", domi18n.LocaleEn, "script", "v2.0.0",
			[]string{"--check", "--version", "2.3.0", "--repo", "org/xops"},
			"Run 'xops upgrade --version v2.3.0 --repo org/xops' to install v2.3.0.", "",
		},
		{"script_default_en", domi18n.LocaleEn, "script", "v2.0.0", []string{"--check"}, "Run 'xops upgrade' to install v2.1.0.", ""},
		{"script_dev_en", domi18n.LocaleEn, "script", "dev", []string{"--check"}, "Run 'xops upgrade --force' to install v2.1.0.", "Run 'xops upgrade'"},
		{"script_dev_zh", domi18n.LocaleZh, "script", "dev", []string{"--check"}, "运行 'xops upgrade --force' 以安装 v2.1.0。", "运行 'xops upgrade'"},
		{"script_dirty_en", domi18n.LocaleEn, "script", "v2.0.0-dirty", []string{"--check"}, "Run 'xops upgrade --force' to install v2.1.0.", "Run 'xops upgrade'"},
		{"script_plus_dirty_en", domi18n.LocaleEn, "script", "v2.0.0+dirty", []string{"--check"}, "Run 'xops upgrade --force' to install v2.1.0.", "Run 'xops upgrade'"},
		{"script_git_describe_en", domi18n.LocaleEn, "script", "v0.17.0-4-g81f2dcb9", []string{"--check"}, "Run 'xops upgrade --force' to install v2.1.0.", "Run 'xops upgrade'"},
		{"script_git_describe_zh", domi18n.LocaleZh, "script", "v0.17.0-4-g81f2dcb9", []string{"--check"}, "运行 'xops upgrade --force' 以安装 v2.1.0。", "运行 'xops upgrade'"},
		{"script_go_pseudo_en", domi18n.LocaleEn, "script", "v0.17.1-0.20261211075303-81f2dcb91234", []string{"--check"}, "Run 'xops upgrade --force' to install v2.1.0.", "Run 'xops upgrade'"},
		{"script_bare_hash_en", domi18n.LocaleEn, "script", "81f2dcb9", []string{"--check"}, "Run 'xops upgrade --force' to install v2.1.0.", "Run 'xops upgrade'"},
		{"script_dev_repo_en", domi18n.LocaleEn, "script", "dev", []string{"--check", "--repo", "org/xops"}, "Run 'xops upgrade --force --repo org/xops' to install v2.1.0.", ""},
		{"script_dirty_pinned_en", domi18n.LocaleEn, "script", "v2.0.0-dirty", []string{"--check", "--version", "2.3.0"}, "Run 'xops upgrade --version v2.3.0' to install v2.3.0.", "--force"},
	}
	for _, tc := range cases {
		rt, out, _ := newUpgradeTestRT(t, tc.loc, makeUpgradeCheckChannelRunner(tc.channel, tc.curVer))
		if code := cmdops.RunUpgrade(ctx, rt, tc.args); code != clikit.ExitOK {
			t.Fatalf("%s failed: code=%d", tc.name, code)
		}
		if !strings.Contains(out.String(), tc.wantSub) || (tc.forbidSub != "" && strings.Contains(out.String(), tc.forbidSub)) {
			t.Fatalf("%s hint mismatch: %q", tc.name, out.String())
		}
	}
}

func makeUpgradeCheckChannelRunner(channel, curVer string) clikit.UpgradeRunner {
	return func(_ context.Context, req clikit.UpgradeRequest) (clikit.UpgradeResult, error) {
		target := "v2.1.0"
		if req.Version != "" {
			target = "v" + strings.TrimPrefix(req.Version, "v")
		}
		repo := "wentf9/xops-cli"
		if req.Repo != "" {
			repo = req.Repo
		}
		return clikit.UpgradeResult{
			Action:          "check",
			Channel:         channel,
			CurrentVersion:  curVer,
			TargetVersion:   target,
			UpdateAvailable: true,
			Repo:            repo,
		}, nil
	}
}
