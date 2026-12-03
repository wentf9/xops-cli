package clikit_test

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestRuntime_EffectiveJSONForSpec_PrecedenceAndIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)

	sftpLS, ok := clispec.Lookup("sftp", "ls")
	if !ok {
		t.Fatal("clispec.Lookup(sftp, ls) 必须命中")
	}
	var nilRT *clikit.Runtime
	globalOnRT := &clikit.Runtime{Global: clikit.CommonFlags{JSON: true}}
	globalOffRT := &clikit.Runtime{}
	preOnRT := &clikit.Runtime{Global: clikit.CommonFlags{JSON: false}, PreScannedJSON: algebraic.Some(true)}
	preOffRT := &clikit.Runtime{Global: clikit.CommonFlags{JSON: true}, PreScannedJSON: algebraic.Some(false)}

	cases := []struct {
		name string
		rt   *clikit.Runtime
		spec cliflag.CommandSpec
		args []string
		want bool
	}{
		{"global_true_overridden_by_json_false", globalOnRT, clispec.SSH(), []string{"--json=false", "--badflag"}, false},
		{"global_true_overridden_after_target", globalOnRT, clispec.SSH(), []string{"node1", "--json=false", "--badflag"}, false},
		{"global_true_fallback_without_explicit_json", globalOnRT, clispec.SSH(), []string{"--badflag"}, true},
		{"global_false_enabled_by_json", globalOffRT, clispec.SSH(), []string{"--json", "--badflag"}, true},
		{"last_json_wins_false", globalOffRT, clispec.SSH(), []string{"--json", "--json=false", "--badflag"}, false},
		{"prescanned_true_beats_local_false", preOnRT, clispec.SSH(), []string{"--json=false", "--badflag"}, true},
		{"prescanned_false_beats_global_and_local_true", preOffRT, clispec.SSH(), []string{"--json", "--badflag"}, false},
		{"nil_runtime_explicit_true", nilRT, clispec.SSH(), []string{"--json", "--badflag"}, true},
		{"nil_runtime_explicit_false", nilRT, clispec.SSH(), []string{"--json=false", "--badflag"}, false},
		{"nil_runtime_unset_returns_false", nilRT, clispec.SSH(), []string{"--badflag"}, false},
		{"dash_isolates_json_true", globalOffRT, clispec.SSH(), []string{"--", "--json"}, false},
		{"dash_isolates_json_false_keeps_global_true", globalOnRT, clispec.SSH(), []string{"--", "--json=false"}, true},
		{"dash_after_target_isolates_json_false", globalOnRT, clispec.SSH(), []string{"node1", "--", "echo", "--json=false"}, true},
		{"remote_cmd_isolates_json_true", globalOffRT, clispec.SSH(), []string{"node1", "echo", "--json"}, false},
		{"short_value_flag_shadows_json", globalOffRT, clispec.SSH(), []string{"-l", "--json", "web"}, false},
		{"long_value_flag_shadows_json", globalOffRT, clispec.SSH(), []string{"--user", "--json", "web"}, false},
		{"long_value_flag_shadows_json_false", globalOnRT, clispec.SSH(), []string{"--user", "--json=false", "web"}, true},
		{"leaf_value_flag_shadows_json", globalOffRT, sftpLS, []string{"--sftp-server", "--json", "web", "/tmp"}, false},
		{"invalid_zero_spec_fails_closed_off", globalOffRT, cliflag.CommandSpec{}, []string{"--json"}, false},
		{"invalid_zero_spec_falls_back_to_global", globalOnRT, cliflag.CommandSpec{}, []string{"--json=false"}, true},
	}

	for _, tc := range cases {
		if got := tc.rt.EffectiveJSONForSpec(tc.spec, tc.args); got != tc.want {
			t.Errorf("case %s: EffectiveJSONForSpec(%q, %v) got=%v want=%v", tc.name, tc.spec.Name, tc.args, got, tc.want)
		}
	}
}

func TestResolveHelpCommon_ValidAndErrorMatrix(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertResolveHelpCommonValidCases(t)
	assertResolveHelpCommonErrorCases(t)
}

func assertResolveHelpCommonValidCases(t *testing.T) {
	t.Helper()
	baseWithFields := clikit.CommonFlags{
		JSON:         true,
		JSONExplicit: algebraic.Some(true),
		Policy:       engine.PolicyProfileStrictAgent,
		Locale:       algebraic.Some(domi18n.LocaleZh),
		DNSServers:   []string{"1.1.1.1:53"},
	}
	cases := []struct {
		name     string
		spec     cliflag.CommandSpec
		args     []string
		base     clikit.CommonFlags
		wantLoc  algebraic.Option[domi18n.Locale]
		wantJSON bool
		wantExp  algebraic.Option[bool]
	}{
		{
			name:    "help_then_badflag",
			spec:    clispec.SSH(),
			args:    []string{"-h", "--badflag"},
			wantLoc: algebraic.None[domi18n.Locale](),
			wantExp: algebraic.None[bool](),
		},
		{
			name:    "lang_zh_then_help",
			spec:    clispec.SSH(),
			args:    []string{"--lang", "zh", "-h"},
			wantLoc: algebraic.Some(domi18n.LocaleZh),
			wantExp: algebraic.None[bool](),
		},
		{
			name:    "help_then_lang_zh",
			spec:    clispec.SSH(),
			args:    []string{"-h", "--lang", "zh"},
			wantLoc: algebraic.Some(domi18n.LocaleZh),
			wantExp: algebraic.None[bool](),
		},
		{
			name:    "target_then_help_then_lang_zh",
			spec:    clispec.SSH(),
			args:    []string{"node1", "-h", "--lang", "zh"},
			wantLoc: algebraic.Some(domi18n.LocaleZh),
			wantExp: algebraic.None[bool](),
		},
		{
			name:    "lang_last_wins_across_help",
			spec:    clispec.SSH(),
			args:    []string{"--lang", "zh", "-h", "--lang", "en"},
			wantLoc: algebraic.Some(domi18n.LocaleEn),
			wantExp: algebraic.None[bool](),
		},
		{
			name:    "dash_isolates_remote_help_and_invalid_lang",
			spec:    clispec.SSH(),
			args:    []string{"node1", "--", "echo", "-h", "--lang", "fr"},
			wantLoc: algebraic.None[domi18n.Locale](),
			wantExp: algebraic.None[bool](),
		},
		{
			name:     "json_false_before_help_overrides_base",
			spec:     clispec.SSH(),
			args:     []string{"--json=false", "-h"},
			base:     baseWithFields,
			wantLoc:  algebraic.Some(domi18n.LocaleZh),
			wantJSON: false,
			wantExp:  algebraic.Some(false),
		},
		{
			name:     "preserves_base_when_no_lang_or_json_in_args",
			spec:     clispec.SSH(),
			args:     []string{"-h"},
			base:     baseWithFields,
			wantLoc:  algebraic.Some(domi18n.LocaleZh),
			wantJSON: true,
			wantExp:  algebraic.Some(true),
		},
		{
			name:    "optional_subcommand_help_then_lang_zh",
			spec:    clispec.Tunnel(),
			args:    []string{"-p", "2222", "help", "--lang", "zh"},
			wantLoc: algebraic.Some(domi18n.LocaleZh),
			wantExp: algebraic.None[bool](),
		},
	}

	for _, tc := range cases {
		got, err := clikit.ResolveHelpCommon(tc.spec, tc.args, tc.base)
		if err != nil {
			t.Errorf("case %s: 期望成功，实际 err=%v", tc.name, err)
			continue
		}
		if !got.ShowHelp || got.Locale != tc.wantLoc || got.JSON != tc.wantJSON || got.JSONExplicit != tc.wantExp {
			t.Errorf("case %s: 结果失配 got=%+v wantLoc=%v wantJSON=%v wantExp=%v",
				tc.name, got, tc.wantLoc, tc.wantJSON, tc.wantExp)
		}
		if got.Policy != tc.base.Policy || !slices.Equal(got.DNSServers, tc.base.DNSServers) {
			t.Errorf("case %s: base 字段不应丢失 gotPolicy=%v gotDNS=%v", tc.name, got.Policy, got.DNSServers)
		}
	}
}

func assertResolveHelpCommonErrorCases(t *testing.T) {
	t.Helper()
	errCases := []struct {
		name string
		spec cliflag.CommandSpec
		args []string
	}{
		{"help_then_invalid_lang", clispec.SSH(), []string{"-h", "--lang", "fr"}},
		{"invalid_lang_then_help", clispec.SSH(), []string{"--lang", "fr", "-h"}},
		{"help_then_missing_lang_value", clispec.SSH(), []string{"-h", "--lang"}},
		{"valid_lang_then_help_then_invalid_lang", clispec.SSH(), []string{"--lang", "zh", "-h", "--lang", "fr"}},
		{"optional_subcommand_help_invalid_lang", clispec.Tunnel(), []string{"-p", "2222", "help", "--lang", "fr"}},
	}

	base := clikit.CommonFlags{Locale: algebraic.Some(domi18n.LocaleZh)}
	for _, tc := range errCases {
		got, err := clikit.ResolveHelpCommon(tc.spec, tc.args, base)
		if !errors.Is(err, clikit.ErrUsage) {
			t.Errorf("case %s: 期望 ErrUsage，实际 got=%+v err=%v", tc.name, got, err)
		}
		if got.ShowHelp || got.Locale.IsSome() || got.JSON || got.JSONExplicit.IsSome() {
			t.Errorf("case %s: 失败时应返回零值 CommonFlags，实际=%+v", tc.name, got)
		}
	}

	gotZero, zeroErr := clikit.ResolveHelpCommon(cliflag.CommandSpec{}, []string{"-h"}, base)
	if zeroErr == nil || !strings.Contains(zeroErr.Error(), "stop_policy") {
		t.Errorf("zero_spec_fails_closed: 期望 stop_policy 非法错误，实际 got=%+v err=%v", gotZero, zeroErr)
	}
	if gotZero.ShowHelp || gotZero.Locale.IsSome() || gotZero.JSON || gotZero.JSONExplicit.IsSome() {
		t.Errorf("zero_spec_fails_closed: 失败时应返回零值 CommonFlags，实际=%+v", gotZero)
	}
}

func TestRuntime_PrepareSubcommand_HelpBranchErrorsAndLocalization(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	assertPrepareSubcommandHelpInvalidLangErrors(t, cat)
	assertPrepareSubcommandHelpLocalization(t, cat)
}

func assertPrepareSubcommandHelpInvalidLangErrors(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	cases := []struct {
		name       string
		globalJSON bool
		args       []string
		wantJSON   bool
	}{
		{"short_help_invalid_lang_text", false, []string{"-h", "--lang", "fr"}, false},
		{"help_word_invalid_lang_text", false, []string{"help", "--lang", "fr"}, false},
		{"short_help_invalid_lang_json", false, []string{"-h", "--lang", "fr", "--json"}, true},
		{"help_word_invalid_lang_json", false, []string{"help", "--lang", "fr", "--json"}, true},
		{"global_json_overridden_before_short_help", true, []string{"--json=false", "-h", "--lang", "fr"}, false},
		{"global_json_overridden_after_short_help", true, []string{"-h", "--lang", "fr", "--json=false"}, false},
		{"global_json_overridden_after_help_word", true, []string{"help", "--lang", "fr", "--json=false"}, false},
		{"global_json_overridden_before_help_word", true, []string{"--json=false", "help", "--lang", "fr"}, false},
		{"prefix_zh_not_leaked_on_invalid_trailing_lang", false, []string{"--lang", "zh", "-h", "--lang", "fr"}, false},
	}

	for _, tc := range cases {
		var out, errBuf bytes.Buffer
		rt := &clikit.Runtime{
			Stdout:    &out,
			Stderr:    &errBuf,
			Catalog:   cat,
			Localizer: cat.For(domi18n.LocaleEn),
			Global:    clikit.CommonFlags{JSON: tc.globalJSON},
		}
		helpCalled := false
		d := rt.PrepareSubcommand("mux", tc.args, func(loc *i18n.Localizer) string {
			helpCalled = true
			return loc.T(i18n.KeyCLIHelpMux)
		})
		if !d.Handled || d.ExitCode != clikit.ExitUsage || helpCalled {
			t.Errorf("case %s: 期望 Handled=true ExitUsage 且不渲染帮助: dispatch=%+v helpCalled=%v", tc.name, d, helpCalled)
			continue
		}
		assertHelpErrorFormat(t, tc.name, tc.wantJSON, out.String(), errBuf.String())
	}
}

func assertHelpErrorFormat(t *testing.T, name string, wantJSON bool, stdout, stderr string) {
	t.Helper()
	if wantJSON {
		if stderr != "" {
			t.Errorf("case %s: JSON 错误模式 stderr 应为空，实际=%q", name, stderr)
		}
		var env clikit.ErrorEnvelope
		if err := jsonv2.Unmarshal([]byte(stdout), &env); err != nil {
			t.Errorf("case %s: stdout 非合法 JSON ErrorEnvelope: %v raw=%q", name, err, stdout)
			return
		}
		if env.OK || env.ExitCode != clikit.ExitUsage || env.ErrorCode != "usage_error" || !strings.Contains(env.Error, "--lang") {
			t.Errorf("case %s: JSON ErrorEnvelope 失配: %+v", name, env)
		}
		return
	}
	if stdout != "" {
		t.Errorf("case %s: 纯文本错误模式 stdout 应为空，实际=%q", name, stdout)
	}
	if !strings.Contains(stderr, "--lang") || !strings.Contains(stderr, "fr") {
		t.Errorf("case %s: 纯文本 stderr 应包含 --lang 与非法值 fr，实际=%q", name, stderr)
	}
}

func assertPrepareSubcommandHelpLocalization(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	zhHelp := cat.For(domi18n.LocaleZh).T(i18n.KeyCLIHelpMux)
	enHelp := cat.For(domi18n.LocaleEn).T(i18n.KeyCLIHelpMux)
	if zhHelp == enHelp {
		t.Fatal("KeyCLIHelpMux 中英文文案应可区分")
	}

	cases := []struct {
		name      string
		initLoc   domi18n.Locale
		args      []string
		wantLoc   domi18n.Locale
		wantText  string
		globalLoc algebraic.Option[domi18n.Locale]
	}{
		{"help_word_lang_zh", domi18n.LocaleEn, []string{"help", "--lang", "zh"}, domi18n.LocaleZh, zhHelp, algebraic.None[domi18n.Locale]()},
		{"short_help_lang_zh", domi18n.LocaleEn, []string{"-h", "--lang", "zh"}, domi18n.LocaleZh, zhHelp, algebraic.None[domi18n.Locale]()},
		{"lang_zh_then_help_then_lang_en", domi18n.LocaleZh, []string{"--lang", "zh", "help", "--lang", "en"}, domi18n.LocaleEn, enHelp, algebraic.None[domi18n.Locale]()},
		{"help_dash_isolates_invalid_lang", domi18n.LocaleEn, []string{"help", "--", "--lang", "fr"}, domi18n.LocaleEn, enHelp, algebraic.None[domi18n.Locale]()},
		{"empty_args_keeps_global_zh", domi18n.LocaleZh, nil, domi18n.LocaleZh, zhHelp, algebraic.Some(domi18n.LocaleZh)},
	}

	for _, tc := range cases {
		var out, errBuf bytes.Buffer
		rt := &clikit.Runtime{
			Stdout:    &out,
			Stderr:    &errBuf,
			Catalog:   cat,
			Localizer: cat.For(tc.initLoc),
			Global:    clikit.CommonFlags{Locale: tc.globalLoc},
		}
		var seenLoc domi18n.Locale
		d := rt.PrepareSubcommand("mux", tc.args, func(loc *i18n.Localizer) string {
			seenLoc = loc.Locale()
			return loc.T(i18n.KeyCLIHelpMux)
		})
		if !d.Handled || d.ExitCode != clikit.ExitOK || errBuf.Len() != 0 {
			t.Errorf("case %s: 期望 ExitOK 且无 stderr: dispatch=%+v stderr=%q", tc.name, d, errBuf.String())
			continue
		}
		if seenLoc != tc.wantLoc || out.String() != tc.wantText {
			t.Errorf("case %s: 渲染语言失配 seenLoc=%s wantLoc=%s", tc.name, seenLoc, tc.wantLoc)
		}
		if rt.EffectiveLocale() != tc.initLoc {
			t.Errorf("case %s: PrepareSubcommand 不得修改原 Runtime 语言: got=%s want=%s", tc.name, rt.EffectiveLocale(), tc.initLoc)
		}
	}
}
