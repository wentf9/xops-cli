package cliflag_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type colorPreScanCase struct {
	name       string
	args       []string
	wantColor  algebraic.Option[termstyle.Mode]
	wantJSON   bool
	wantLocale algebraic.Option[domi18n.Locale]
	wantErrID  domi18n.MessageID
	wantBadMod bool
}

func TestPreScan_ColorMatrix(t *testing.T) {
	root := testRootSpec()
	cases := append(colorPreScanValidAndIsolationCases(), colorPreScanErrorAndParityCases()...)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := cliflag.PreScan(root, tc.args)
			best := cliflag.PreScanBestEffort(root, tc.args)
			assertColorPreScanCase(t, tc, res, err, best)
		})
	}
}

func colorPreScanValidAndIsolationCases() []colorPreScanCase {
	noneColor := algebraic.None[termstyle.Mode]()
	noneLoc := algebraic.None[domi18n.Locale]()
	someAlways := algebraic.Some(termstyle.ModeAlways)
	someNever := algebraic.Some(termstyle.ModeNever)
	someAuto := algebraic.Some(termstyle.ModeAuto)

	return []colorPreScanCase{
		{"eq_always", []string{"--color=always", "hosts", "profiles", "ls"}, someAlways, false, noneLoc, "", false},
		{"space_never", []string{"--color", "never", "hosts", "profiles", "ls"}, someNever, false, noneLoc, "", false},
		{"upper_auto", []string{"hosts", "profiles", "ls", "--color", "AUTO"}, someAuto, false, noneLoc, "", false},
		{"trimmed_mixed_case", []string{"--color= Always ", "ssh", "web-01"}, someAlways, false, noneLoc, "", false},

		{"last_wins_always_then_never", []string{"--color=always", "hosts", "profiles", "ls", "--color=never"}, someNever, false, noneLoc, "", false},
		{"last_wins_never_then_auto", []string{"--color=never", "hosts", "profiles", "ls", "--color=auto"}, someAuto, false, noneLoc, "", false},
		{"last_wins_root_to_ssh", []string{"--color=auto", "ssh", "web-01", "--color=always"}, someAlways, false, noneLoc, "", false},
		{"last_wins_multiple_root", []string{"--color=always", "--color=never", "--color=auto", "hosts"}, someAuto, false, noneLoc, "", false},
		{"usage_error_preserves_color", []string{"hosts", "profiles", "ls", "--bad-flag", "--color=never"}, someNever, false, noneLoc, "", false},

		{"ssh_remote_ls_color_not_hijacked", []string{"ssh", "web-01", "ls", "--color=always"}, noneColor, false, noneLoc, "", false},
		{"ssh_remote_invalid_color_not_hijacked", []string{"ssh", "web-01", "ls", "--color=rainbow"}, noneColor, false, noneLoc, "", false},
		{"ssh_dash_remote_color_not_hijacked", []string{"ssh", "web-01", "--", "ls", "--color=always"}, noneColor, false, noneLoc, "", false},
		{"ssh_local_never_remote_always", []string{"--color=never", "ssh", "web-01", "ls", "--color=always"}, someNever, false, noneLoc, "", false},
		{"ssh_short_l_consumes_color_tok", []string{"ssh", "-l", "--color", "web-01"}, noneColor, false, noneLoc, "", false},
		{"ssh_short_vp_consumes_color_tok", []string{"ssh", "-vp", "--color=always", "web-01"}, noneColor, false, noneLoc, "", false},
		{"exec_dash_grep_color_not_hijacked", []string{"exec", "web-01", "--", "grep", "--color=always", "foo"}, noneColor, false, noneLoc, "", false},
		{"exec_all_dash_grep_color_not_hijacked", []string{"exec", "--all", "--", "grep", "--color=always", "ERR", "/var/log/syslog"}, noneColor, false, noneLoc, "", false},
		{"exec_nodes_remote_invalid_color_not_hijacked", []string{"exec", "--nodes", "n1", "uname", "--color=always", "--color=rainbow"}, noneColor, false, noneLoc, "", false},
		{"exec_local_never_remote_always", []string{"--color=never", "exec", "web-01", "ls", "--color=always"}, someNever, false, noneLoc, "", false},
		{"exec_all_reset_target_local_color", []string{"exec", "--all", "--all=false", "web-01", "--color=always", "uname", "--color=never"}, someAlways, false, noneLoc, "", false},
		{"exec_shell_dash_stops_color", []string{"exec", "--shell", "deploy.sh", "web-01", "--color=always", "--", "--color=never"}, someAlways, false, noneLoc, "", false},
		{"exec_shell_extra_pos_stops_color", []string{"exec", "--shell", "deploy.sh", "web-01", "arg1", "--color=always"}, noneColor, false, noneLoc, "", false},
		{"sftp_optional_sub_inherits_color", []string{"sftp", "-P", "2222", "ls", "--follow-symlinks", "--color=always", "web", "/tmp"}, someAlways, false, noneLoc, "", false},
		{"sftp_dash_stops_color", []string{"sftp", "--", "--color=always"}, noneColor, false, noneLoc, "", false},
		{"sftp_server_consumes_color_tok", []string{"sftp", "--sftp-server", "--color", "ls", "web", "/root"}, noneColor, false, noneLoc, "", false},
		{"hosts_desc_consumes_color_tok", []string{"hosts", "add-node", "--desc", "--color=always"}, noneColor, false, noneLoc, "", false},
		{"root_dash_stops_color", []string{"--", "--color=always"}, noneColor, false, noneLoc, "", false},
		{"unknown_cmd_fallback_scans_color", []string{"unknown", "--color=never"}, someNever, false, noneLoc, "", false},
		{"unknown_cmd_fallback_dash_stops_color", []string{"unknown", "--color=never", "--", "--color=always"}, someNever, false, noneLoc, "", false},

		{"root_short_help_postfix_color", []string{"-h", "--color=never"}, someNever, false, noneLoc, "", false},
		{"root_long_help_postfix_color", []string{"--help", "--color", "always"}, someAlways, false, noneLoc, "", false},
		{"root_help_topic_postfix_color", []string{"--help", "ssh", "--color=auto"}, someAuto, false, noneLoc, "", false},
		{"root_short_version_postfix_color_json", []string{"-V", "--color=never", "--json"}, someNever, true, noneLoc, "", false},
		{"root_long_version_postfix_color", []string{"--version", "--color=always"}, someAlways, false, noneLoc, "", false},
		{"root_prefix_override_after_help", []string{"--color=always", "--help", "--color=never"}, someNever, false, noneLoc, "", false},
	}
}

func colorPreScanErrorAndParityCases() []colorPreScanCase {
	noneLoc := algebraic.None[domi18n.Locale]()
	someZh := algebraic.Some(domi18n.LocaleZh)
	someAlways := algebraic.Some(termstyle.ModeAlways)
	someNever := algebraic.Some(termstyle.ModeNever)

	return []colorPreScanCase{
		{"invalid_rainbow", []string{"--color=rainbow", "hosts"}, someNever, false, noneLoc, i18n.KeyCLIInvalidFlagValue, true},
		{"invalid_empty_eq", []string{"--color=", "hosts"}, someNever, false, noneLoc, i18n.KeyCLIInvalidFlagValue, true},
		{"missing_at_root_end", []string{"--color"}, someNever, false, noneLoc, i18n.KeyCLIMissingLongValue, false},
		{"missing_at_subcmd_end", []string{"hosts", "profiles", "ls", "--color"}, someNever, false, noneLoc, i18n.KeyCLIMissingLongValue, false},
		{"invalid_then_valid_still_fail_closed", []string{"--color=rainbow", "--color=always", "hosts"}, someNever, false, noneLoc, i18n.KeyCLIInvalidFlagValue, true},
		{"valid_then_invalid_fail_closed", []string{"--color=always", "hosts", "--color=rainbow"}, someNever, false, noneLoc, i18n.KeyCLIInvalidFlagValue, true},
		{"valid_then_missing_fail_closed", []string{"--color=always", "ssh", "web-01", "--color"}, someNever, false, noneLoc, i18n.KeyCLIMissingLongValue, false},
		{"root_version_invalid_color_fail_closed", []string{"--color=always", "-V", "--color=rainbow"}, someNever, false, noneLoc, i18n.KeyCLIInvalidFlagValue, true},

		{"valid_lang_with_invalid_color_preserves_lang_and_json", []string{"--lang=zh", "--color=rainbow", "--json"}, someNever, true, someZh, i18n.KeyCLIInvalidFlagValue, true},
		{"invalid_lang_with_valid_color_preserves_color_and_json", []string{"--lang=fr", "--color=always", "--json"}, someAlways, true, noneLoc, i18n.KeyCLIInvalidFlagValue, false},
		{"invalid_lang_and_invalid_color_both_fail_closed", []string{"--lang=fr", "--color=rainbow"}, someNever, false, noneLoc, i18n.KeyCLIInvalidFlagValue, false},
		{"invalid_color_then_invalid_lang_both_fail_closed", []string{"--color=rainbow", "--lang=fr"}, someNever, false, noneLoc, i18n.KeyCLIInvalidFlagValue, true},
		{"color_consumes_following_json_as_invalid_value", []string{"--color", "--json"}, someNever, false, noneLoc, i18n.KeyCLIInvalidFlagValue, true},
	}
}

func assertColorPreScanCase(
	t *testing.T,
	tc colorPreScanCase,
	res cliflag.PreScanResult,
	err error,
	best cliflag.PreScanResult,
) {
	t.Helper()
	if res != best {
		t.Fatalf("PreScan(%v) 与 PreScanBestEffort 必须无条件值等价: res=%+v best=%+v", tc.args, res, best)
	}
	if tc.wantErrID != "" {
		assertUsageErrorID(t, tc.name, err, tc.wantErrID)
		if tc.wantBadMod && !errors.Is(err, termstyle.ErrInvalidMode) {
			t.Fatalf("%s 期望包装 termstyle.ErrInvalidMode，实际=%v", tc.name, err)
		}
	} else if err != nil {
		t.Fatalf("%s 未预期报错: %v", tc.name, err)
	} else if res.LocaleInvalid {
		t.Fatalf("%s 无错时 LocaleInvalid 必须为 false: res=%+v", tc.name, res)
	}
	if res.Color != tc.wantColor {
		t.Fatalf("%s Color got=%+v want=%+v", tc.name, res.Color, tc.wantColor)
	}
	if res.JSON != tc.wantJSON {
		t.Fatalf("%s JSON got=%v want=%v", tc.name, res.JSON, tc.wantJSON)
	}
	if res.Locale != tc.wantLocale {
		t.Fatalf("%s Locale got=%+v want=%+v", tc.name, res.Locale, tc.wantLocale)
	}
}

func TestPreScanCommand_ColorAndBestEffortParity(t *testing.T) {
	sshSpec := testSSHSpec()
	execSpec := testExecSpec()
	helpSpec := testHelpSpec()
	verSpec := testVersionSpec()

	check := func(name string, spec cliflag.CommandSpec, args []string, want algebraic.Option[termstyle.Mode], wantErrID domi18n.MessageID) {
		t.Helper()
		res, err := cliflag.PreScanCommand(spec, args)
		best := cliflag.PreScanCommandBestEffort(spec, args)
		if res != best {
			t.Fatalf("%s 双轨结果漂移: res=%+v best=%+v", name, res, best)
		}
		if wantErrID != "" {
			assertUsageErrorID(t, name, err, wantErrID)
		} else if err != nil {
			t.Fatalf("%s 未预期报错: %v", name, err)
		}
		if res.Color != want {
			t.Fatalf("%s Color got=%+v want=%+v", name, res.Color, want)
		}
	}

	check("ssh_local_color", sshSpec, []string{"--color=always", "web-01", "--color=never", "ls", "--color=auto"}, algebraic.Some(termstyle.ModeNever), "")
	check("ssh_remote_only_color", sshSpec, []string{"web-01", "ls", "--color=always"}, algebraic.None[termstyle.Mode](), "")
	check("ssh_invalid_then_valid", sshSpec, []string{"--color=bogus", "web-01", "--color=always"}, algebraic.Some(termstyle.ModeNever), i18n.KeyCLIInvalidFlagValue)
	check("exec_dash_isolated", execSpec, []string{"web-01", "--", "grep", "--color=always", "foo"}, algebraic.None[termstyle.Mode](), "")
	check("exec_missing_color", execSpec, []string{"web-01", "--color"}, algebraic.Some(termstyle.ModeNever), i18n.KeyCLIMissingLongValue)
	check("help_color", helpSpec, []string{"ssh", "--color", "AUTO"}, algebraic.Some(termstyle.ModeAuto), "")
	check("version_color", verSpec, []string{"--color=never"}, algebraic.Some(termstyle.ModeNever), "")

	boolColorSpec := cliflag.CommandSpec{
		Name:       "custom",
		StopPolicy: cliflag.StopAtDash,
		Flags:      []cliflag.FlagDef{{ID: "color", Long: "color", Kind: cliflag.FlagBool}},
	}
	check("custom_bool_color_not_intercepted", boolColorSpec, []string{"--color"}, algebraic.None[termstyle.Mode](), "")
}

func TestParse_ColorFlagAndRemoteIsolation(t *testing.T) {
	pSSH1, err := cliflag.Parse(testSSHSpec(), []string{"web-01", "ls", "--color=always"})
	if err != nil || len(pSSH1.Occurrences) != 0 ||
		!slices.Equal(pSSH1.Positionals, []string{"web-01"}) ||
		!slices.Equal(pSSH1.PassThrough, []string{"ls", "--color=always"}) {
		t.Fatalf("ssh 远端 --color=always 透传异常: %+v err=%v", pSSH1, err)
	}

	pSSH2, err := cliflag.Parse(testSSHSpec(), []string{"--color=never", "web-01", "ls", "--color=always"})
	if err != nil || len(pSSH2.Occurrences) != 1 ||
		pSSH2.Occurrences[0].ID != "color" || pSSH2.Occurrences[0].Value != "never" || !pSSH2.Occurrences[0].HasEq ||
		!slices.Equal(pSSH2.Positionals, []string{"web-01"}) ||
		!slices.Equal(pSSH2.PassThrough, []string{"ls", "--color=always"}) {
		t.Fatalf("ssh 本机/远端 --color 隔离异常: %+v err=%v", pSSH2, err)
	}

	pExec, err := cliflag.Parse(testExecSpec(), []string{"--color", "never", "web-01", "--", "grep", "--color=always", "foo"})
	if err != nil || len(pExec.Occurrences) != 1 ||
		pExec.Occurrences[0].ID != "color" || pExec.Occurrences[0].Value != "never" || pExec.Occurrences[0].HasEq ||
		!slices.Equal(pExec.Positionals, []string{"web-01"}) ||
		!slices.Equal(pExec.AfterDash, []string{"grep", "--color=always", "foo"}) ||
		!slices.Equal(pExec.PassThrough, []string{"grep", "--color=always", "foo"}) {
		t.Fatalf("exec --color 与 '--' 隔离异常: %+v err=%v", pExec, err)
	}

	pRoot, err := cliflag.Parse(testRootPrefixSpec(), []string{"--color=always", "hosts", "list"})
	if err != nil || len(pRoot.Occurrences) != 1 || pRoot.Occurrences[0].ID != "color" || pRoot.Occurrences[0].Value != "always" ||
		!slices.Equal(pRoot.PassThrough, []string{"hosts", "list"}) {
		t.Fatalf("RootPrefix --color 解析异常: %+v err=%v", pRoot, err)
	}
	pHelp, err := cliflag.Parse(testHelpSpec(), []string{"ssh", "--color=never"})
	if err != nil || len(pHelp.Occurrences) != 1 || pHelp.Occurrences[0].ID != "color" || pHelp.Occurrences[0].Value != "never" ||
		!slices.Equal(pHelp.Positionals, []string{"ssh"}) {
		t.Fatalf("help --color 解析异常: %+v err=%v", pHelp, err)
	}
	pVer, err := cliflag.Parse(testVersionSpec(), []string{"--color", "AUTO"})
	if err != nil || len(pVer.Occurrences) != 1 || pVer.Occurrences[0].ID != "color" || pVer.Occurrences[0].Value != "AUTO" {
		t.Fatalf("version --color 解析异常: %+v err=%v", pVer, err)
	}
	_, err = cliflag.Parse(testSSHSpec(), []string{"--color"})
	assertUsageErrorID(t, "ssh --color missing", err, i18n.KeyCLIMissingLongValue)
}

type localeInvalidCase struct {
	name              string
	args              []string
	wantLocale        algebraic.Option[domi18n.Locale]
	wantLocaleInvalid bool
	wantColor         algebraic.Option[termstyle.Mode]
	wantErrID         domi18n.MessageID
}

func TestPreScan_LocaleInvalid(t *testing.T) {
	root := testRootSpec()
	sshSpec := testSSHSpec()
	noneLoc := algebraic.None[domi18n.Locale]()
	someZh := algebraic.Some(domi18n.LocaleZh)
	noneColor := algebraic.None[termstyle.Mode]()
	someNever := algebraic.Some(termstyle.ModeNever)

	cases := []localeInvalidCase{
		{
			name:              "invalid_color_only",
			args:              []string{"--color=rainbow"},
			wantLocale:        noneLoc,
			wantLocaleInvalid: false,
			wantColor:         someNever,
			wantErrID:         i18n.KeyCLIInvalidFlagValue,
		},
		{
			name:              "invalid_lang_only",
			args:              []string{"--lang=fr"},
			wantLocale:        noneLoc,
			wantLocaleInvalid: true,
			wantColor:         noneColor,
			wantErrID:         i18n.KeyCLIInvalidFlagValue,
		},
		{
			name:              "missing_lang_only",
			args:              []string{"--lang"},
			wantLocale:        noneLoc,
			wantLocaleInvalid: true,
			wantColor:         noneColor,
			wantErrID:         i18n.KeyCLIMissingLongValue,
		},
		{
			name:              "invalid_color_and_invalid_lang",
			args:              []string{"--color=rainbow", "--lang=fr"},
			wantLocale:        noneLoc,
			wantLocaleInvalid: true,
			wantColor:         someNever,
			wantErrID:         i18n.KeyCLIInvalidFlagValue,
		},
		{
			name:              "valid_lang_and_invalid_color",
			args:              []string{"--lang=zh", "--color=rainbow"},
			wantLocale:        someZh,
			wantLocaleInvalid: false,
			wantColor:         someNever,
			wantErrID:         i18n.KeyCLIInvalidFlagValue,
		},
		{
			name:              "valid_then_invalid_lang",
			args:              []string{"--lang=zh", "--lang=fr"},
			wantLocale:        noneLoc,
			wantLocaleInvalid: true,
			wantColor:         noneColor,
			wantErrID:         i18n.KeyCLIInvalidFlagValue,
		},
	}

	for _, tc := range cases {
		t.Run("root/"+tc.name, func(t *testing.T) {
			res, err := cliflag.PreScan(root, tc.args)
			best := cliflag.PreScanBestEffort(root, tc.args)
			assertLocaleInvalidCase(t, tc, res, err, best)
		})
		t.Run("cmd/"+tc.name, func(t *testing.T) {
			res, err := cliflag.PreScanCommand(sshSpec, tc.args)
			best := cliflag.PreScanCommandBestEffort(sshSpec, tc.args)
			assertLocaleInvalidCase(t, tc, res, err, best)
		})
	}
}

func assertLocaleInvalidCase(
	t *testing.T,
	tc localeInvalidCase,
	res cliflag.PreScanResult,
	err error,
	best cliflag.PreScanResult,
) {
	t.Helper()
	if res != best {
		t.Fatalf("%s 双轨必须无条件值等价: res=%+v best=%+v", tc.name, res, best)
	}
	assertUsageErrorID(t, tc.name, err, tc.wantErrID)
	if res.LocaleInvalid != tc.wantLocaleInvalid {
		t.Fatalf("%s LocaleInvalid got=%v want=%v (res=%+v)", tc.name, res.LocaleInvalid, tc.wantLocaleInvalid, res)
	}
	if res.Locale != tc.wantLocale {
		t.Fatalf("%s Locale got=%+v want=%+v", tc.name, res.Locale, tc.wantLocale)
	}
	if res.Color != tc.wantColor {
		t.Fatalf("%s Color got=%+v want=%+v", tc.name, res.Color, tc.wantColor)
	}
}

func TestPreScan_LocaleInvalid_InvalidStopPolicyReturnsZero(t *testing.T) {
	zeroSpec := cliflag.CommandSpec{Name: "invalid", CommonFlags: cliflag.CommonFlagsFull}
	for _, args := range [][]string{{"--lang=fr"}, {"--lang=fr", "--color=rainbow"}, {"--lang"}} {
		r1, e1 := cliflag.PreScan(zeroSpec, args)
		b1 := cliflag.PreScanBestEffort(zeroSpec, args)
		if e1 == nil || r1 != (cliflag.PreScanResult{}) || b1 != (cliflag.PreScanResult{}) {
			t.Fatalf("非法 StopPolicy PreScan(%v) 必须返零值且 LocaleInvalid=false: r=%+v e=%v b=%+v", args, r1, e1, b1)
		}
		r2, e2 := cliflag.PreScanCommand(zeroSpec, args)
		b2 := cliflag.PreScanCommandBestEffort(zeroSpec, args)
		if e2 == nil || r2 != (cliflag.PreScanResult{}) || b2 != (cliflag.PreScanResult{}) {
			t.Fatalf("非法 StopPolicy PreScanCommand(%v) 必须返零值且 LocaleInvalid=false: r=%+v e=%v b=%+v", args, r2, e2, b2)
		}
	}

	badOpt := cliflag.CommandSpec{
		Name:               "sftp",
		StopPolicy:         cliflag.StopAtDash,
		CommonFlags:        cliflag.CommonFlagsFull,
		OptionalSubcommand: true,
		Subcommands:        []cliflag.CommandSpec{{Name: "badsub"}},
	}
	rOpt, eOpt := cliflag.PreScanCommand(badOpt, []string{"--lang=fr", "--color=rainbow", "badsub"})
	bOpt := cliflag.PreScanCommandBestEffort(badOpt, []string{"--lang=fr", "--color=rainbow", "badsub"})
	if eOpt == nil || rOpt != (cliflag.PreScanResult{}) || bOpt != (cliflag.PreScanResult{}) {
		t.Fatalf("OptionalSubcommand 非法 StopPolicy 子命令必须返零值且 LocaleInvalid=false: r=%+v e=%v b=%+v", rOpt, eOpt, bOpt)
	}
}
