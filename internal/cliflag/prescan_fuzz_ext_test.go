package cliflag_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestPreScan_RootAndSubcommandMatrix(t *testing.T) {
	root := testRootSpec()
	cases := []struct {
		name       string
		args       []string
		wantJSON   bool
		wantLocale domi18n.Locale
		wantErr    bool
	}{
		{"root_help_postfix_lang", []string{"--help", "--lang", "zh"}, false, domi18n.LocaleZh, false},
		{"root_short_help_postfix_lang", []string{"-h", "--lang=zh", "--json"}, true, domi18n.LocaleZh, false},
		{"root_version_postfix_lang_json", []string{"-V", "--lang", "zh", "--json"}, true, domi18n.LocaleZh, false},
		{"root_help_topic_postfix_lang", []string{"--help", "ssh", "--lang", "zh"}, false, domi18n.LocaleZh, false},
		{"root_unknown_cmd_fallback", []string{"unknown", "--lang", "zh", "--json"}, true, domi18n.LocaleZh, false},
		{"root_unknown_cmd_dash_stop", []string{"unknown", "--lang", "zh", "--", "--json"}, false, domi18n.LocaleZh, false},
		{"root_removed_flag_keeps_json", []string{"--ssh-config", "--json", "hosts", "probe", "web"}, true, domi18n.LocaleInvalid, false},
		{"root_dash_stops_all", []string{"--", "--json", "--lang=zh"}, false, domi18n.LocaleInvalid, false},

		{"ssh_zp_unknown_stops_cluster", []string{"ssh", "-zp", "--json", "node1"}, true, domi18n.LocaleInvalid, false},
		{"ssh_vzl_unknown_stops_cluster", []string{"ssh", "-vzl", "--lang=zh", "node1"}, false, domi18n.LocaleZh, false},
		{"ssh_lh_attached_value", []string{"ssh", "-lh", "--lang=zh", "node1"}, false, domi18n.LocaleZh, false},
		{"ssh_l_consumes_json", []string{"ssh", "-l", "--json", "node1"}, false, domi18n.LocaleInvalid, false},
		{"ssh_hl_stops_at_h", []string{"ssh", "-hl", "--lang=zh"}, false, domi18n.LocaleZh, false},
		{"ssh_thl_stops_at_h", []string{"ssh", "-thl", "--lang=zh"}, false, domi18n.LocaleZh, false},
		{"ssh_vp_consumes_json", []string{"ssh", "-vp", "--json", "node1"}, false, domi18n.LocaleInvalid, false},
		{"ssh_vp2222_keeps_json", []string{"ssh", "-vp2222", "--json", "node1"}, true, domi18n.LocaleInvalid, false},
		{"ssh_target_after_h_lang", []string{"ssh", "node1", "-h", "--lang", "zh"}, false, domi18n.LocaleZh, false},
		{"ssh_target_after_local_flags", []string{"ssh", "node1", "-G", "--json", "--lang", "zh"}, true, domi18n.LocaleZh, false},
		{"ssh_remote_cmd_not_intercepted", []string{"ssh", "node1", "ls", "-la", "--json", "--lang", "fr"}, false, domi18n.LocaleInvalid, false},

		{"exec_all_reset_target_after_json", []string{"exec", "--all", "--all=false", "node1", "--json", "uname", "--lang=fr"}, true, domi18n.LocaleInvalid, false},
		{"exec_nodes_kept_after_all_false", []string{"exec", "--nodes", "n1", "--all", "--all=false", "uname", "--json", "--lang=fr"}, false, domi18n.LocaleInvalid, false},
		{"exec_shell_dash_stops", []string{"exec", "--shell", "deploy.sh", "node1", "--json", "--", "--lang=fr"}, true, domi18n.LocaleInvalid, false},
		{"exec_shell_extra_pos_stops", []string{"exec", "--shell", "deploy.sh", "node1", "arg1", "--json"}, false, domi18n.LocaleInvalid, false},

		{"sftp_sftp_server_consumes_json", []string{"sftp", "--sudo", "--sftp-server", "--json", "ls", "web", "/root"}, false, domi18n.LocaleInvalid, false},
		{"sftp_opt_sub_child_flag_and_json", []string{"sftp", "-P", "2222", "ls", "--follow-symlinks", "--json", "--lang=zh", "web", "/tmp"}, true, domi18n.LocaleZh, false},
		{"sftp_dash_stops", []string{"sftp", "--", "--json"}, false, domi18n.LocaleInvalid, false},
		{"hosts_probe_bool_privilege", []string{"hosts", "probe", "--privilege", "--json", "web"}, true, domi18n.LocaleInvalid, false},
		{"hosts_add_node_value_privilege", []string{"hosts", "add-node", "--privilege", "--json", "--lang=zh"}, false, domi18n.LocaleZh, false},
		{"hosts_3level_profiles_add_desc", []string{"hosts", "profile", "create", "--desc", "--json", "--lang", "zh"}, false, domi18n.LocaleZh, false},
		{"hosts_3level_profiles_ls_json", []string{"hosts", "profiles", "ls", "--json"}, true, domi18n.LocaleInvalid, false},
		{"hosts_unknown_sub_fallback", []string{"hosts", "bogus", "--lang", "zh", "--json"}, true, domi18n.LocaleZh, false},

		{"json_tf_ignored", []string{"ssh", "--json=t", "node1"}, false, domi18n.LocaleInvalid, false},
		{"json_yes_then_no", []string{"ssh", "--json=yes", "--json=no", "node1"}, false, domi18n.LocaleInvalid, false},
		{"bad_lang_preserves_json", []string{"ssh", "--lang=fr", "--json", "node1"}, true, domi18n.LocaleInvalid, true},
		{"missing_lang_preserves_json", []string{"ssh", "--json", "node1", "--lang"}, true, domi18n.LocaleInvalid, true},
		{"rm9_valid_then_invalid_lang_clears_both", []string{"--lang=zh", "--lang=fr", "--json"}, true, domi18n.LocaleInvalid, true},
		{"rm9_invalid_then_valid_lang_clears_both", []string{"--lang=fr", "--lang=zh", "--json"}, true, domi18n.LocaleInvalid, true},
		{"rm9_valid_then_missing_lang_clears_both", []string{"ssh", "--lang=zh", "--lang"}, false, domi18n.LocaleInvalid, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := cliflag.PreScan(root, tc.args)
			best := cliflag.PreScanBestEffort(root, tc.args)
			assertPreScanMatch(t, tc.args, res, err, best, tc.wantJSON, tc.wantLocale, tc.wantErr)
		})
	}
}

func TestPreScanCommandAndBestEffortParity(t *testing.T) {
	probeSpec, ok := cliflag.FindSubcommand(testHostsSpec(), "probe")
	if !ok {
		t.Fatal("未找到 hosts probe 子命令")
	}
	res, err := cliflag.PreScanCommand(probeSpec, []string{"--privilege", "--lang", "zh", "--json", "web1"})
	if err != nil || !res.JSON || res.Locale.OrElse(domi18n.LocaleInvalid) != domi18n.LocaleZh {
		t.Fatalf("PreScanCommand(hosts probe) 异常: %+v err=%v", res, err)
	}
	resBad, errBad := cliflag.PreScanCommand(probeSpec, []string{"--lang=zh", "--lang=fr", "--json", "web1"})
	bestBad := cliflag.PreScanCommandBestEffort(probeSpec, []string{"--lang=zh", "--lang=fr", "--json", "web1"})
	if errBad == nil || resBad != bestBad || resBad.Locale.IsSome() || !resBad.LocaleInvalid || !resBad.JSON {
		t.Fatalf("R-M9 双轨收口漂移: res=%+v err=%v best=%+v", resBad, errBad, bestBad)
	}
	assertPreScanRM10AndRM11FailClosed(t)
}

func assertPreScanRM10AndRM11FailClosed(t *testing.T) {
	t.Helper()
	zeroSpec := cliflag.CommandSpec{Name: "zero", CommonFlags: cliflag.CommonFlagsFull}
	for _, args := range [][]string{{"pos", "--json"}, {"--json", "pos"}, {"--lang=zh", "pos"}, {"--lang=fr", "pos"}, {"--color=always", "pos"}, {"--color=rainbow", "pos"}} {
		r1, e1 := cliflag.PreScanCommand(zeroSpec, args)
		b1 := cliflag.PreScanCommandBestEffort(zeroSpec, args)
		if e1 == nil || r1 != (cliflag.PreScanResult{}) || b1 != (cliflag.PreScanResult{}) {
			t.Fatalf("零值 StopPolicy PreScanCommand(%v) 必须失败关闭返零值: r=%+v e=%v b=%+v", args, r1, e1, b1)
		}
		r2, e2 := cliflag.PreScan(zeroSpec, args)
		b2 := cliflag.PreScanBestEffort(zeroSpec, args)
		if e2 == nil || r2 != (cliflag.PreScanResult{}) || b2 != (cliflag.PreScanResult{}) {
			t.Fatalf("零值 StopPolicy PreScan(%v) 必须失败关闭返零值: r=%+v e=%v b=%+v", args, r2, e2, b2)
		}
	}
	noCommon := cliflag.CommandSpec{Name: "bare", StopPolicy: cliflag.StopAtDash}
	if r, e := cliflag.PreScanCommand(noCommon, []string{"--json", "--lang", "zh", "--color", "always"}); e != nil || r != (cliflag.PreScanResult{}) {
		t.Fatalf("未注册 --json/--lang/--color 的命令规格不得误识别: r=%+v e=%v", r, e)
	}
	helpValSpec := cliflag.CommandSpec{
		Name:       "weird",
		StopPolicy: cliflag.StopAtDash,
		Flags: []cliflag.FlagDef{
			{ID: "hval", Long: "help", Kind: cliflag.FlagValue},
			{ID: "json", Long: "json", Kind: cliflag.FlagBool},
		},
	}
	if r := cliflag.PreScanCommandBestEffort(helpValSpec, []string{"--help", "--json"}); !r.JSON {
		t.Fatalf("PreScan 必须屏蔽 --help 吞噬后续 --json: %+v", r)
	}
	badOpt := cliflag.CommandSpec{
		Name:               "sftp",
		StopPolicy:         cliflag.StopAtDash,
		CommonFlags:        cliflag.CommonFlagsFull,
		OptionalSubcommand: true,
		Subcommands:        []cliflag.CommandSpec{{Name: "badsub"}},
	}
	rOpt, eOpt := cliflag.PreScanCommand(badOpt, []string{"--json", "badsub"})
	bOpt := cliflag.PreScanCommandBestEffort(badOpt, []string{"--json", "badsub"})
	if eOpt == nil || rOpt != (cliflag.PreScanResult{}) || bOpt != (cliflag.PreScanResult{}) {
		t.Fatalf("OptionalSubcommand 零值子命令 PreScan 必须失败关闭返零值: r=%+v e=%v b=%+v", rOpt, eOpt, bOpt)
	}
	rOptColor, eOptColor := cliflag.PreScanCommand(badOpt, []string{"--color=rainbow", "badsub"})
	bOptColor := cliflag.PreScanCommandBestEffort(badOpt, []string{"--color=rainbow", "badsub"})
	if eOptColor == nil || rOptColor != (cliflag.PreScanResult{}) || bOptColor != (cliflag.PreScanResult{}) {
		t.Fatalf("OptionalSubcommand 零值子命令含非法 --color 时仍必须失败关闭返零值: r=%+v e=%v b=%+v", rOptColor, eOptColor, bOptColor)
	}
}

func assertPreScanMatch(
	t *testing.T,
	args []string,
	res cliflag.PreScanResult,
	err error,
	best cliflag.PreScanResult,
	wantJSON bool,
	wantLocale domi18n.Locale,
	wantErr bool,
) {
	t.Helper()
	if wantErr {
		if err == nil || !errors.Is(err, cliflag.ErrUsage) {
			t.Fatalf("PreScan(%v) 期望 ErrUsage，实际=%v", args, err)
		}
		if res.Locale.IsSome() || !res.LocaleInvalid {
			t.Fatalf("PreScan(%v) 报错时必须清空 Locale 且置 LocaleInvalid=true: %+v", args, res)
		}
	} else if err != nil {
		t.Fatalf("PreScan(%v) 未预期报错: %v", args, err)
	} else if res.LocaleInvalid {
		t.Fatalf("PreScan(%v) 无错时 LocaleInvalid 必须为 false: %+v", args, res)
	}
	if res != best {
		t.Fatalf("PreScan(%v) 双轨必须无条件值等价: res=%+v best=%+v", args, res, best)
	}
	if res.JSON != wantJSON {
		t.Fatalf("PreScan(%v) JSON 不一致: res=%+v want=%v", args, res, wantJSON)
	}
	if wantLocale.IsValid() && res.Locale.OrElse(domi18n.LocaleInvalid) != wantLocale {
		t.Fatalf("PreScan(%v) Locale got=%v want=%v", args, res.Locale, wantLocale)
	}
}

func FuzzParseAndPreScan(f *testing.F) {
	seeds := [][]string{
		{"ssh", "node1", "-vvv"},
		{"ssh", "-zp", "--json", "node1", "echo", "--lang=fr", "--color=always"},
		{"ssh", "-lh", "--lang=zh", "--color=never", "node1", "--", "-z"},
		{"exec", "--all", "--all=false", "node1", "--json", "--color=auto", "uname", "-a"},
		{"exec", "--shell", "deploy.sh", "node1", "--", "", "-v", "--json", "--color=always"},
		{"sftp", "-P", "2222", "ls", "ls", "/etc", "--json", "--color=always"},
		{"hosts", "profile", "create", "--desc", "--json", "--lang=zh", "--color=never"},
		{"--lang", "zh", "--color=rainbow", "--help", "ssh"},
		{"-V", "--json=false", "--json=yes", "--color", "AUTO"},
		{"-", "--", "--=", "-h", "-hl", "-vh", "-\xff"},
	}
	for _, s := range seeds {
		f.Add(joinFuzzTokens(s))
	}

	root := testRootSpec()
	specs := []cliflag.CommandSpec{
		testRootPrefixSpec(),
		testHelpSpec(),
		testSSHSpec(),
		testExecSpec(),
		testSFTPSpec(),
		testHostsSpec(),
	}
	sshSpec := testSSHSpec()
	execSpec := testExecSpec()

	f.Fuzz(func(t *testing.T, data []byte) {
		args := splitFuzzTokens(data)
		assertFuzzRootInvariants(t, root, args)
		for _, spec := range specs {
			assertFuzzCommandInvariants(t, spec, args)
		}
		assertFuzzRemoteZeroInterception(t, sshSpec, execSpec, args)
	})
}

func assertFuzzPreScanErrContract(t *testing.T, label string, args []string, res cliflag.PreScanResult, err error) {
	t.Helper()
	if res.LocaleInvalid && (res.Locale.IsSome() || err == nil) {
		t.Fatalf("%s LocaleInvalid=true 时必须清空 Locale 且返回错误: args=%q res=%+v err=%v", label, args, res, err)
	}
	if err != nil && !res.LocaleInvalid && res.Color != algebraic.Some(termstyle.ModeNever) {
		t.Fatalf("%s 出错必须置 LocaleInvalid=true 或锁定 Color=ModeNever: args=%q res=%+v err=%v", label, args, res, err)
	}
}

func assertFuzzRootInvariants(t *testing.T, root cliflag.CommandSpec, args []string) {
	t.Helper()
	res, err := cliflag.PreScan(root, args)
	best := cliflag.PreScanBestEffort(root, args)
	if res != best {
		t.Fatalf("PreScan/BestEffort 无条件值等价违例: args=%q res=%+v best=%+v err=%v", args, res, best, err)
	}
	assertFuzzPreScanErrContract(t, "PreScan", args, res, err)
}

func assertFuzzCommandInvariants(t *testing.T, spec cliflag.CommandSpec, args []string) {
	t.Helper()
	pre, preErr := cliflag.PreScanCommand(spec, args)
	best := cliflag.PreScanCommandBestEffort(spec, args)
	if pre != best {
		t.Fatalf("PreScanCommand/BestEffort 无条件值等价违例 (%s): args=%q pre=%+v best=%+v err=%v", spec.Name, args, pre, best, preErr)
	}
	assertFuzzPreScanErrContract(t, "PreScanCommand("+spec.Name+")", args, pre, preErr)
	if (len(spec.Subcommands) > 0 && !spec.OptionalSubcommand) || spec.StopOnUnknownFlag {
		return
	}
	parsed, err := cliflag.Parse(spec, args)
	if err != nil || parsed.ShowHelp {
		return
	}
	wantExplicit := lastJSONOccurrence(parsed.Occurrences)
	if wantExplicit != best.JSONExplicit || wantExplicit.OrElse(false) != best.JSON {
		t.Fatalf("Parse 与 PreScanCommand JSON 语义分叉 (%s): args=%q parse=%+v pre=%+v", spec.Name, args, wantExplicit, best)
	}
	wantLoc, wantLangErr := evalLangOccurrences(parsed.Occurrences)
	wantColor, wantColorErr := evalColorOccurrences(parsed.Occurrences)
	wantPreErr := wantLangErr != nil || wantColorErr != nil
	if wantPreErr != (preErr != nil) || pre.Locale != wantLoc || pre.LocaleInvalid != (wantLangErr != nil) || pre.Color != wantColor {
		t.Fatalf("Parse 与 PreScanCommand Locale/Color 语义分叉 (%s): args=%q wantLoc=%+v wantLangErr=%v wantColor=%+v wantErr=%v got=%+v err=%v",
			spec.Name, args, wantLoc, wantLangErr != nil, wantColor, wantPreErr, pre, preErr)
	}
}

func assertFuzzRemoteZeroInterception(t *testing.T, sshSpec, execSpec cliflag.CommandSpec, rawArgs []string) {
	t.Helper()
	dashOnly := append([]string{"--"}, rawArgs...)
	dashOnly = append(dashOnly, "--json", "--lang=fr", "--color=always", "--color=rainbow")
	if res, err := cliflag.PreScanCommand(execSpec, dashOnly); err != nil || res != (cliflag.PreScanResult{}) {
		t.Fatalf("前置 '--' 之后参数被误拦: args=%q res=%+v err=%v", dashOnly, res, err)
	}
	baseDash := append(append([]string(nil), rawArgs...), "--")
	if parsed, err := cliflag.Parse(execSpec, baseDash); err == nil && parsed.DashPos.IsSome() && !parsed.ShowHelp {
		withRemoteDash := append(append([]string(nil), baseDash...), "--json", "--lang=fr", "--color=always", "--color=rainbow")
		preA1, errA1 := cliflag.PreScanCommand(execSpec, baseDash)
		preA2, errA2 := cliflag.PreScanCommand(execSpec, withRemoteDash)
		if preA1 != preA2 || (errA1 != nil) != (errA2 != nil) {
			t.Fatalf("'--' 之后参数误影响 PreScan: base=%q pre1=%+v/%v pre2=%+v/%v", baseDash, preA1, errA1, preA2, errA2)
		}
	}

	sshBase := append([]string{"-v", "node1", "echo"}, rawArgs...)
	sshWithPoison := append(append([]string(nil), sshBase...), "--json", "--lang=fr", "--color=always", "--color=rainbow")
	if res, err := cliflag.PreScanCommand(sshSpec, sshWithPoison); err != nil || res != (cliflag.PreScanResult{}) {
		t.Fatalf("ssh 远端命令区被误拦: args=%q res=%+v err=%v", sshWithPoison, res, err)
	}

	execBase := append([]string{"--nodes", "n1", "uname"}, rawArgs...)
	execWithPoison := append(append([]string(nil), execBase...), "--json", "--lang=fr", "--color=always", "--color=rainbow")
	if res, err := cliflag.PreScanCommand(execSpec, execWithPoison); err != nil || res != (cliflag.PreScanResult{}) {
		t.Fatalf("exec 远端命令区被误拦: args=%q res=%+v err=%v", execWithPoison, res, err)
	}
}

func lastJSONOccurrence(occs []cliflag.Occurrence) algebraic.Option[bool] {
	out := algebraic.None[bool]()
	for _, o := range occs {
		if o.ID == "json" {
			out = algebraic.Some(o.BoolVal)
		}
	}
	return out
}

func evalLangOccurrences(occs []cliflag.Occurrence) (algebraic.Option[domi18n.Locale], error) {
	out := algebraic.None[domi18n.Locale]()
	var firstErr error
	for _, o := range occs {
		if o.ID != "lang" {
			continue
		}
		loc, err := domi18n.ParseLocale(o.Value)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		out = algebraic.Some(loc)
	}
	if firstErr != nil {
		return algebraic.None[domi18n.Locale](), firstErr
	}
	return out, nil
}

func evalColorOccurrences(occs []cliflag.Occurrence) (algebraic.Option[termstyle.Mode], error) {
	out := algebraic.None[termstyle.Mode]()
	var firstErr error
	for _, o := range occs {
		if o.ID != "color" {
			continue
		}
		mode, err := termstyle.ParseMode(o.Value)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		out = algebraic.Some(mode)
	}
	if firstErr != nil {
		return algebraic.Some(termstyle.ModeNever), firstErr
	}
	return out, nil
}

func joinFuzzTokens(tokens []string) []byte {
	var buf bytes.Buffer
	for i, tok := range tokens {
		if i > 0 {
			buf.WriteByte(0)
		}
		buf.WriteString(tok)
	}
	return buf.Bytes()
}

func splitFuzzTokens(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	parts := bytes.Split(data, []byte{0})
	if len(parts) > 24 {
		parts = parts[:24]
	}
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = string(p)
	}
	return out
}
