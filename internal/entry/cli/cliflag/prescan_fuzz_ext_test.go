package cliflag_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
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
		// 1. 根级永不在 -h/--help/-V/--version 短路，继续扫后置 --lang/--json
		{"root_help_postfix_lang", []string{"--help", "--lang", "zh"}, false, domi18n.LocaleZh, false},
		{"root_short_help_postfix_lang", []string{"-h", "--lang=zh", "--json"}, true, domi18n.LocaleZh, false},
		{"root_version_postfix_lang_json", []string{"-V", "--lang", "zh", "--json"}, true, domi18n.LocaleZh, false},
		{"root_help_topic_postfix_lang", []string{"--help", "ssh", "--lang", "zh"}, false, domi18n.LocaleZh, false},
		{"root_unknown_cmd_fallback", []string{"unknown", "--lang", "zh", "--json"}, true, domi18n.LocaleZh, false},
		{"root_unknown_cmd_dash_stop", []string{"unknown", "--lang", "zh", "--", "--json"}, false, domi18n.LocaleZh, false},
		{"root_removed_flag_keeps_json", []string{"--ssh-config", "--json", "hosts", "probe", "web"}, true, domi18n.LocaleInvalid, false},
		{"root_dash_stops_all", []string{"--", "--json", "--lang=zh"}, false, domi18n.LocaleInvalid, false},

		// 2. R-M2 短选项簇 4 步表与子命令 -h 不短路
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

		// 3. StopExecAware 与 R-B6 状态转移
		{"exec_all_reset_target_after_json", []string{"exec", "--all", "--all=false", "node1", "--json", "uname", "--lang=fr"}, true, domi18n.LocaleInvalid, false},
		{"exec_nodes_kept_after_all_false", []string{"exec", "--nodes", "n1", "--all", "--all=false", "uname", "--json", "--lang=fr"}, false, domi18n.LocaleInvalid, false},
		{"exec_shell_dash_stops", []string{"exec", "--shell", "deploy.sh", "node1", "--json", "--", "--lang=fr"}, true, domi18n.LocaleInvalid, false},
		{"exec_shell_extra_pos_stops", []string{"exec", "--shell", "deploy.sh", "node1", "arg1", "--json"}, false, domi18n.LocaleInvalid, false},

		// 4. OptionalSubcommand 与 2/3 级子命令精确下钻
		{"sftp_sftp_server_consumes_json", []string{"sftp", "--sudo", "--sftp-server", "--json", "ls", "web", "/root"}, false, domi18n.LocaleInvalid, false},
		{"sftp_opt_sub_child_flag_and_json", []string{"sftp", "-P", "2222", "ls", "--follow-symlinks", "--json", "--lang=zh", "web", "/tmp"}, true, domi18n.LocaleZh, false},
		{"sftp_dash_stops", []string{"sftp", "--", "--json"}, false, domi18n.LocaleInvalid, false},
		{"hosts_probe_bool_privilege", []string{"hosts", "probe", "--privilege", "--json", "web"}, true, domi18n.LocaleInvalid, false},
		{"hosts_add_node_value_privilege", []string{"hosts", "add-node", "--privilege", "--json", "--lang=zh"}, false, domi18n.LocaleZh, false},
		{"hosts_3level_profiles_add_desc", []string{"hosts", "profile", "create", "--desc", "--json", "--lang", "zh"}, false, domi18n.LocaleZh, false},
		{"hosts_3level_profiles_ls_json", []string{"hosts", "profiles", "ls", "--json"}, true, domi18n.LocaleInvalid, false},
		{"hosts_unknown_sub_fallback", []string{"hosts", "bogus", "--lang", "zh", "--json"}, true, domi18n.LocaleZh, false},

		// 5. 布尔文法收敛（仅认 true/1/yes 与 false/0/no；拒绝 t/f）与 R-M9 非法/缺值 --lang 双轨一致清空 Locale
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
	// R-M9：--lang 非法时 PreScanCommand 与 PreScanCommandBestEffort 均清空 Locale 且无条件值等价
	resBad, errBad := cliflag.PreScanCommand(probeSpec, []string{"--lang=zh", "--lang=fr", "--json", "web1"})
	bestBad := cliflag.PreScanCommandBestEffort(probeSpec, []string{"--lang=zh", "--lang=fr", "--json", "web1"})
	if errBad == nil || resBad != bestBad || resBad.Locale.IsSome() || !resBad.JSON {
		t.Fatalf("R-M9 双轨收口漂移: res=%+v err=%v best=%+v", resBad, errBad, bestBad)
	}
	assertPreScanRM10AndRM11FailClosed(t)
}

func assertPreScanRM10AndRM11FailClosed(t *testing.T) {
	t.Helper()
	// R-M10 (1): 零值 StopPolicy 入口失败关闭（含前置 --json / --lang 与根级入口）
	zeroSpec := cliflag.CommandSpec{Name: "zero", AllowCommon: true}
	for _, args := range [][]string{{"pos", "--json"}, {"--json", "pos"}, {"--lang=zh", "pos"}} {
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
	// R-M10 (2): 未声明 Common 标志的规格不得被硬编码 --json/--lang 绕过
	noCommon := cliflag.CommandSpec{Name: "bare", StopPolicy: cliflag.StopAtDash}
	if r, e := cliflag.PreScanCommand(noCommon, []string{"--json", "--lang", "zh"}); e != nil || r != (cliflag.PreScanResult{}) {
		t.Fatalf("未注册 --json/--lang 的命令规格不得误识别: r=%+v e=%v", r, e)
	}
	// R-M10 (3): 未校验规格注册 FlagValue "help" 时 PreScan 屏蔽 --help 吞参，仍保留后续 --json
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
	// R-M11: OptionalSubcommand 命中零值 StopPolicy 子命令时双轨均清空返零值并报错
	badOpt := cliflag.CommandSpec{
		Name:               "sftp",
		StopPolicy:         cliflag.StopAtDash,
		AllowCommon:        true,
		OptionalSubcommand: true,
		Subcommands:        []cliflag.CommandSpec{{Name: "badsub"}},
	}
	rOpt, eOpt := cliflag.PreScanCommand(badOpt, []string{"--json", "badsub"})
	bOpt := cliflag.PreScanCommandBestEffort(badOpt, []string{"--json", "badsub"})
	if eOpt == nil || rOpt != (cliflag.PreScanResult{}) || bOpt != (cliflag.PreScanResult{}) {
		t.Fatalf("OptionalSubcommand 零值子命令 PreScan 必须失败关闭返零值: r=%+v e=%v b=%+v", rOpt, eOpt, bOpt)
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
		if res.Locale.IsSome() {
			t.Fatalf("PreScan(%v) 报错时必须清空 Locale: %+v", args, res)
		}
	} else if err != nil {
		t.Fatalf("PreScan(%v) 未预期报错: %v", args, err)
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

// FuzzParseAndPreScan 验证 Parse、PreScan 与 PreScanBestEffort 在任意字节切片输入下：
//  1. 跨全部 4 种 StopPolicy 与命令树 0 panic；
//  2. PreScan 与 PreScanBestEffort 在全字段（JSON/JSONExplicit/Locale）上严格无条件等价（R-M9）；
//  3. ssh/exec 远端命令区与 '--' 之后 0 误拦（附加 --json/--lang=fr 绝不改变预扫描结果）；
//  4. Parse 成功且未短路 ShowHelp 时，最后一个 json 与 lang 标志事件与 PreScanCommandBestEffort 完全一致。
func FuzzParseAndPreScan(f *testing.F) {
	seeds := [][]string{
		{"ssh", "node1", "-vvv"},
		{"ssh", "-zp", "--json", "node1", "echo", "--lang=fr"},
		{"ssh", "-lh", "--lang=zh", "node1", "--", "-z"},
		{"exec", "--all", "--all=false", "node1", "--json", "uname", "-a"},
		{"exec", "--shell", "deploy.sh", "node1", "--", "", "-v", "--json"},
		{"sftp", "-P", "2222", "ls", "ls", "/etc", "--json"},
		{"hosts", "profile", "create", "--desc", "--json", "--lang=zh"},
		{"--lang", "zh", "--help", "ssh"},
		{"-V", "--json=false", "--json=yes"},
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

func assertFuzzRootInvariants(t *testing.T, root cliflag.CommandSpec, args []string) {
	t.Helper()
	res, err := cliflag.PreScan(root, args)
	best := cliflag.PreScanBestEffort(root, args)
	if res != best {
		t.Fatalf("PreScan/BestEffort 无条件值等价违例: args=%q res=%+v best=%+v err=%v", args, res, best, err)
	}
	if err != nil && res.Locale.IsSome() {
		t.Fatalf("PreScan 出错必须清空 Locale: args=%q res=%+v err=%v", args, res, err)
	}
}

func assertFuzzCommandInvariants(t *testing.T, spec cliflag.CommandSpec, args []string) {
	t.Helper()
	pre, preErr := cliflag.PreScanCommand(spec, args)
	best := cliflag.PreScanCommandBestEffort(spec, args)
	if pre != best {
		t.Fatalf("PreScanCommand/BestEffort 无条件值等价违例 (%s): args=%q pre=%+v best=%+v err=%v", spec.Name, args, pre, best, preErr)
	}
	if preErr != nil && pre.Locale.IsSome() {
		t.Fatalf("PreScanCommand 出错必须清空 Locale (%s): args=%q pre=%+v err=%v", spec.Name, args, pre, preErr)
	}
	// 仅对常规命令（非纯父节点且非 StopOnUnknownFlag 前缀切分器）校验 Parse 与 PreScanCommand 的 --json 与 --lang 一致性。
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
	if (wantLangErr != nil) != (preErr != nil) || pre.Locale != wantLoc {
		t.Fatalf("Parse 与 PreScanCommand Locale 语义分叉 (%s): args=%q wantLoc=%+v wantErr=%v got=%+v err=%v", spec.Name, args, wantLoc, wantLangErr, pre.Locale, preErr)
	}
}

func assertFuzzRemoteZeroInterception(t *testing.T, sshSpec, execSpec cliflag.CommandSpec, rawArgs []string) {
	t.Helper()
	// 场景 A：任意输入位于明确 '--' 之后（及已确认生效的 '--' 之后），绝不得影响 PreScan。
	dashOnly := append([]string{"--"}, rawArgs...)
	dashOnly = append(dashOnly, "--json", "--lang=fr")
	if res, err := cliflag.PreScanCommand(execSpec, dashOnly); err != nil || res.JSON || res.Locale.IsSome() {
		t.Fatalf("前置 '--' 之后参数被误拦: args=%q res=%+v err=%v", dashOnly, res, err)
	}
	baseDash := append(append([]string(nil), rawArgs...), "--")
	if parsed, err := cliflag.Parse(execSpec, baseDash); err == nil && parsed.HasDash && !parsed.ShowHelp {
		withRemoteDash := append(append([]string(nil), baseDash...), "--json", "--lang=fr")
		preA1, errA1 := cliflag.PreScanCommand(execSpec, baseDash)
		preA2, errA2 := cliflag.PreScanCommand(execSpec, withRemoteDash)
		if preA1 != preA2 || (errA1 != nil) != (errA2 != nil) {
			t.Fatalf("'--' 之后参数误影响 PreScan: base=%q pre1=%+v/%v pre2=%+v/%v", baseDash, preA1, errA1, preA2, errA2)
		}
	}

	// 场景 B：ssh 在已解析有效前缀 + 目标 + 远端命令后追加任意内容与 --json/--lang=fr，绝不得误拦。
	sshBase := append([]string{"-v", "node1", "echo"}, rawArgs...)
	sshWithPoison := append(append([]string(nil), sshBase...), "--json", "--lang=fr")
	if res, err := cliflag.PreScanCommand(sshSpec, sshWithPoison); err != nil || res.JSON || res.Locale.IsSome() {
		t.Fatalf("ssh 远端命令区被误拦: args=%q res=%+v err=%v", sshWithPoison, res, err)
	}

	// 场景 C：exec 在已提供包含选择器 + 远端命令后追加任意内容与 --json/--lang=fr，绝不得误拦。
	execBase := append([]string{"--nodes", "n1", "uname"}, rawArgs...)
	execWithPoison := append(append([]string(nil), execBase...), "--json", "--lang=fr")
	if res, err := cliflag.PreScanCommand(execSpec, execWithPoison); err != nil || res.JSON || res.Locale.IsSome() {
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
