package clikit_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestApplyCommonOccurrence_ReplayAndGuards(t *testing.T) {
	defer goleak.VerifyNone(t)

	parsed, err := cliflag.Parse(clispec.RootPrefix(), []string{
		"--json", "--policy=strict_agent", "--lang", "zh", "--dns-server", "1.1.1.1,8.8.8.8", "--json=false", "ssh", "web",
	})
	if err != nil {
		t.Fatalf("Parse(RootPrefix) 失败: %v", err)
	}
	var cf clikit.CommonFlags
	for _, occ := range parsed.Occurrences {
		if handled, applyErr := clikit.ApplyCommonOccurrence(occ, &cf); applyErr != nil || !handled {
			t.Fatalf("ApplyCommonOccurrence(%+v) 失败: handled=%v err=%v", occ, handled, applyErr)
		}
	}
	assertCommonFlagsReplayed(t, cf, parsed.PassThrough)
	assertCommonOccurrenceEdgeGuards(t, &cf)
}

func assertCommonFlagsReplayed(t *testing.T, cf clikit.CommonFlags, passThrough []string) {
	t.Helper()
	if cf.JSON || cf.JSONExplicit.OrElse(true) {
		t.Fatalf("末次 --json=false 应生效: %+v", cf)
	}
	if cf.Policy != engine.PolicyProfileStrictAgent || cf.Locale.OrElse(domi18n.LocaleInvalid) != domi18n.LocaleZh {
		t.Fatalf("Policy/Locale 失配: %+v", cf)
	}
	if !slices.Equal(cf.DNSServers, []string{"1.1.1.1:53", "8.8.8.8:53"}) || !slices.Equal(passThrough, []string{"ssh", "web"}) {
		t.Fatalf("DNSServers/PassThrough 失配: dns=%v pass=%v", cf.DNSServers, passThrough)
	}
}

func assertCommonOccurrenceEdgeGuards(t *testing.T, cf *clikit.CommonFlags) {
	t.Helper()
	if handled, err := clikit.ApplyCommonOccurrence(cliflag.Occurrence{ID: "help"}, cf); err != nil || !handled || !cf.ShowHelp {
		t.Fatalf("help 应置位 ShowHelp: handled=%v err=%v cf=%+v", handled, err, cf)
	}
	if handled, err := clikit.ApplyCommonOccurrence(cliflag.Occurrence{ID: "unknown"}, cf); err != nil || handled {
		t.Fatalf("未知 ID 应返回 (false, nil): handled=%v err=%v", handled, err)
	}
	if handled, err := clikit.ApplyCommonOccurrence(cliflag.Occurrence{ID: "json", BoolVal: true}, nil); err != nil || handled {
		t.Fatalf("nil dst 应返回 (false, nil): handled=%v err=%v", handled, err)
	}
}

func TestParseGlobalPrefix_DelegationAndErrorPreScan(t *testing.T) {
	defer goleak.VerifyNone(t)

	badCF, _, err := clikit.ParseGlobalPrefix([]string{"--policy", "invalid", "--json", "hosts", "list"})
	if !errors.Is(err, clikit.ErrUsage) || !badCF.JSON || !badCF.JSONExplicit.OrElse(false) {
		t.Fatalf("ParseGlobalPrefix 报错时应保留预扫描 JSON=true: cf=%+v err=%v", badCF, err)
	}
	verCF, rest, err := clikit.ParseGlobalPrefix([]string{"--json", "-V"})
	if err != nil || !verCF.JSON || !slices.Equal(rest, []string{"-V"}) {
		t.Fatalf("ParseGlobalPrefix 遇 -V 应保留在 rest: cf=%+v rest=%v err=%v", verCF, rest, err)
	}
	dashCF, dashRest, err := clikit.ParseGlobalPrefix([]string{"--json", "--", "ssh", "web"})
	if err != nil || !dashCF.JSON || !slices.Equal(dashRest, []string{"ssh", "web"}) {
		t.Fatalf("ParseGlobalPrefix 遇 -- 应透传剩余参数: cf=%+v rest=%v err=%v", dashCF, dashRest, err)
	}
}

func TestApplyCommonSSHOccurrence_FirstWinsAndAddressFamilyOrder(t *testing.T) {
	defer goleak.VerifyNone(t)

	layer := replaySSHOccurrences(t, []string{
		"-p", "2222", "--port", "2200",
		"-l", "alice", "--user", "bob",
		"-i", "/k1", "--identity-file", "/k2",
		"-J", "bastion1", "--proxy-jump", "bastion2",
		"-o", "ConnectTimeout=5", "--option", "ConnectTimeout=15",
		"-c", "aes256-gcm@openssh.com", "--cipher", "chacha20-poly1305@openssh.com",
		"web",
	})
	assertSSHFirstWinsLayer(t, layer)
	assertAddressFamilyOpenSSHOrder(t)
}

func replaySSHOccurrences(t *testing.T, args []string) option.OptionLayer {
	t.Helper()
	parsed, err := cliflag.Parse(clispec.SSH(), args)
	if err != nil {
		t.Fatalf("Parse(SSH, %v) 失败: %v", args, err)
	}
	layer := option.UnsetOptionLayer()
	for _, occ := range parsed.Occurrences {
		if handled, applyErr := clikit.ApplyCommonSSHOccurrence(occ, &layer); applyErr != nil || !handled {
			t.Fatalf("ApplyCommonSSHOccurrence(%+v) 失败: handled=%v err=%v", occ, handled, applyErr)
		}
	}
	return layer
}

func assertSSHFirstWinsLayer(t *testing.T, layer option.OptionLayer) {
	t.Helper()
	if p, ok := layer.Port().Get(); !ok || p != 2222 {
		t.Fatalf("Port 应遵守 First-Wins=2222, got=%v", layer.Port())
	}
	if u, ok := layer.User().Get(); !ok || u.String() != "alice" {
		t.Fatalf("User 应遵守 First-Wins=alice, got=%v", layer.User())
	}
	if !slices.Equal(layer.IdentityFiles().RawItems(), []string{"/k1", "/k2"}) {
		t.Fatalf("IdentityFiles 应按出现顺序累加, got=%v", layer.IdentityFiles().RawItems())
	}
	jc, ok := layer.Proxy().(*option.ProxyJumpChain)
	if !ok || len(jc.Hops().Slice()) != 1 || jc.Hops().Slice()[0].Host() != "bastion1" {
		t.Fatalf("ProxyJump 应遵守 First-Wins=bastion1, got=%T %+v", layer.Proxy(), layer.Proxy())
	}
	if ct, ok := layer.ConnectTimeout().Get(); !ok || ct.Std() != 5*time.Second {
		t.Fatalf("ConnectTimeout 应遵守 First-Wins=5s, got=%v", layer.ConnectTimeout())
	}
	if !slices.Equal(layer.Ciphers().Tokens(), []string{"aes256-gcm@openssh.com"}) {
		t.Fatalf("Ciphers 应遵守 First-Wins, got=%v", layer.Ciphers().Tokens())
	}
}

func assertAddressFamilyOpenSSHOrder(t *testing.T) {
	t.Helper()
	cases := []struct {
		name string
		args []string
		want option.AddressFamily
	}{
		{"ipv4_then_ipv6", []string{"--ipv4", "--ipv6", "web"}, option.AddressFamilyInet6},
		{"ipv6_then_ipv4", []string{"--ipv6", "--ipv4", "web"}, option.AddressFamilyInet},
		{"opt_inet6_then_short4", []string{"-o", "AddressFamily=inet6", "-4", "web"}, option.AddressFamilyInet},
		{"short4_then_opt_inet6", []string{"-4", "-o", "AddressFamily=inet6", "web"}, option.AddressFamilyInet},
	}
	for _, tc := range cases {
		layer := replaySSHOccurrences(t, tc.args)
		if af, ok := layer.AddressFamily().Get(); !ok || af != tc.want {
			t.Fatalf("case %s: AddressFamily got=(%v,%v) want=%v", tc.name, af, ok, tc.want)
		}
	}
}

func TestApplyCommonSSHOccurrence_ErrorLabelsAndGuards(t *testing.T) {
	defer goleak.VerifyNone(t)

	var layer option.OptionLayer
	_, err := clikit.ApplyCommonSSHOccurrence(cliflag.Occurrence{ID: "port", RawFlag: "--port=99999", Value: "99999"}, &layer)
	if !errors.Is(err, clikit.ErrUsage) || !strings.Contains(err.Error(), "--port") {
		t.Fatalf("--port 非法值应回显 --port 标签: %v", err)
	}
	_, err = clikit.ApplyCommonSSHOccurrence(cliflag.Occurrence{ID: "ipv4", RawFlag: "--ipv4=false", BoolVal: false}, &layer)
	if !errors.Is(err, clikit.ErrUsage) || !strings.Contains(err.Error(), "--ipv4") || strings.Contains(err.Error(), "----") {
		t.Fatalf("ipv4 BoolVal=false 应返回干净 --ipv4 标签且无 ----: %v", err)
	}
	_, err = clikit.ApplyCommonSSHOccurrence(cliflag.Occurrence{ID: "ipv4", IsShort: true, Short: '4', RawFlag: "-4", BoolVal: false}, &layer)
	if !errors.Is(err, clikit.ErrUsage) || !strings.Contains(err.Error(), "-4") || strings.Contains(err.Error(), "---4") {
		t.Fatalf("-4 BoolVal=false 应返回干净 -4 标签且无 ---4: %v", err)
	}
	if handled, err := clikit.ApplyCommonSSHOccurrence(cliflag.Occurrence{ID: "port", Value: "22"}, nil); err != nil || handled {
		t.Fatalf("nil layer 应返回 (false, nil): handled=%v err=%v", handled, err)
	}
	if handled, err := clikit.ApplyCommonSSHOccurrence(cliflag.Occurrence{ID: "unknown"}, &layer); err != nil || handled {
		t.Fatalf("未知 ID 应返回 (false, nil): handled=%v err=%v", handled, err)
	}
}

func TestApplyDiagOccurrence_EndToEndAndResetClear(t *testing.T) {
	defer goleak.VerifyNone(t)

	var nilDiag *clikit.DiagnosticFlags
	nilDiag.ResetVerbose()
	nilDiag.ClearQuiet()
	if clikit.ApplyDiagOccurrence(cliflag.Occurrence{ID: "verbose", BoolVal: true}, nil) {
		t.Fatal("nil dst 必须返回 false")
	}

	d1 := replayDiagOccurrences(t, []string{"-vvv", "--verbose=false", "-v", "-q", "-v", "--quiet", "--quiet=false", "web"})
	if d1.Quiet || d1.Verbosity != 0 || d1.ActiveLevel() != 0 {
		t.Fatalf("末次 --quiet=false 后应为 Quiet=false Verbosity=0: %+v", d1)
	}
	d2 := replayDiagOccurrences(t, []string{"-v", "-q", "-v", "web"})
	if d2.Quiet || d2.ActiveLevel() != 1 {
		t.Fatalf("端到端 -v -q -v 应得到 ActiveLevel=1, got=%+v", d2)
	}
	d3 := replayDiagOccurrences(t, []string{"-q", "--verbose=false", "web"})
	if !d3.Quiet || d3.Verbosity != 0 || d3.ActiveLevel() != 0 {
		t.Fatalf("端到端 -q --verbose=false 应保留 Quiet=true 且 Verbosity=0, got=%+v", d3)
	}
}

func replayDiagOccurrences(t *testing.T, args []string) clikit.DiagnosticFlags {
	t.Helper()
	parsed, err := cliflag.Parse(clispec.SSH(), args)
	if err != nil {
		t.Fatalf("Parse(SSH, %v) 失败: %v", args, err)
	}
	var d clikit.DiagnosticFlags
	for _, occ := range parsed.Occurrences {
		if !clikit.ApplyDiagOccurrence(occ, &d) {
			t.Fatalf("ApplyDiagOccurrence 未处理 %+v", occ)
		}
	}
	return d
}

func TestApplyPrivilegeAndRememberOccurrences_Replay(t *testing.T) {
	defer goleak.VerifyNone(t)

	spec := cliflag.CommandSpec{
		Name:       "test-priv",
		StopPolicy: cliflag.StopAtDash,
		Flags: cliflag.ConcatFlags(
			cliflag.PrivilegeFlagDefs(true),
			cliflag.RememberFlagDefs(),
		),
	}
	parsed, err := cliflag.Parse(spec, []string{
		"--sudo", "--non-interactive", "--sudo-user", "ops",
		"--password-ref", "offline/pw", "--privilege-timeout", "30s",
		"--sftp-server", "/usr/libexec/sftp-server",
		"--remember", "--alias", " web-01 ",
	})
	if err != nil {
		t.Fatalf("Parse 失败: %v", err)
	}
	pf, rf := replayPrivilegeAndRemember(t, parsed.Occurrences)
	finalPF, err := clikit.FinalizePrivilegeFlags(pf)
	if err != nil || !finalPF.IsActive() || finalPF.SFTPServer.IsNone() {
		t.Fatalf("FinalizePrivilegeFlags 失败: pf=%+v err=%v", finalPF, err)
	}
	finalRF, err := clikit.FinalizeRememberFlags(rf)
	if err != nil || !finalRF.Enabled || finalRF.NodeID.IsNone() {
		t.Fatalf("FinalizeRememberFlags 失败: rf=%+v err=%v", finalRF, err)
	}
}

func replayPrivilegeAndRemember(t *testing.T, occs []cliflag.Occurrence) (clikit.PrivilegeFlags, clikit.RememberFlags) {
	t.Helper()
	var pf clikit.PrivilegeFlags
	var rf clikit.RememberFlags
	for _, occ := range occs {
		handled, err := clikit.ApplyPrivilegeOccurrence(occ, &pf, true)
		if err != nil {
			t.Fatalf("ApplyPrivilegeOccurrence(%+v) 失败: %v", occ, err)
		}
		if handled {
			continue
		}
		if !clikit.ApplyRememberOccurrence(occ, &rf) {
			t.Fatalf("未识别 Occurrence: %+v", occ)
		}
	}
	return pf, rf
}

func TestApplyPrivilegeOccurrence_GuardsAndShortcutReset(t *testing.T) {
	defer goleak.VerifyNone(t)

	var pf clikit.PrivilegeFlags
	if handled, err := clikit.ApplyPrivilegeOccurrence(cliflag.Occurrence{ID: "sftp-server", Value: "/bin/sftp"}, &pf, false); err != nil || handled {
		t.Fatalf("allowSFTPServer=false 应返回 (false, nil): handled=%v err=%v", handled, err)
	}
	if _, err := clikit.ApplyPrivilegeOccurrence(cliflag.Occurrence{ID: "sudo", BoolVal: true}, &pf, false); err != nil {
		t.Fatalf("--sudo 失败: %v", err)
	}
	if _, err := clikit.ApplyPrivilegeOccurrence(cliflag.Occurrence{ID: "sudo", BoolVal: false}, &pf, false); err != nil {
		t.Fatalf("--sudo=false 失败: %v", err)
	}
	if pf.Shortcut.IsValid() {
		t.Fatalf("--sudo --sudo=false 应清空 Shortcut: %+v", pf)
	}
	_, err := clikit.ApplyPrivilegeOccurrence(cliflag.Occurrence{ID: "privilege-password-ref", RawFlag: "--password-ref=bad", Value: "bad"}, &pf, false)
	if !errors.Is(err, clikit.ErrUsage) || !strings.Contains(err.Error(), "--password-ref") {
		t.Fatalf("非法 --password-ref 应回显 --password-ref 标签: %v", err)
	}
}

func TestRuntime_WithCommon_AndEffectiveHelpers(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	baseRT := &clikit.Runtime{
		Catalog:   cat,
		Localizer: cat.For(domi18n.LocaleEn),
		Global:    clikit.CommonFlags{JSON: true, JSONExplicit: algebraic.Some(true)},
	}
	local := clikit.CommonFlags{
		JSON:         false,
		JSONExplicit: algebraic.Some(false),
		Locale:       algebraic.Some(domi18n.LocaleZh),
		Policy:       engine.PolicyProfileStrictAgent,
	}

	assertEffectiveJSONFromCommon(t, baseRT, local)
	assertEffectiveInitOptionsLocale(t, baseRT, local)
	assertWithCommonCopy(t, baseRT, local)
}

func assertEffectiveJSONFromCommon(t *testing.T, baseRT *clikit.Runtime, local clikit.CommonFlags) {
	t.Helper()
	if baseRT.EffectiveJSONFromCommon(local) {
		t.Fatal("直调路径下 local.JSONExplicit=Some(false) 应覆写 Global.JSON=true")
	}
	lockedRT := &clikit.Runtime{Global: baseRT.Global, PreScannedJSON: algebraic.Some(true)}
	if !lockedRT.EffectiveJSONFromCommon(local) {
		t.Fatal("已锁定 PreScannedJSON=Some(true) 应优先于 local.JSONExplicit")
	}
	if !(&clikit.Runtime{}).EffectiveJSONFromCommon(clikit.CommonFlags{JSON: true}) {
		t.Fatal("未设置 JSONExplicit 时应兼容 local.JSON=true")
	}
}

func assertEffectiveInitOptionsLocale(t *testing.T, baseRT *clikit.Runtime, local clikit.CommonFlags) {
	t.Helper()
	initOpts := baseRT.EffectiveInitOptionsFromCommon(local)
	if initOpts.Locale != domi18n.LocaleZh || initOpts.PolicyProfile != engine.PolicyProfileStrictAgent {
		t.Fatalf("EffectiveInitOptionsFromCommon 应优先采用 merged.Locale=zh: %+v", initOpts)
	}
	var nilRT *clikit.Runtime
	if nilOpts := nilRT.EffectiveInitOptionsFromCommon(local); nilOpts.Locale != domi18n.LocaleZh {
		t.Fatalf("nil Runtime 应安全回退 merged.Locale=zh: %+v", nilOpts)
	}
}

func assertWithCommonCopy(t *testing.T, baseRT *clikit.Runtime, local clikit.CommonFlags) {
	t.Helper()
	nextRT := baseRT.WithCommon(local)
	if nextRT.EffectiveLocale() != domi18n.LocaleZh || nextRT.Loc().Locale() != domi18n.LocaleZh {
		t.Fatalf("WithCommon 未同步 Localizer: %s", nextRT.EffectiveLocale())
	}
	if nextRT.EffectiveJSON(true) || nextRT.EffectiveJSONFromCommon(clikit.CommonFlags{JSON: true}) {
		t.Fatalf("WithCommon 应锁定 PreScannedJSON=false")
	}
	if baseRT.EffectiveLocale() != domi18n.LocaleEn || !baseRT.EffectiveJSON(false) {
		t.Fatal("WithCommon 不得修改原 Runtime")
	}
}

func TestRuntime_PrepareSubcommand_DashIsolationAndInvalidLang(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	var out, errBuf bytes.Buffer
	directRT := &clikit.Runtime{Stdout: &out, Stderr: &errBuf, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn)}
	d := directRT.PrepareSubcommand("hosts", []string{"--", "--json"}, nil)
	if d.Handled || d.Sub != "--" || !slices.Equal(d.Rest, []string{"--", "--json"}) {
		t.Fatalf("PrepareSubcommand 遇 -- 应保留 -- 于 Rest 首位: %+v", d)
	}
	if d.RT.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", d.Rest)) {
		t.Fatal("PrepareSubcommand(['--', '--json']) 严禁误判 JSON=true")
	}

	// R-M9 直调对齐：叶命令含非法 --lang=fr 时清空前置 --lang=zh，回退默认 en。
	dInvalidLang := directRT.PrepareSubcommand("hosts", []string{"--lang=zh", "list", "--lang=fr"}, nil)
	if dInvalidLang.Handled || dInvalidLang.RT.Global.Locale.IsSome() || dInvalidLang.RT.EffectiveLocale() != domi18n.LocaleEn {
		t.Fatalf("直调路径非法 --lang 应按 R-M9 清空前置语种回退 en: global=%v eff=%s",
			dInvalidLang.RT.Global.Locale, dInvalidLang.RT.EffectiveLocale())
	}

	globalJSONRT := &clikit.Runtime{Stdout: &out, Stderr: &errBuf, Global: clikit.CommonFlags{JSON: true}}
	if !globalJSONRT.PrepareSubcommand("hosts", []string{"--", "--json=false"}, nil).RT.EffectiveJSON(false) {
		t.Fatal("-- 之后的 --json=false 不得覆写 Global.JSON=true")
	}
	dOff := globalJSONRT.PrepareSubcommand("hosts", []string{"--json=false", "--", "--json"}, nil)
	if dOff.RT.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", dOff.Rest)) {
		t.Fatal("-- 之前的 --json=false 应压制 -- 之后的 --json")
	}
}

func TestHasJSONFlagForSpec_ColonPaths_OptionalSubs_AndOccFlagLabel(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertSpecAndColonJSONCases(t)
	assertOptionalSubcommandJSONCases(t)
	if got := clikit.OccFlagLabel(cliflag.Occurrence{ID: "port", IsShort: true, Short: 'p', RawFlag: "-p"}); got != "-p" {
		t.Fatalf("short label got=%q want=-p", got)
	}
	if got := clikit.OccFlagLabel(cliflag.Occurrence{ID: "identity", RawFlag: "--identity-file=/k"}); got != "--identity-file" {
		t.Fatalf("long eq label got=%q want=--identity-file", got)
	}
	if got := clikit.OccFlagLabel(cliflag.Occurrence{ID: "port"}); got != "--port" {
		t.Fatalf("id fallback label got=%q want=--port", got)
	}
}

func assertSpecAndColonJSONCases(t *testing.T) {
	t.Helper()
	cases := []struct {
		cmd  string
		args []string
		want bool
	}{
		{"hosts:probe", []string{"--privilege", "--json", "web1"}, true},
		{"host:add-node", []string{"--privilege", "--json", "web1"}, false},
		{"hosts:profile:create", []string{"--desc", "--json", "prod"}, false},
		{"unknown-future-cmd", []string{"--json"}, true},
	}
	for _, tc := range cases {
		if got := clikit.HasJSONFlagForCommand(tc.cmd, tc.args); got != tc.want {
			t.Fatalf("HasJSONFlagForCommand(%q, %v) got=%v want=%v", tc.cmd, tc.args, got, tc.want)
		}
	}
	sftpLS, ok := clispec.Lookup("sftp", "ls")
	if !ok || !clikit.HasJSONFlagForSpec(sftpLS, []string{"--json", "web", "/tmp"}) ||
		clikit.HasJSONFlagForSpec(sftpLS, []string{"--sftp-server", "--json", "web", "/tmp"}) {
		t.Fatalf("HasJSONFlagForSpec(sftp ls) 物化父标志与公共标志校验失败: ok=%v", ok)
	}
}

func assertOptionalSubcommandJSONCases(t *testing.T) {
	t.Helper()
	cases := []struct {
		cmd  string
		args []string
		want bool
	}{
		{"sftp:ls", []string{"--json", "web", "/tmp"}, true},
		{"sftp:ls", []string{"--sftp-server", "--json", "web", "/tmp"}, false},
		{"sftp:help", []string{"--json", "-h"}, true},
		{"tunnel:local", []string{"--json", "web", "8080:127.0.0.1:80"}, true},
		{"tunnel:local", []string{"-L", "--json", "web"}, false},
		{"mcp:serve", []string{"--json"}, true},
		{"mcp:serve", []string{"--policy", "--json"}, false},
	}
	for _, tc := range cases {
		if got := clikit.HasJSONFlagForCommand(tc.cmd, tc.args); got != tc.want {
			t.Fatalf("HasJSONFlagForCommand(%q, %v) got=%v want=%v", tc.cmd, tc.args, got, tc.want)
		}
	}
}
