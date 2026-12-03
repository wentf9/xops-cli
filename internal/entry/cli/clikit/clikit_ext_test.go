package clikit_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestParseForwardFlagSpec_TCPUnixIPv6DynamicAndTUN(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name     string
		dir      engine.ForwardDirection
		raw      string
		wantBind string
		wantDst  string
		wantErr  bool
	}{
		{name: "local_port_only", dir: engine.ForwardLocal, raw: "8080:10.0.0.2:80", wantBind: "127.0.0.1:8080", wantDst: "10.0.0.2:80"},
		{name: "local_wildcard", dir: engine.ForwardLocal, raw: "*:8080:web.internal:443", wantBind: "0.0.0.0:8080", wantDst: "web.internal:443"},
		{name: "local_ipv6_brackets", dir: engine.ForwardLocal, raw: "[::1]:8080:[::1]:80", wantBind: "[::1]:8080", wantDst: "[::1]:80"},
		{name: "local_ipv6_noncanonical_normalized", dir: engine.ForwardLocal, raw: "[2001:0db8::1]:8080:[2001:0db8::2]:80", wantBind: "[2001:db8::1]:8080", wantDst: "[2001:db8::2]:80"},
		{name: "local_ipv6_zero_bind_port", dir: engine.ForwardLocal, raw: "[::1]:0:127.0.0.1:80", wantBind: "[::1]:0", wantDst: "127.0.0.1:80"},
		{name: "remote_port_zero", dir: engine.ForwardRemote, raw: "0:127.0.0.1:3000", wantBind: "127.0.0.1:0", wantDst: "127.0.0.1:3000"},
		{name: "local_unix_to_tcp", dir: engine.ForwardLocal, raw: "/tmp/local.sock:127.0.0.1:5432", wantBind: "/tmp/local.sock", wantDst: "127.0.0.1:5432"},
		{name: "local_tcp_to_unix", dir: engine.ForwardLocal, raw: "127.0.0.1:8080:/var/run/app.sock", wantBind: "127.0.0.1:8080", wantDst: "/var/run/app.sock"},
		{name: "local_port_to_unix", dir: engine.ForwardLocal, raw: "8080:/var/run/app.sock", wantBind: "127.0.0.1:8080", wantDst: "/var/run/app.sock"},
		{name: "remote_port_to_unix", dir: engine.ForwardRemote, raw: "9090:/tmp/svc.sock", wantBind: "127.0.0.1:9090", wantDst: "/tmp/svc.sock"},
		{name: "local_unix_to_unix", dir: engine.ForwardLocal, raw: "/tmp/a.sock:/var/run/b.sock", wantBind: "/tmp/a.sock", wantDst: "/var/run/b.sock"},
		{name: "dynamic_port_only", dir: engine.ForwardDynamic, raw: "1080", wantBind: "127.0.0.1:1080", wantDst: ""},
		{name: "dynamic_port_zero", dir: engine.ForwardDynamic, raw: "0", wantBind: "127.0.0.1:0", wantDst: ""},
		{name: "dynamic_ipv6_port_zero", dir: engine.ForwardDynamic, raw: "[::1]:0", wantBind: "[::1]:0", wantDst: ""},
		{name: "dynamic_ipv6", dir: engine.ForwardDynamic, raw: "[::1]:1080", wantBind: "[::1]:1080", wantDst: ""},
		{name: "err_empty", dir: engine.ForwardLocal, raw: "  ", wantErr: true},
		{name: "err_bad_segments", dir: engine.ForwardLocal, raw: "1:2:3:4:5", wantErr: true},
		{name: "err_two_non_unix", dir: engine.ForwardLocal, raw: "8080:80", wantErr: true},
		{name: "err_zero_target_port", dir: engine.ForwardLocal, raw: "8080:127.0.0.1:0", wantErr: true},
		{name: "err_leading_zero_bind_port", dir: engine.ForwardLocal, raw: "08080:127.0.0.1:80", wantErr: true},
		{name: "err_leading_zero_target_port", dir: engine.ForwardLocal, raw: "8080:127.0.0.1:080", wantErr: true},
		{name: "err_leading_zero_both_ports", dir: engine.ForwardLocal, raw: "08080:127.0.0.1:080", wantErr: true},
		{name: "err_double_zero_bind_port", dir: engine.ForwardLocal, raw: "00:127.0.0.1:80", wantErr: true},
		{name: "err_remote_double_zero_bind", dir: engine.ForwardRemote, raw: "00:127.0.0.1:3000", wantErr: true},
		{name: "err_remote_leading_zero_target", dir: engine.ForwardRemote, raw: "0:127.0.0.1:03000", wantErr: true},
		{name: "err_dynamic_double_zero", dir: engine.ForwardDynamic, raw: "00", wantErr: true},
		{name: "err_dynamic_leading_zero", dir: engine.ForwardDynamic, raw: "01080", wantErr: true},
		{name: "err_dynamic_ipv6_double_zero", dir: engine.ForwardDynamic, raw: "[::1]:00", wantErr: true},
		{name: "err_dynamic_bracketed_ipv4", dir: engine.ForwardDynamic, raw: "[127.0.0.1]:1080", wantErr: true},
		{name: "err_dynamic_too_many", dir: engine.ForwardDynamic, raw: "127.0.0.1:1080:extra", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertForwardFlagSpecCase(t, tc.dir, tc.raw, tc.wantBind, tc.wantDst, tc.wantErr)
		})
	}

	tunSpec, err := clikit.ParseTUNForwardSpec(engine.TUNModeEthernet, "2:any")
	if err != nil {
		t.Fatalf("ParseTUNForwardSpec 失败: %v", err)
	}
	if tunSpec.Direction() != engine.ForwardTUN {
		t.Fatalf("Direction=%v，期望 ForwardTUN", tunSpec.Direction())
	}
	if _, err := clikit.ParseTUNForwardSpec(engine.TUNModePointToPoint, "bad:0"); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("非法 TUN 编号应返回 ErrUsage，实际=%v", err)
	}
}

func assertForwardFlagSpecCase(t *testing.T, dir engine.ForwardDirection, raw, wantBind, wantDst string, wantErr bool) {
	t.Helper()
	spec, err := clikit.ParseForwardFlagSpec(dir, raw)
	if wantErr {
		if err == nil {
			t.Fatalf("期望错误，实际 spec=%v", spec)
		}
		return
	}
	if err != nil {
		t.Fatalf("ParseForwardFlagSpec(%s, %q) 失败: %v", dir, raw, err)
	}
	if spec.BindAddr() != wantBind || spec.TargetAddr() != wantDst {
		t.Fatalf("got bind=%q dst=%q, want bind=%q dst=%q", spec.BindAddr(), spec.TargetAddr(), wantBind, wantDst)
	}
}

func TestParseGlobalPrefixAndPolicyValidation(t *testing.T) {
	defer goleak.VerifyNone(t)

	flags, rest, err := clikit.ParseGlobalPrefix([]string{"--json", "--policy", "strict_agent", "hosts", "list"})
	if err != nil {
		t.Fatalf("ParseGlobalPrefix 失败: %v", err)
	}
	if !flags.JSON || flags.Policy != engine.PolicyProfileStrictAgent {
		t.Fatalf("全局标志解析异常: %+v", flags)
	}
	if len(rest) != 2 || rest[0] != "hosts" || rest[1] != "list" {
		t.Fatalf("剩余命令参数异常: %v", rest)
	}

	if _, _, err := clikit.ParseGlobalPrefix([]string{"--policy=nonexistent", "ssh", "web"}); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("非法 --policy 应返回 ErrUsage，实际=%v", err)
	}
	if _, _, err := clikit.ParseGlobalPrefix([]string{"--policy"}); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("缺少 --policy 参数应返回 ErrUsage，实际=%v", err)
	}
	if _, restCfg, err := clikit.ParseGlobalPrefix([]string{"--ssh-config", "/tmp/ssh.cfg", "ssh", "web"}); err != nil || len(restCfg) != 4 || restCfg[0] != "--ssh-config" {
		t.Fatalf("已移除的 --ssh-config 不得被全局前缀消费: rest=%v err=%v", restCfg, err)
	}
}

func TestJSONEnvelopeDeterministicAndErrorClassification(t *testing.T) {
	defer goleak.VerifyNone(t)

	var buf bytes.Buffer
	clikit.WriteJSONError(&buf, clikit.ExitGeneral, engine.ErrEngineHalted)
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(buf.Bytes(), &env); err != nil {
		t.Fatalf("ErrorEnvelope JSON/v2 反序列化失败: %v raw=%q", err, buf.String())
	}
	if env.OK || env.ExitCode != clikit.ExitGeneral || env.ErrorCode != "engine_halted" {
		t.Fatalf("ErrorEnvelope 字段异常: %+v", env)
	}

	// 验证 map 输出受 jsonv2.Deterministic(true) 约束键名按字典序确定性输出。
	buf.Reset()
	if err := clikit.WriteJSON(&buf, map[string]int{"z": 1, "a": 2, "m": 3}); err != nil {
		t.Fatalf("WriteJSON 失败: %v", err)
	}
	if got := strings.TrimSpace(buf.String()); got != `{"a":2,"m":3,"z":1}` {
		t.Fatalf("Deterministic JSON 顺序不符: %q", got)
	}

	codePairs := []struct {
		err  error
		want string
	}{
		{clikit.ErrUsage, "usage_error"},
		{clikit.ErrNotConfigured, "not_configured"},
		{engine.ErrAuthorizationDenied, "authorization_denied"},
		{engine.ErrVaultLocked, "vault_locked"},
		{engine.ErrRevisionConflict, "revision_conflict"},
		{engine.ErrNotFound, "not_found"},
		{engine.ErrAlreadyExists, "already_exists"},
		{engine.ErrLimitExceeded, "limit_exceeded"},
		{engine.ErrUnsupported, "unsupported"},
		{context.Canceled, "canceled"},
	}
	for _, cp := range codePairs {
		if got := clikit.ClassifyErrorCode(cp.err); got != cp.want {
			t.Fatalf("ClassifyErrorCode(%v)=%q, want %q", cp.err, got, cp.want)
		}
	}
}

func TestBuildExecOutcomeView_FailClosedAndDoNotRetry(t *testing.T) {
	defer goleak.VerifyNone(t)

	okZero, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	vHalted, code, _ := clikit.BuildExecOutcomeView(okZero, engine.ErrEngineHalted, "hi", "")
	if vHalted.OK || code != clikit.ExitSSHError || vHalted.ErrorCode != "engine_halted" {
		t.Fatalf("Completed(0)+ErrEngineHalted 必须 fail-closed: view=%+v code=%d", vHalted, code)
	}

	unknownOut, _ := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, "eof", "lost")
	vUnk, codeUnk, _ := clikit.BuildExecOutcomeView(unknownOut, errors.New("broken"), "", "")
	if vUnk.OK || !vUnk.DoNotRetry || codeUnk != clikit.ExitSSHError {
		t.Fatalf("OutcomeUnknown 必须设置 do_not_retry=true 且非零退出: view=%+v code=%d", vUnk, codeUnk)
	}
}

func TestMapOutcomeToExitLocalized_ExitUnknownDefaultReasonSuppressed(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	enLoc := cat.For(domi18n.LocaleEn)
	zhLoc := cat.For(domi18n.LocaleZh)

	defaultOut, err := execution.NewOutcomeCompleted(execution.NewExitUnknown("process exit status unavailable"), false)
	if err != nil {
		t.Fatalf("NewOutcomeCompleted(default): %v", err)
	}
	emptyOut, err := execution.NewOutcomeCompleted(execution.NewExitUnknown(""), false)
	if err != nil {
		t.Fatalf("NewOutcomeCompleted(empty): %v", err)
	}
	customOut, err := execution.NewOutcomeCompleted(execution.NewExitUnknown("ssh channel closed"), false)
	if err != nil {
		t.Fatalf("NewOutcomeCompleted(custom): %v", err)
	}

	for _, out := range []execution.ExecutionOutcome{defaultOut, emptyOut} {
		codeEn, diagEn, _ := clikit.MapOutcomeToExitLocalized(enLoc, out, nil)
		codeZh, diagZh, _ := clikit.MapOutcomeToExitLocalized(zhLoc, out, nil)
		if codeEn != clikit.ExitSSHError || codeZh != clikit.ExitSSHError {
			t.Fatalf("ExitUnknown 退出码异常: en=%d zh=%d", codeEn, codeZh)
		}
		if diagEn != "remote process exited without exit status" {
			t.Fatalf("EN ExitUnknown 诊断异常: %q", diagEn)
		}
		if diagZh != "远端进程已退出但未返回退出状态" {
			t.Fatalf("ZH ExitUnknown 诊断不得残留默认英文原因: %q", diagZh)
		}
	}

	_, customEn, _ := clikit.MapOutcomeToExitLocalized(enLoc, customOut, nil)
	_, customZh, _ := clikit.MapOutcomeToExitLocalized(zhLoc, customOut, nil)
	if customEn != "remote process exited without exit status: ssh channel closed" ||
		customZh != "远端进程已退出但未返回退出状态：ssh channel closed" {
		t.Fatalf("自定义 ExitUnknown 原因渲染异常: en=%q zh=%q", customEn, customZh)
	}
}

func TestRuntime_WithEngineAndReadLocalInputFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	var stdout, stderr bytes.Buffer
	closeCalled := false
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader("payload"),
		Stdout:          &stdout,
		Stderr:          &stderr,
		ShutdownTimeout: time.Second,
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{
				Runner: nil,
				Close: func(context.Context) error {
					closeCalled = true
					return nil
				},
			}, nil
		},
	}
	code := rt.WithEngine(context.Background(), clikit.EngineInitOptions{}, clikit.ExitSSHError, false, func(clikit.SessionRunner) int {
		return clikit.ExitOK
	})
	if code != clikit.ExitGeneral || !closeCalled {
		t.Fatalf("nil Runner 必须返回 ExitGeneral 并调用 Close: code=%d closeCalled=%v", code, closeCalled)
	}

	// 验证未注入 ReadOperatorFile 钩子读取路径时失败关闭，读取 "-" 走 Stdin。
	data, src, err := rt.ReadLocalInput(context.Background(), "-", pathalg.SymlinkReject, 1024)
	if err != nil || string(data) != "payload" || src != "<stdin>" {
		t.Fatalf("stdin 读取异常: data=%q src=%q err=%v", string(data), src, err)
	}
	if _, _, err := rt.ReadLocalInput(context.Background(), "/tmp/a.yaml", pathalg.SymlinkReject, 1024); !errors.Is(err, clikit.ErrNotConfigured) {
		t.Fatalf("未注入 ReadOperatorFile 应返回 ErrNotConfigured，实际=%v", err)
	}
	if _, err := clikit.ReadBounded(strings.NewReader("123456"), 4); !errors.Is(err, engine.ErrLimitExceeded) {
		t.Fatalf("超出上限读取应返回 ErrLimitExceeded，实际=%v", err)
	}
}

func TestBuildLaunchProfile_MatrixAndValidation(t *testing.T) {
	defer goleak.VerifyNone(t)

	optEmpty, err := clikit.BuildOptionalLaunchProfile(algebraic.None[execution.LaunchDialect](), execution.InterpreterInvalid, execution.LoginModeUnset)
	if err != nil || optEmpty.IsSome() {
		t.Fatalf("全空参数应返回 None: opt=%v err=%v", optEmpty, err)
	}

	noneD := algebraic.None[execution.LaunchDialect]()
	someD := algebraic.Some[execution.LaunchDialect]
	validCases := []struct {
		name      string
		dialect   algebraic.Option[execution.LaunchDialect]
		interp    execution.Interpreter
		login     execution.LoginMode
		wantDial  execution.LaunchDialect
		wantInter execution.Interpreter
		wantLogin execution.LoginMode
	}{
		{"default", noneD, execution.InterpreterInvalid, execution.LoginModeUnset, execution.DialectUnknown, execution.InterpreterServer, execution.LoginModeInherit},
		{"powershell_only", someD(execution.DialectPowerShell), execution.InterpreterInvalid, execution.LoginModeUnset, execution.DialectPowerShell, execution.InterpreterPowerShell, execution.LoginModeDisabled},
		{"cmd_only", someD(execution.DialectCmd), execution.InterpreterInvalid, execution.LoginModeUnset, execution.DialectCmd, execution.InterpreterCmd, execution.LoginModeDisabled},
		{"raw_only", someD(execution.DialectRaw), execution.InterpreterInvalid, execution.LoginModeUnset, execution.DialectRaw, execution.InterpreterServer, execution.LoginModeInherit},
		{"server_interp", noneD, execution.InterpreterServer, execution.LoginModeUnset, execution.DialectUnknown, execution.InterpreterServer, execution.LoginModeInherit},
		{"pwsh_interp", noneD, execution.InterpreterPwsh, execution.LoginModeUnset, execution.DialectPowerShell, execution.InterpreterPwsh, execution.LoginModeDisabled},
		{"login_only", noneD, execution.InterpreterInvalid, execution.LoginModeLogin, execution.DialectPOSIX, execution.InterpreterBash, execution.LoginModeLogin},
		{"bash_login", someD(execution.DialectPOSIX), execution.InterpreterBash, execution.LoginModeLogin, execution.DialectPOSIX, execution.InterpreterBash, execution.LoginModeLogin},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := clikit.BuildLaunchProfile(tc.dialect, tc.interp, tc.login)
			if err != nil {
				t.Fatalf("BuildLaunchProfile(%v,%v,%v) 失败: %v", tc.dialect, tc.interp, tc.login, err)
			}
			if p.Dialect() != tc.wantDial || p.Interpreter() != tc.wantInter || p.LoginMode() != tc.wantLogin {
				t.Fatalf("组合不符: got=(%v,%v,%v) want=(%v,%v,%v)",
					p.Dialect(), p.Interpreter(), p.LoginMode(), tc.wantDial, tc.wantInter, tc.wantLogin)
			}
		})
	}

	invalidCases := []struct {
		dialect algebraic.Option[execution.LaunchDialect]
		interp  execution.Interpreter
		login   execution.LoginMode
	}{
		{someD(execution.DialectPOSIX), execution.InterpreterSH, execution.LoginModeLogin},
		{someD(execution.DialectRaw), execution.InterpreterPwsh, execution.LoginModeUnset},
		{noneD, execution.InterpreterServer, execution.LoginModeDisabled},
		{someD(execution.DialectCmd), execution.InterpreterBash, execution.LoginModeUnset},
	}
	for _, bad := range invalidCases {
		if _, err := clikit.BuildLaunchProfile(bad.dialect, bad.interp, bad.login); !errors.Is(err, clikit.ErrUsage) {
			t.Fatalf("非法组合 %+v 应返回 ErrUsage，实际=%v", bad, err)
		}
	}
}

func TestParseOctalPermBounds(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, okPerm := range []string{"0001", "0644", "0755", "0777"} {
		if _, err := clikit.ParseOctalPerm("--perm", okPerm); err != nil {
			t.Fatalf("合法权限 %q 不应失败: %v", okPerm, err)
		}
	}
	for _, badPerm := range []string{"0", "0000", "01000", "04755", "07777", "999", ""} {
		if _, err := clikit.ParseOctalPerm("--perm", badPerm); !errors.Is(err, clikit.ErrUsage) {
			t.Fatalf("越界/非法权限 %q 应返回 ErrUsage，实际=%v", badPerm, err)
		}
	}
}

func TestParseLongFlagNameAndJSONPreservation(t *testing.T) {
	defer goleak.VerifyNone(t)

	if n, v, hasEq, isLong := clikit.ParseLongFlagName("--foo=bar"); !isLong || !hasEq || n != "foo" || v != "bar" {
		t.Fatalf("ParseLongFlagName(--foo=bar) 异常: %q %q %v %v", n, v, hasEq, isLong)
	}
	for _, nonLong := range []string{"foo", "foo=bar", "-f", "-", "--", "--=v"} {
		if _, _, _, isLong := clikit.ParseLongFlagName(nonLong); isLong {
			t.Fatalf("%q 不应被视为长选项", nonLong)
		}
	}
	if !clikit.HasJSONFlag([]string{"--json=false", "--json=true"}) || clikit.HasJSONFlag([]string{"--json", "--json=false"}) {
		t.Fatalf("HasJSONFlag 末次覆盖语义异常")
	}
	if clikit.HasJSONFlag([]string{"--", "--json"}) {
		t.Fatalf("HasJSONFlag 不得扫描 `--` 之后的参数")
	}
	cf, _, err := clikit.ParseGlobalPrefix([]string{"--json", "--policy", "invalid", "ssh", "web"})
	if !errors.Is(err, clikit.ErrUsage) || !cf.JSON {
		t.Fatalf("全局前缀报错时必须保留已解析的 --json 标志: cf=%+v err=%v", cf, err)
	}
}

func TestScanPreFlags_CommandAwareJSONAndShortClusterHelp(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 1. 远端参数或选项值中的 --json 绝不得误判为 CLI JSON 模式。
	noJSONCases := []struct {
		name    string
		args    []string
		wantErr bool
	}{
		{"ssh_bad_lang_remote_json", []string{"ssh", "--lang=fr", "web", "echo", "--json"}, true},
		{"ssh_short_l_val_json_bad_lang", []string{"ssh", "-l", "--json", "--lang=fr", "web"}, true},
		{"global_policy_val_json", []string{"--policy", "--json", "ssh", "web"}, false},
		{"ssh_bad_short_remote_json", []string{"ssh", "-z", "web", "mytool", "--json"}, false},
		{"exec_bad_short_remote_json", []string{"exec", "-z", "web", "mytool", "--json"}, false},
		{"hosts_desc_val_json", []string{"hosts", "create-host", "--desc", "--json"}, false},
		{"hosts_profile_val_json", []string{"hosts", "quick-add", "--profile", "--json", "10.0.0.1"}, false},
		{"config_sync_source_val_json", []string{"config", "import", "--sync-source", "--json", "--format", "csv", "--stdin"}, false},
		{"ssh_short_hl_bad_lang", []string{"ssh", "-hl", "--lang=fr"}, true},
		{"ssh_short_thl_bad_lang", []string{"ssh", "-thl", "--lang=fr"}, true},
	}
	for _, tc := range noJSONCases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := clikit.ScanPreFlags(tc.args)
			if tc.wantErr != (err != nil) {
				t.Fatalf("ScanPreFlags(%v) err=%v, wantErr=%v", tc.args, err, tc.wantErr)
			}
			if res.JSON || clikit.HasJSONFlag(tc.args) {
				t.Fatalf("args=%v 不得误判为 JSON 模式: res=%+v", tc.args, res)
			}
		})
	}

	// 2. -hl --lang=zh 不得被 -l 吞掉，且 ssh/exec 子命令上下文 HasJSONFlagForCommand 同样不误判远端 --json。
	resHL, err := clikit.ScanPreFlags([]string{"ssh", "-hl", "--lang=zh"})
	if err != nil || resHL.Locale.OrElse(domi18n.LocaleInvalid) != domi18n.LocaleZh {
		t.Fatalf("ssh -hl --lang=zh 应识别 LocaleZh: res=%+v err=%v", resHL, err)
	}
	resErrJSON, err := clikit.ScanPreFlags([]string{"ssh", "--lang=fr", "--json", "web", "echo", "--json=false"})
	if !errors.Is(err, clikit.ErrUsage) || !resErrJSON.JSON {
		t.Fatalf("ssh --lang=fr --json 应在保留 JSON=true 的同时返回 ErrUsage: res=%+v err=%v", resErrJSON, err)
	}
	if clikit.HasJSONFlagForCommand("ssh", []string{"-z", "web", "mytool", "--json"}) {
		t.Fatalf("HasJSONFlagForCommand(ssh) 不得误判远端 --json")
	}
	if clikit.HasJSONFlagForCommand("exec", []string{"-z", "web", "mytool", "--json"}) {
		t.Fatalf("HasJSONFlagForCommand(exec) 不得误判远端 --json")
	}
	if clikit.HasJSONFlagForCommand("hosts", []string{"create-host", "--desc", "--json"}) {
		t.Fatalf("HasJSONFlagForCommand(hosts) 不得误判 --desc 参数值 --json")
	}
}

func TestConsumeSubcommandPrefixAndWithPrefix(t *testing.T) {
	defer goleak.VerifyNone(t)

	prefix, rest, err := clikit.ConsumeSubcommandPrefix([]string{"--lang", "zh", "--json", "--policy", "strict_agent", "list", "--kind", "all"})
	if err != nil {
		t.Fatalf("ConsumeSubcommandPrefix 失败: %v", err)
	}
	if !prefix.JSON || prefix.Policy != engine.PolicyProfileStrictAgent ||
		prefix.Locale.OrElse(domi18n.LocaleInvalid) != domi18n.LocaleZh {
		t.Fatalf("前置通用标志解析异常: %+v", prefix)
	}
	if !slices.Equal(rest, []string{"list", "--kind", "all"}) {
		t.Fatalf("剩余子命令参数失配: %v", rest)
	}

	helpPrefix, helpRest, err := clikit.ConsumeSubcommandPrefix([]string{"--lang", "zh", "--help"})
	if err != nil || !helpPrefix.ShowHelp || len(helpRest) != 0 {
		t.Fatalf("--lang zh --help 应置位 ShowHelp: prefix=%+v rest=%v err=%v", helpPrefix, helpRest, err)
	}

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	baseRT := &clikit.Runtime{Catalog: cat, Localizer: cat.For(domi18n.LocaleEn)}
	nextRT := baseRT.WithPrefix(prefix)
	if nextRT.EffectiveLocale() != domi18n.LocaleZh || !nextRT.EffectiveJSON(false) ||
		nextRT.EffectiveInitOptions(engine.PolicyProfileInvalid).PolicyProfile != engine.PolicyProfileStrictAgent {
		t.Fatalf("WithPrefix 未正确合并前置通用标志: next=%+v", nextRT)
	}
	if baseRT.EffectiveLocale() != domi18n.LocaleEn || baseRT.EffectiveJSON(false) {
		t.Fatalf("WithPrefix 不得修改原 Runtime")
	}
}

func TestWithPrefix_PreservesAuthoritativeLocaleAndLastWinsJSON(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	// 1. 当 Runtime.Global.Locale 已由 App.Run 锁定（IsSome），中置 prefix.Locale 严禁覆盖语言或 Localizer。
	authRT := &clikit.Runtime{
		Catalog:   cat,
		Localizer: cat.For(domi18n.LocaleZh),
		Global:    clikit.CommonFlags{Locale: algebraic.Some(domi18n.LocaleZh)},
	}
	enPrefix, _, err := clikit.ConsumeSubcommandPrefix([]string{"--lang", "en", "list"})
	if err != nil {
		t.Fatalf("ConsumeSubcommandPrefix 失败: %v", err)
	}
	kept := authRT.WithPrefix(enPrefix)
	if kept.EffectiveLocale() != domi18n.LocaleZh || kept.Loc().Locale() != domi18n.LocaleZh ||
		kept.Global.Locale.OrElse(domi18n.LocaleInvalid) != domi18n.LocaleZh {
		t.Fatalf("Global.Locale 已锁定时 WithPrefix 不得被中置 --lang 覆写: locale=%s loc=%s global=%v",
			kept.EffectiveLocale(), kept.Loc().Locale(), kept.Global.Locale)
	}

	// 2. 绕过 App.Run（Global.Locale=None）时，即使 Catalog 为 nil 也能回退应用 prefix.Locale。
	noCatRT := &clikit.Runtime{}
	zhPrefix, _, err := clikit.ConsumeSubcommandPrefix([]string{"--lang", "zh", "--help"})
	if err != nil {
		t.Fatalf("ConsumeSubcommandPrefix 失败: %v", err)
	}
	applied := noCatRT.WithPrefix(zhPrefix)
	if applied.EffectiveLocale() != domi18n.LocaleZh || applied.Loc().Locale() != domi18n.LocaleZh {
		t.Fatalf("Global.Locale 为 None 时 WithPrefix 应回退生效 prefix.Locale: eff=%s loc=%s",
			applied.EffectiveLocale(), applied.Loc().Locale())
	}

	// 3. MergeCommonFlags 与 EffectiveJSON 对显式 --json=false 服从末次覆盖，同时未指定时继承前置 --json。
	assertMergeAndEffectiveJSON(t)
}

func assertMergeAndEffectiveJSON(t *testing.T) {
	t.Helper()
	base := clikit.CommonFlags{JSON: true, JSONExplicit: algebraic.Some(true)}
	if m := clikit.MergeCommonFlags(base, clikit.CommonFlags{}); !m.JSON || !m.JSONExplicit.OrElse(false) {
		t.Fatalf("空 overlay 应继承 base.JSON=true: %+v", m)
	}
	offOverlay := clikit.CommonFlags{JSON: false, JSONExplicit: algebraic.Some(false)}
	if m := clikit.MergeCommonFlags(base, offOverlay); m.JSON || m.JSONExplicit.OrElse(true) {
		t.Fatalf("显式 --json=false 应覆写 base.JSON=true: %+v", m)
	}

	rtOff := &clikit.Runtime{Global: base, PreScannedJSON: algebraic.Some(false)}
	if rtOff.EffectiveJSON(true) {
		t.Fatalf("PreScannedJSON=Some(false) 应覆写 Global.JSON 与 localJSON")
	}
	rtFallback := &clikit.Runtime{Global: clikit.CommonFlags{JSON: true}}
	if !rtFallback.EffectiveJSON(false) {
		t.Fatalf("PreScannedJSON=None 时应回退保留 Global.JSON=true")
	}

	var out, errBuf bytes.Buffer
	directRT := &clikit.Runtime{Stdout: &out, Stderr: &errBuf}
	d := directRT.PrepareSubcommand("hosts", []string{"--lang", "en", "--json", "list", "--lang", "zh", "--json=false"}, nil)
	if d.Handled || d.Sub != "list" || d.RT.EffectiveLocale() != domi18n.LocaleZh || d.RT.EffectiveJSON(false) {
		t.Fatalf("PrepareSubcommand 直接调用应保留完整参数末次覆盖语义: sub=%q loc=%s json=%v",
			d.Sub, d.RT.EffectiveLocale(), d.RT.EffectiveJSON(false))
	}
}

func TestParseNonEmptyCSV_AndDNSServerMergePrecedence(t *testing.T) {
	defer goleak.VerifyNone(t)

	got, err := clikit.ParseNonEmptyCSV("--targets", " web1 , web2 ")
	if err != nil || !slices.Equal(got, []string{"web1", "web2"}) {
		t.Fatalf("ParseNonEmptyCSV 正常解析异常: got=%v err=%v", got, err)
	}
	for _, bad := range []string{"", "   ", ",", " , , ", ",web1", "web1,", "web1,,web2", "1.1.1.1, ,8.8.8.8"} {
		if items, err := clikit.ParseNonEmptyCSV("--targets", bad); !errors.Is(err, clikit.ErrUsage) {
			t.Fatalf("ParseNonEmptyCSV(%q) 应返回 ErrUsage，实际 items=%v err=%v", bad, items, err)
		}
	}

	// --dns-server 严格拒绝空值、纯逗号、空项（如 "1.1.1.1,,8.8.8.8"）及前导零端口（如 "1.1.1.1:053"）。
	for _, badDNS := range []string{"", " ", ",", ",,,", "1.1.1.1,,8.8.8.8", ",1.1.1.1", "1.1.1.1,", "1.1.1.1:053"} {
		if _, _, err := clikit.ParseGlobalPrefix([]string{"--dns-server", badDNS, "ssh", "web"}); !errors.Is(err, clikit.ErrUsage) {
			t.Fatalf("--dns-server %q 应返回 ErrUsage，实际=%v", badDNS, err)
		}
	}

	// MergeCommonFlags 明确文档化 --dns-server 覆盖语义：子命令指定时整组替换全局列表，未指定时继承全局列表。
	globalCF, _, err := clikit.ParseGlobalPrefix([]string{"--dns-server", "1.1.1.1,9.9.9.9", "ssh", "web"})
	if err != nil || !slices.Equal(globalCF.DNSServers, []string{"1.1.1.1:53", "9.9.9.9:53"}) {
		t.Fatalf("全局 --dns-server 解析异常: cf=%+v err=%v", globalCF, err)
	}
	inherited := clikit.MergeCommonFlags(globalCF, clikit.CommonFlags{})
	if !slices.Equal(inherited.DNSServers, []string{"1.1.1.1:53", "9.9.9.9:53"}) {
		t.Fatalf("子命令未指定 --dns-server 时应继承全局列表: got=%v", inherited.DNSServers)
	}
	subCF, _, err := clikit.ConsumeSubcommandPrefix([]string{"--dns-server", "8.8.8.8", "list"})
	if err != nil {
		t.Fatalf("子命令 --dns-server 解析失败: %v", err)
	}
	replaced := clikit.MergeCommonFlags(globalCF, subCF)
	if !slices.Equal(replaced.DNSServers, []string{"8.8.8.8:53"}) {
		t.Fatalf("子命令显式 --dns-server 应整组替换全局列表: got=%v", replaced.DNSServers)
	}
}
