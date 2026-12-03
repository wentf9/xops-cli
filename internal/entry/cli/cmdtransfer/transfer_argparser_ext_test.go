package cmdtransfer_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type argparserTransferFixture struct {
	stub           *p3TransferStub
	rt             *clikit.Runtime
	stdout         *bytes.Buffer
	stderr         *bytes.Buffer
	factoryCalls   int
	lastInitOpts   clikit.EngineInitOptions
	lastShellReq   clikit.SFTPShellStartRequest
	shellCalls     int
	localReadCalls int
}

func newArgparserTransferFixture(t *testing.T, cat *i18n.Catalog, globalJSON, stderrTTY bool) *argparserTransferFixture {
	t.Helper()
	var stdout, stderr bytes.Buffer
	fx := &argparserTransferFixture{
		stub:   &p3TransferStub{emitProgress: true},
		stdout: &stdout,
		stderr: &stderr,
	}
	fx.rt = &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &stdout,
		Stderr:          &stderr,
		ShutdownTimeout: time.Second,
		Catalog:         cat,
		Global:          clikit.CommonFlags{JSON: globalJSON},
		EngineFactory: func(_ context.Context, opts clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			fx.factoryCalls++
			fx.lastInitOpts = opts
			return clikit.EngineHandle{Runner: fx.stub}, nil
		},
		Hooks: clikit.SubEntryHooks{
			StderrIsTTY: func() bool { return stderrTTY },
			ResolveWorkDir: func() (pathalg.LocalDir, error) {
				return pathalg.ParseLocalDir("/tmp/work")
			},
			RunSFTPShell: func(_ context.Context, req clikit.SFTPShellStartRequest) error {
				fx.shellCalls++
				fx.lastShellReq = req
				return nil
			},
			ReadOperatorFile: func(_ context.Context, _ pathalg.LocalSourcePath, _ pathalg.SymlinkPolicy, _ int64) ([]byte, error) {
				fx.localReadCalls++
				return []byte("local"), nil
			},
		},
	}
	return fx
}

func TestRunSCP_EffectiveJSONAndResolveHelpCommon(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat := mustLoadTransferCatalog(t)

	// 1. R-N6: Global.JSON=true 下解析早退，--json=false 覆写为纯文本错，未显式声明仍输出 JSON。
	assertTransferEarlyUsageJSON(t, cat, true, []string{"--json=false", "--badflag"}, false, cmdtransfer.RunSCP)
	assertTransferEarlyUsageJSON(t, cat, true, []string{"--badflag"}, true, cmdtransfer.RunSCP)
	assertTransferEarlyUsageJSON(t, cat, true, []string{"-I", "hosts.txt", "--json=false", "a", "web:/b"}, false, cmdtransfer.RunSCP)

	// 2. R-M3: 正常路径 Global.JSON=true + --json=false 输出纯文本结果。
	fx := newArgparserTransferFixture(t, cat, true, false)
	if code := cmdtransfer.RunSCP(context.Background(), fx.rt, []string{"--json=false", "/tmp/a.txt", "web:/tmp/a.txt"}); code != clikit.ExitOK {
		t.Fatalf("scp --json=false 失败: code=%d stderr=%q", code, fx.stderr.String())
	}
	if strings.HasPrefix(strings.TrimSpace(fx.stdout.String()), "{") {
		t.Fatalf("Global.JSON=true 搭配 --json=false 不应输出 JSON: %q", fx.stdout.String())
	}

	// 3. R-N7: 帮助短路优先于业务回放（含 --port abc -h、-I hosts.txt -h、后置 --lang zh 与末次覆盖）。
	for _, tc := range []struct {
		args   []string
		substr string
	}{
		{[]string{"-h", "--lang", "zh"}, "远端主机连接端口"},
		{[]string{"--lang", "zh", "-h", "--lang", "en"}, "Port to connect to"},
		{[]string{"--port", "abc", "-h"}, "xops scp"},
		{[]string{"-I", "hosts.txt", "-h", "--lang", "zh"}, "远端主机连接端口"},
		{[]string{"-h", "--badflag"}, "xops scp"},
	} {
		fxHelp := newArgparserTransferFixture(t, cat, false, false)
		if code := cmdtransfer.RunSCP(context.Background(), fxHelp.rt, tc.args); code != clikit.ExitOK || fxHelp.factoryCalls != 0 || !strings.Contains(fxHelp.stdout.String(), tc.substr) {
			t.Fatalf("RunSCP(%v) 帮助收口异常: code=%d calls=%d out=%q err=%q", tc.args, code, fxHelp.factoryCalls, fxHelp.stdout.String(), fxHelp.stderr.String())
		}
	}

	// 4. R-N7 + R-N6: 帮助路径非法 --lang 返 ExitUsage 并遵循三态 JSON。
	assertTransferEarlyUsageJSON(t, cat, false, []string{"--lang", "fr", "-h"}, false, cmdtransfer.RunSCP)
	assertTransferEarlyUsageJSON(t, cat, false, []string{"-h", "--lang", "fr"}, false, cmdtransfer.RunSCP)
	assertTransferEarlyUsageJSON(t, cat, false, []string{"-h", "--lang", "fr", "--json"}, true, cmdtransfer.RunSCP)
	assertTransferEarlyUsageJSON(t, cat, true, []string{"-h", "--lang", "fr", "--json=false"}, false, cmdtransfer.RunSCP)

	// 5. 独立 -h 禁混写：配合 ScanPreFlags（模拟 App.Run）捕获后置 --lang=zh 并渲染中文报错。
	pre, preErr := clikit.ScanPreFlags([]string{"scp", "-hl", "--lang=zh", "a", "web:/b"})
	if preErr != nil || pre.Locale != algebraic.Some(domi18n.LocaleZh) {
		t.Fatalf("ScanPreFlags(scp -hl --lang=zh) 应捕获 LocaleZh: pre=%+v err=%v", pre, preErr)
	}
	fxCluster := newArgparserTransferFixture(t, cat, false, false)
	fxCluster.rt.Localizer = cat.For(domi18n.LocaleZh)
	if code := cmdtransfer.RunSCP(context.Background(), fxCluster.rt, []string{"-hl", "--lang=zh", "a", "web:/b"}); code != clikit.ExitUsage || fxCluster.factoryCalls != 0 || !strings.Contains(fxCluster.stderr.String(), "混写") {
		t.Fatalf("scp -hl --lang=zh 应返回中文混写错误: code=%d calls=%d err=%q", code, fxCluster.factoryCalls, fxCluster.stderr.String())
	}
}

func TestRunSFTP_OptionalSubcommandHelpAndEffectiveJSON(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat := mustLoadTransferCatalog(t)

	assertSFTPHelpAndEarlyJSON(t, cat)
	assertSFTPOptionalSubcommandBoundaries(t, cat)
}

func assertSFTPHelpAndEarlyJSON(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	// 1. R-N6: Global.JSON=true 下前置与子命令内 --json=false 覆写早退为纯文本。
	assertTransferEarlyUsageJSON(t, cat, true, []string{"--json=false", "--badflag"}, false, cmdtransfer.RunSFTP)
	assertTransferEarlyUsageJSON(t, cat, true, []string{"ls", "--json=false", "--badflag", "web", "/etc"}, false, cmdtransfer.RunSFTP)
	assertTransferEarlyUsageJSON(t, cat, true, []string{"--badflag"}, true, cmdtransfer.RunSFTP)

	// 2. R-N7: sftp -P 2222 help / -P abc help / help -h / 空参 --lang zh / ls --port abc -h / -h --lang zh。
	for _, tc := range []struct {
		args   []string
		substr string
	}{
		{[]string{}, "xops sftp"},
		{[]string{"--lang", "zh"}, "用法："},
		{[]string{"-P", "2222", "help"}, "xops sftp"},
		{[]string{"-P", "abc", "help"}, "xops sftp"},
		{[]string{"-P", "2222", "help", "--lang", "zh"}, "用法："},
		{[]string{"help", "-h", "--lang", "zh"}, "用法："},
		{[]string{"-h", "--lang", "zh"}, "用法："},
		{[]string{"--lang", "zh", "-h", "--lang", "en"}, "Usage:"},
		{[]string{"ls", "--port", "abc", "-h"}, "xops sftp"},
		{[]string{"ls", "-h", "--lang", "zh"}, "用法："},
	} {
		fxHelp := newArgparserTransferFixture(t, cat, false, false)
		if code := cmdtransfer.RunSFTP(context.Background(), fxHelp.rt, tc.args); code != clikit.ExitOK || fxHelp.factoryCalls != 0 || fxHelp.shellCalls != 0 || !strings.Contains(fxHelp.stdout.String(), tc.substr) {
			t.Fatalf("RunSFTP(%v) 帮助收口异常: code=%d factory=%d shell=%d out=%q err=%q", tc.args, code, fxHelp.factoryCalls, fxHelp.shellCalls, fxHelp.stdout.String(), fxHelp.stderr.String())
		}
	}

	// 3. R-N7 + R-N6: 帮助路径非法 --lang 返 ExitUsage 并遵循三态 JSON。
	assertTransferEarlyUsageJSON(t, cat, false, []string{"--lang", "fr", "-h"}, false, cmdtransfer.RunSFTP)
	assertTransferEarlyUsageJSON(t, cat, false, []string{"-h", "--lang", "fr"}, false, cmdtransfer.RunSFTP)
	assertTransferEarlyUsageJSON(t, cat, false, []string{"-P", "2222", "help", "--lang", "fr"}, false, cmdtransfer.RunSFTP)
	assertTransferEarlyUsageJSON(t, cat, false, []string{"ls", "--lang", "fr", "-h"}, false, cmdtransfer.RunSFTP)
	assertTransferEarlyUsageJSON(t, cat, true, []string{"-P", "2222", "help", "--lang", "fr", "--json=false"}, false, cmdtransfer.RunSFTP)
}

func assertSFTPOptionalSubcommandBoundaries(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	// 4. OptionalSubcommand 边界：`sftp -- help` / `sftp -- ls` 进入交互目标，`sftp ls ls /etc` 单次跃迁禁重入。
	for _, host := range []string{"help", "ls"} {
		fxDash := newArgparserTransferFixture(t, cat, false, false)
		if code := cmdtransfer.RunSFTP(context.Background(), fxDash.rt, []string{"--", host}); code != clikit.ExitOK || fxDash.shellCalls != 1 || fxDash.lastShellReq.TargetSpec != host {
			t.Fatalf("sftp -- %s 应交互连接主机 %q: code=%d shell=%d target=%q err=%q", host, host, code, fxDash.shellCalls, fxDash.lastShellReq.TargetSpec, fxDash.stderr.String())
		}
	}
	fxLS := newArgparserTransferFixture(t, cat, false, false)
	if code := cmdtransfer.RunSFTP(context.Background(), fxLS.rt, []string{"-P", "2222", "ls", "ls", "/etc", "--user", "ops"}); code != clikit.ExitOK {
		t.Fatalf("sftp -P 2222 ls ls /etc --user ops 失败: code=%d stderr=%q", code, fxLS.stderr.String())
	}
	user, okUser := fxLS.stub.lastListReq.CLIOptions.User().Get()
	if fxLS.stub.lastListReq.TargetSpec != "ls" || fxLS.stub.lastListReq.Path.String() != "/etc" || fxLS.stub.lastListReq.CLIOptions.Port().OrElse(0) != 2222 || !okUser || user.String() != "ops" {
		t.Fatalf("sftp ls ls /etc 透传失配: %+v", fxLS.stub.lastListReq)
	}

	// 5. Global.JSON=true + --json=false 放行交互式 sftp；仅非通用标志（-P 2222）或裸 -- 不触发空参帮助；-hl --lang=zh 渲染中文混写错。
	fxJSONOff := newArgparserTransferFixture(t, cat, true, false)
	if code := cmdtransfer.RunSFTP(context.Background(), fxJSONOff.rt, []string{"--json=false", "web", "--port", "2222"}); code != clikit.ExitOK || fxJSONOff.shellCalls != 1 {
		t.Fatalf("Global.JSON=true + sftp --json=false web 应成功进入交互模式: code=%d shell=%d err=%q", code, fxJSONOff.shellCalls, fxJSONOff.stderr.String())
	}
	for _, noTarget := range [][]string{{"-P", "2222"}, {"--"}, {"-vh", "web"}} {
		assertTransferEarlyUsageJSON(t, cat, false, noTarget, false, cmdtransfer.RunSFTP)
	}
	preSFTP, preErr := clikit.ScanPreFlags([]string{"sftp", "-hl", "--lang=zh", "web"})
	if preErr != nil || preSFTP.Locale != algebraic.Some(domi18n.LocaleZh) {
		t.Fatalf("ScanPreFlags(sftp -hl --lang=zh web) 应捕获 LocaleZh: pre=%+v err=%v", preSFTP, preErr)
	}
	fxSFTPCluster := newArgparserTransferFixture(t, cat, false, false)
	fxSFTPCluster.rt.Localizer = cat.For(domi18n.LocaleZh)
	if code := cmdtransfer.RunSFTP(context.Background(), fxSFTPCluster.rt, []string{"-hl", "--lang=zh", "web"}); code != clikit.ExitUsage || fxSFTPCluster.shellCalls != 0 || !strings.Contains(fxSFTPCluster.stderr.String(), "混写") {
		t.Fatalf("sftp -hl --lang=zh 应返回中文混写错误: code=%d shell=%d err=%q", code, fxSFTPCluster.shellCalls, fxSFTPCluster.stderr.String())
	}
}

func TestRunSCPAndSFTP_UnifiedQuietDiagAndProgress(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat := mustLoadTransferCatalog(t)

	assertSCPUnifiedQuietDiagAndProgress(t, cat)
	assertSFTPInteractiveQuietDiagAndProgress(t, cat)
}

func assertSCPUnifiedQuietDiagAndProgress(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	for _, tc := range []struct {
		name         string
		args         []string
		wantQuiet    bool
		wantDiagSink bool
		wantProgress bool
	}{
		{"long_quiet", []string{"--quiet", "/tmp/a.txt", "web:/tmp/a.txt"}, true, false, false},
		{"short_q", []string{"-q", "/tmp/a.txt", "web:/tmp/a.txt"}, true, false, false},
		{"q_cleared", []string{"-q", "--quiet=false", "/tmp/a.txt", "web:/tmp/a.txt"}, false, false, true},
		{"quiet_then_v", []string{"--quiet", "-v", "/tmp/a.txt", "web:/tmp/a.txt"}, false, true, true},
		{"vv_then_quiet", []string{"-vv", "--quiet", "/tmp/a.txt", "web:/tmp/a.txt"}, true, false, false},
		{"vv_then_verbose_false", []string{"-vv", "--verbose=false", "/tmp/a.txt", "web:/tmp/a.txt"}, false, false, true},
	} {
		t.Run("scp_"+tc.name, func(t *testing.T) {
			fx := newArgparserTransferFixture(t, cat, false, true)
			if code := cmdtransfer.RunSCP(context.Background(), fx.rt, tc.args); code != clikit.ExitOK {
				t.Fatalf("scp %v 失败: code=%d stderr=%q", tc.args, code, fx.stderr.String())
			}
			if fx.lastInitOpts.Quiet != tc.wantQuiet || (fx.lastInitOpts.DiagnosticSink != nil) != tc.wantDiagSink {
				t.Fatalf("scp %v InitOptions 失配: quiet=%v sink=%v wantQuiet=%v wantSink=%v",
					tc.args, fx.lastInitOpts.Quiet, fx.lastInitOpts.DiagnosticSink != nil, tc.wantQuiet, tc.wantDiagSink)
			}
			if hasProgress := strings.Contains(fx.stderr.String(), "100%"); hasProgress != tc.wantProgress {
				t.Fatalf("scp %v 进度条状态失配: has=%v want=%v stderr=%q", tc.args, hasProgress, tc.wantProgress, fx.stderr.String())
			}
		})
	}
}

func assertSFTPInteractiveQuietDiagAndProgress(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	for _, tc := range []struct {
		name           string
		args           []string
		wantQuiet      bool
		wantNoProgress bool
		wantDiagSink   bool
	}{
		{"long_quiet", []string{"--quiet", "web"}, true, true, false},
		{"q_cleared", []string{"-q", "--quiet=false", "web"}, false, false, false},
		{"quiet_then_v", []string{"--quiet", "-v", "web"}, false, false, true},
		{"vv_then_quiet", []string{"-vv", "--quiet", "web"}, true, true, false},
	} {
		t.Run("sftp_"+tc.name, func(t *testing.T) {
			fx := newArgparserTransferFixture(t, cat, false, true)
			if code := cmdtransfer.RunSFTP(context.Background(), fx.rt, tc.args); code != clikit.ExitOK || fx.shellCalls != 1 {
				t.Fatalf("sftp %v 失败: code=%d shell=%d stderr=%q", tc.args, code, fx.shellCalls, fx.stderr.String())
			}
			if fx.lastShellReq.InitOptions.Quiet != tc.wantQuiet || fx.lastShellReq.NoProgress != tc.wantNoProgress || (fx.lastShellReq.InitOptions.DiagnosticSink != nil) != tc.wantDiagSink {
				t.Fatalf("sftp %v 交互请求失配: quiet=%v noProg=%v sink=%v want=(%v,%v,%v)",
					tc.args, fx.lastShellReq.InitOptions.Quiet, fx.lastShellReq.NoProgress, fx.lastShellReq.InitOptions.DiagnosticSink != nil,
					tc.wantQuiet, tc.wantNoProgress, tc.wantDiagSink)
			}
		})
	}
}

func mustLoadTransferCatalog(t *testing.T) *i18n.Catalog {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	return cat
}

func assertTransferEarlyUsageJSON(
	t *testing.T,
	cat *i18n.Catalog,
	globalJSON bool,
	args []string,
	wantJSON bool,
	run func(context.Context, *clikit.Runtime, []string) int,
) {
	t.Helper()
	fx := newArgparserTransferFixture(t, cat, globalJSON, false)
	if code := run(context.Background(), fx.rt, args); code != clikit.ExitUsage || fx.factoryCalls != 0 || fx.shellCalls != 0 {
		t.Fatalf("args=%v 期望 ExitUsage 且 0 触盘: code=%d factory=%d shell=%d out=%q err=%q",
			args, code, fx.factoryCalls, fx.shellCalls, fx.stdout.String(), fx.stderr.String())
	}
	if wantJSON {
		var env clikit.ErrorEnvelope
		if err := jsonv2.Unmarshal(fx.stdout.Bytes(), &env); err != nil || env.OK || env.ErrorCode != "usage_error" {
			t.Fatalf("args=%v 期望 JSON usage_error: err=%v out=%q errBuf=%q", args, err, fx.stdout.String(), fx.stderr.String())
		}
		return
	}
	if fx.stdout.Len() != 0 || fx.stderr.Len() == 0 {
		t.Fatalf("args=%v 期望纯文本错误（stdout 空、stderr 非空）: out=%q err=%q", args, fx.stdout.String(), fx.stderr.String())
	}
}

func TestRunTransfer_BlankTargetsAndEndpointsFailClosedZeroTouch(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat := mustLoadTransferCatalog(t)

	assertSFTPBlankTargetsAndNormalization(t, cat)
	assertSCPBlankEndpointsZeroTouch(t, cat)
}

func assertSFTPBlankTargetsAndNormalization(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	// 1. 交互式与 7 类单步子命令空串/空白/`-- ""` 目标一律解析期零触盘返 ExitUsage（且不触发本地读文件）。
	for _, args := range [][]string{
		{""},
		{"   "},
		{"--", ""},
		{"ls", "", "/etc"},
		{"ls", "   ", "/etc"},
		{"ls", "--", "", "/etc"},
		{"get", "   ", "/etc/hosts"},
		{"put", "   ", "/tmp/a", "/tmp/b"},
		{"write", "--file", "/tmp/local.txt", "   ", "/tmp/a"},
		{"mv", "   ", "/a", "/b"},
		{"chmod", "   ", "0644", "/a"},
		{"recover", "   ", "fedcba9876543210"},
	} {
		fx := newArgparserTransferFixture(t, cat, false, false)
		if code := cmdtransfer.RunSFTP(context.Background(), fx.rt, args); code != clikit.ExitUsage || fx.factoryCalls != 0 || fx.shellCalls != 0 || fx.localReadCalls != 0 {
			t.Fatalf("sftp %v 应零触盘返回 ExitUsage: code=%d factory=%d shell=%d read=%d err=%q",
				args, code, fx.factoryCalls, fx.shellCalls, fx.localReadCalls, fx.stderr.String())
		}
	}
	assertTransferEarlyUsageJSON(t, cat, false, []string{"ls", "--json", "   ", "/etc"}, true, cmdtransfer.RunSFTP)

	// 2. 子命令首位置目标去空白归一化；0 参 sftp recover 全量恢复正向保护；sftp ls "" -h 帮助短路优先。
	fxTrim := newArgparserTransferFixture(t, cat, false, false)
	if code := cmdtransfer.RunSFTP(context.Background(), fxTrim.rt, []string{"ls", "  web  ", "/etc"}); code != clikit.ExitOK || fxTrim.stub.lastListReq.TargetSpec != "web" {
		t.Fatalf("sftp ls 空白包裹目标应归一化为 web: code=%d target=%q err=%q", code, fxTrim.stub.lastListReq.TargetSpec, fxTrim.stderr.String())
	}
	fxRecAll := newArgparserTransferFixture(t, cat, false, false)
	if code := cmdtransfer.RunSFTP(context.Background(), fxRecAll.rt, []string{"recover"}); code != clikit.ExitOK || fxRecAll.factoryCalls != 1 {
		t.Fatalf("0 参 sftp recover 应正常执行全量恢复: code=%d factory=%d err=%q", code, fxRecAll.factoryCalls, fxRecAll.stderr.String())
	}
	fxHelp := newArgparserTransferFixture(t, cat, false, false)
	if code := cmdtransfer.RunSFTP(context.Background(), fxHelp.rt, []string{"ls", "", "-h", "--lang", "zh"}); code != clikit.ExitOK || fxHelp.factoryCalls != 0 || !strings.Contains(fxHelp.stdout.String(), "用法：") {
		t.Fatalf("sftp ls \"\" -h --lang zh 应优先短路中文帮助: code=%d factory=%d out=%q err=%q", code, fxHelp.factoryCalls, fxHelp.stdout.String(), fxHelp.stderr.String())
	}
}

func assertSCPBlankEndpointsZeroTouch(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	// 覆盖上传、下载、批量上传、中继 4 模式的空/空白源与目标端点，均须解析期零触盘返 ExitUsage。
	for _, args := range [][]string{
		{"", "web:/tmp/b"},
		{"   ", "web:/tmp/b"},
		{"--", "", "web:/tmp/b"},
		{"web:/tmp/a", ""},
		{"web:/tmp/a", "   "},
		{"--all", "", "/tmp/b"},
		{"--all", "/tmp/a", "   "},
		{"host-a:/tmp/a", "   "},
	} {
		assertTransferEarlyUsageJSON(t, cat, false, args, false, cmdtransfer.RunSCP)
	}
	assertTransferEarlyUsageJSON(t, cat, false, []string{"--json", "", "web:/tmp/b"}, true, cmdtransfer.RunSCP)
	assertTransferEarlyUsageJSON(t, cat, false, []string{"--json", "--all", "/tmp/a", "   "}, true, cmdtransfer.RunSCP)

	// 帮助短路仍优先于空端点校验（R-N7）。
	fxHelp := newArgparserTransferFixture(t, cat, false, false)
	if code := cmdtransfer.RunSCP(context.Background(), fxHelp.rt, []string{"", "web:/tmp/b", "-h"}); code != clikit.ExitOK || fxHelp.factoryCalls != 0 || !strings.Contains(fxHelp.stdout.String(), "xops scp") {
		t.Fatalf("scp \"\" web:/tmp/b -h 应优先短路帮助: code=%d factory=%d out=%q err=%q", code, fxHelp.factoryCalls, fxHelp.stdout.String(), fxHelp.stderr.String())
	}
}
