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
			return transferHandle(fx.stub), nil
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

	assertTransferEarlyUsageJSON(t, cat, true, []string{"--json=false", "--badflag"}, false, cmdtransfer.RunSCP)
	assertTransferEarlyUsageJSON(t, cat, true, []string{"--badflag"}, true, cmdtransfer.RunSCP)
	assertTransferEarlyUsageJSON(t, cat, true, []string{"-I", "hosts.txt", "--json=false", "a", "web:/b"}, false, cmdtransfer.RunSCP)

	fx := newArgparserTransferFixture(t, cat, true, false)
	if code := cmdtransfer.RunSCP(context.Background(), fx.rt, []string{"--json=false", "/tmp/a.txt", "web:/tmp/a.txt"}); code != clikit.ExitOK {
		t.Fatalf("scp --json=false 失败: code=%d stderr=%q", code, fx.stderr.String())
	}
	if strings.HasPrefix(strings.TrimSpace(fx.stdout.String()), "{") {
		t.Fatalf("Global.JSON=true 搭配 --json=false 不应输出 JSON: %q", fx.stdout.String())
	}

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

	assertTransferEarlyUsageJSON(t, cat, false, []string{"--lang", "fr", "-h"}, false, cmdtransfer.RunSCP)
	assertTransferEarlyUsageJSON(t, cat, false, []string{"-h", "--lang", "fr"}, false, cmdtransfer.RunSCP)
	assertTransferEarlyUsageJSON(t, cat, false, []string{"-h", "--lang", "fr", "--json"}, true, cmdtransfer.RunSCP)
	assertTransferEarlyUsageJSON(t, cat, true, []string{"-h", "--lang", "fr", "--json=false"}, false, cmdtransfer.RunSCP)

	pre, preErr := clikit.ScanPreFlags([]string{"scp", "-hl", "--lang=zh", "a", "web:/b"})
	if preErr != nil || pre.Locale != algebraic.Some(domi18n.LocaleZh) {
		t.Fatalf("ScanPreFlags(scp -hl --lang=zh) 应捕获 LocaleZh: pre=%+v err=%v", pre, preErr)
	}
	fxCluster := newArgparserTransferFixture(t, cat, false, false)
	fxCluster.rt.Localizer = cat.For(domi18n.LocaleZh)
	if code := cmdtransfer.RunSCP(context.Background(), fxCluster.rt, []string{"-hl", "--lang=zh", "a", "web:/b"}); code != clikit.ExitUsage ||
		fxCluster.factoryCalls != 0 || !strings.Contains(fxCluster.stderr.String(), "混写") {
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
	assertTransferEarlyUsageJSON(t, cat, true, []string{"--json=false", "--badflag"}, false, cmdtransfer.RunSFTP)
	assertTransferEarlyUsageJSON(t, cat, true, []string{"ls", "--json=false", "--badflag", "web", "/etc"}, false, cmdtransfer.RunSFTP)
	assertTransferEarlyUsageJSON(t, cat, true, []string{"--badflag"}, true, cmdtransfer.RunSFTP)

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
		if code := cmdtransfer.RunSFTP(context.Background(), fxHelp.rt, tc.args); code != clikit.ExitOK ||
			fxHelp.factoryCalls != 0 || fxHelp.shellCalls != 0 || !strings.Contains(fxHelp.stdout.String(), tc.substr) {
			t.Fatalf("RunSFTP(%v) 帮助收口异常: code=%d factory=%d shell=%d out=%q err=%q", tc.args, code, fxHelp.factoryCalls, fxHelp.shellCalls, fxHelp.stdout.String(), fxHelp.stderr.String())
		}
	}

	assertTransferEarlyUsageJSON(t, cat, false, []string{"--lang", "fr", "-h"}, false, cmdtransfer.RunSFTP)
	assertTransferEarlyUsageJSON(t, cat, false, []string{"-h", "--lang", "fr"}, false, cmdtransfer.RunSFTP)
	assertTransferEarlyUsageJSON(t, cat, false, []string{"-P", "2222", "help", "--lang", "fr"}, false, cmdtransfer.RunSFTP)
	assertTransferEarlyUsageJSON(t, cat, false, []string{"ls", "--lang", "fr", "-h"}, false, cmdtransfer.RunSFTP)
	assertTransferEarlyUsageJSON(t, cat, true, []string{"-P", "2222", "help", "--lang", "fr", "--json=false"}, false, cmdtransfer.RunSFTP)
}

func assertSFTPOptionalSubcommandBoundaries(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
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
	if code := cmdtransfer.RunSFTP(context.Background(), fxSFTPCluster.rt, []string{"-hl", "--lang=zh", "web"}); code != clikit.ExitUsage ||
		fxSFTPCluster.shellCalls != 0 || !strings.Contains(fxSFTPCluster.stderr.String(), "混写") {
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

	fxTrim := newArgparserTransferFixture(t, cat, false, false)
	if code := cmdtransfer.RunSFTP(context.Background(), fxTrim.rt, []string{"ls", "  web  ", "/etc"}); code != clikit.ExitOK || fxTrim.stub.lastListReq.TargetSpec != "web" {
		t.Fatalf("sftp ls 空白包裹目标应归一化为 web: code=%d target=%q err=%q", code, fxTrim.stub.lastListReq.TargetSpec, fxTrim.stderr.String())
	}
	fxRecAll := newArgparserTransferFixture(t, cat, false, false)
	if code := cmdtransfer.RunSFTP(context.Background(), fxRecAll.rt, []string{"recover"}); code != clikit.ExitOK || fxRecAll.factoryCalls != 1 {
		t.Fatalf("0 参 sftp recover 应正常执行全量恢复: code=%d factory=%d err=%q", code, fxRecAll.factoryCalls, fxRecAll.stderr.String())
	}
	fxHelp := newArgparserTransferFixture(t, cat, false, false)
	if code := cmdtransfer.RunSFTP(context.Background(), fxHelp.rt, []string{"ls", "", "-h", "--lang", "zh"}); code != clikit.ExitOK ||
		fxHelp.factoryCalls != 0 || !strings.Contains(fxHelp.stdout.String(), "用法：") {
		t.Fatalf("sftp ls \"\" -h --lang zh 应优先短路中文帮助: code=%d factory=%d out=%q err=%q", code, fxHelp.factoryCalls, fxHelp.stdout.String(), fxHelp.stderr.String())
	}
}

func assertSCPBlankEndpointsZeroTouch(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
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

	fxHelp := newArgparserTransferFixture(t, cat, false, false)
	if code := cmdtransfer.RunSCP(context.Background(), fxHelp.rt, []string{"", "web:/tmp/b", "-h"}); code != clikit.ExitOK ||
		fxHelp.factoryCalls != 0 || !strings.Contains(fxHelp.stdout.String(), "xops scp") {
		t.Fatalf("scp \"\" web:/tmp/b -h 应优先短路帮助: code=%d factory=%d out=%q err=%q", code, fxHelp.factoryCalls, fxHelp.stdout.String(), fxHelp.stderr.String())
	}
}

func TestRunSFTP_InteractiveSessionDefaultTransferPassThrough(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat := mustLoadTransferCatalog(t)

	fx := newArgparserTransferFixture(t, cat, false, true)
	args := []string{"-f", "--concurrency", "8", "--chunk-size", "1048576", "--preserve", "--resume", "-r", "-p", "2222", "web-01"}
	if code := cmdtransfer.RunSFTP(context.Background(), fx.rt, args); code != clikit.ExitOK || fx.shellCalls != 1 {
		t.Fatalf("sftp %v 失败: code=%d shell=%d stderr=%q", args, code, fx.shellCalls, fx.stderr.String())
	}
	req := fx.lastShellReq
	if req.TargetSpec != "web-01" ||
		req.CLIOptions.Port().OrElse(0) != 2222 ||
		req.DefaultOverwrite != clikit.DefaultOverwriteForce ||
		req.DefaultConcurrency != 8 || req.DefaultChunkSize != 1048576 ||
		!req.DefaultPreserve || !req.DefaultResume || !req.DefaultRecursive {
		t.Fatalf("SFTPShellStartRequest 默认传输参数透传失配: %+v", req)
	}

	fxNoClob := newArgparserTransferFixture(t, cat, false, true)
	if code := cmdtransfer.RunSFTP(context.Background(), fxNoClob.rt, []string{"-n", "web-01"}); code != clikit.ExitOK || fxNoClob.shellCalls != 1 {
		t.Fatalf("sftp -n web-01 失败: code=%d shell=%d stderr=%q", code, fxNoClob.shellCalls, fxNoClob.stderr.String())
	}
	if fxNoClob.lastShellReq.DefaultOverwrite != clikit.DefaultOverwriteNoClobber {
		t.Fatalf("sftp -n 应仅置位 DefaultOverwriteNoClobber: %+v", fxNoClob.lastShellReq)
	}

	for _, conflict := range [][]string{
		{"-f", "-n", "web-01"},
		{"--force", "--no-clobber", "web-01"},
		{"-fn", "web-01"},
	} {
		assertTransferEarlyUsageJSON(t, cat, false, conflict, false, cmdtransfer.RunSFTP)
	}
}
