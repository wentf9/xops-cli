package cmdssh_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type uxExecStub struct {
	p3SSHStub
	execFn     func(context.Context, engine.ExecRequest) (execution.ExecutionOutcome, error)
	execPrivFn func(context.Context, engine.PrivilegeExecRequest) (execution.ExecutionOutcome, error)
	probeMuxFn func(context.Context, engine.MuxControlRequest) (engine.MuxControlResponse, error)
	ctrlMuxFn  func(context.Context, engine.MuxControlRequest) (engine.MuxControlResponse, error)
	connInfoFn func(context.Context, engine.MuxControlRequest) (engine.MuxConnInfo, error)
	channelsFn func(context.Context, engine.MuxControlRequest) (engine.ActiveChannelSnapshot, error)
}

func (s *uxExecStub) Exec(ctx context.Context, req engine.ExecRequest) (execution.ExecutionOutcome, error) {
	if s.execFn != nil {
		return s.execFn(ctx, req)
	}
	return s.p3SSHStub.Exec(ctx, req)
}

func (s *uxExecStub) ExecPrivileged(ctx context.Context, req engine.PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
	if s.execPrivFn != nil {
		return s.execPrivFn(ctx, req)
	}
	return s.p3SSHStub.ExecPrivileged(ctx, req)
}

func (s *uxExecStub) ProbeMux(ctx context.Context, req engine.MuxControlRequest) (engine.MuxControlResponse, error) {
	if s.probeMuxFn != nil {
		return s.probeMuxFn(ctx, req)
	}
	return s.p3SSHStub.ProbeMux(ctx, req)
}

func (s *uxExecStub) ControlMux(ctx context.Context, req engine.MuxControlRequest) (engine.MuxControlResponse, error) {
	if s.ctrlMuxFn != nil {
		return s.ctrlMuxFn(ctx, req)
	}
	return s.p3SSHStub.ControlMux(ctx, req)
}

func (s *uxExecStub) QueryMuxConnInfo(ctx context.Context, req engine.MuxControlRequest) (zero engine.MuxConnInfo, err error) {
	if s.connInfoFn != nil {
		return s.connInfoFn(ctx, req)
	}
	return zero, engine.ErrUnsupported
}

func (s *uxExecStub) QueryMuxChannels(ctx context.Context, req engine.MuxControlRequest) (zero engine.ActiveChannelSnapshot, err error) {
	if s.channelsFn != nil {
		return s.channelsFn(ctx, req)
	}
	return zero, engine.ErrUnsupported
}

func mustUnmarshalUX[T any](t *testing.T, raw string) T {
	t.Helper()
	var v T
	if err := jsonv2.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatalf("jsonv2.Unmarshal(%s): %v", raw, err)
	}
	return v
}

func newUXRuntime(t *testing.T, stub *uxExecStub, stdin string) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{
		Catalog:         cat,
		Stdin:           strings.NewReader(stdin),
		Stdout:          &stdout,
		Stderr:          &stderr,
		ShutdownTimeout: time.Second,
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return sshHandle(stub), nil
		},
		Hooks: clikit.SubEntryHooks{
			StdinIsTTY: func() bool { return true },
		},
	}
	return rt, &stdout, &stderr
}

func TestUX_ExecEncodingAutoAndRawAndCommaTargetHint(t *testing.T) {
	defer goleak.VerifyNone(t)
	gbkVer := []byte{
		'M', 'i', 'c', 'r', 'o', 's', 'o', 'f', 't', ' ', 'W', 'i', 'n', 'd', 'o', 'w', 's', ' ', '[',
		0xB0, 0xE6, 0xB1, 0xBE, ' ', '1', '0', ']', '\r', '\n',
	}

	stubAuto := &uxExecStub{
		execFn: func(_ context.Context, req engine.ExecRequest) (execution.ExecutionOutcome, error) {
			_, _ = req.Stdout.Write(gbkVer[:21])
			_, _ = req.Stdout.Write(gbkVer[21:])
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		},
	}
	rtAuto, outAuto, errAuto := newUXRuntime(t, stubAuto, "")
	if code := cmdssh.RunExec(context.Background(), rtAuto, []string{"win", "ver"}); code != clikit.ExitOK {
		t.Fatalf("exec win ver 失败: code=%d stderr=%q", code, errAuto.String())
	}
	if outAuto.String() != "Microsoft Windows [版本 10]\r\n" {
		t.Fatalf("auto 编码输出失配: got=%q", outAuto.String())
	}

	rtRaw, outRaw, errRaw := newUXRuntime(t, stubAuto, "")
	if code := cmdssh.RunExec(context.Background(), rtRaw, []string{"--encoding", "raw", "win", "ver"}); code != clikit.ExitOK {
		t.Fatalf("exec --encoding raw 失败: code=%d stderr=%q", code, errRaw.String())
	}
	if !bytes.Equal(outRaw.Bytes(), gbkVer) {
		t.Fatalf("raw 编码必须原样透传字节: got=%x want=%x", outRaw.Bytes(), gbkVer)
	}

	rtComma, _, errComma := newUXRuntime(t, &uxExecStub{}, "")
	if code := cmdssh.RunExec(context.Background(), rtComma, []string{"--lang", "zh", "ubuntu,bsd,win", "uname", "-a"}); code != clikit.ExitUsage {
		t.Fatalf("逗号位置目标期望 ExitUsage，实际=%d", code)
	}
	if !strings.Contains(errComma.String(), "--nodes ubuntu,bsd,win") {
		t.Fatalf("逗号位置目标应提示 --nodes: stderr=%q", errComma.String())
	}
}

func TestUX_WindowsCmdShellPrivHintsAndCtrlC130(t *testing.T) {
	defer goleak.VerifyNone(t)

	stubCmdShell := &uxExecStub{
		execFn: func(context.Context, engine.ExecRequest) (execution.ExecutionOutcome, error) {
			err := domi18n.EF(execution.ErrUnsupportedExecutionCombination, domi18n.KeyExecutionCmdScriptUnsupported)
			out, _ := execution.NewOutcomeNotStarted(execution.StartPhaseValidate, "invalid_profile", err.Error())
			return out, err
		},
	}
	rtShell, _, errShell := newUXRuntime(t, stubCmdShell, "echo hi\r\n")
	if code := cmdssh.RunExec(context.Background(), rtShell, []string{"--lang", "zh", "--shell", "-", "win"}); code != clikit.ExitUsage {
		t.Fatalf("cmd --shell 期望 ExitUsage，实际=%d stderr=%q", code, errShell.String())
	}
	if !strings.Contains(errShell.String(), "xops exec --dialect powershell --shell - win") {
		t.Fatalf("cmd --shell 缺少 PowerShell 引导命令: stderr=%q", errShell.String())
	}

	stubWinPriv := &uxExecStub{
		execPrivFn: func(context.Context, engine.PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
			err := domi18n.WrapS(
				engine.ErrUnsupported,
				domi18n.EF(engine.ErrInvalidRequest, domi18n.KeyExecutionPrivDialectUnsupported, domi18n.Str("dialect", "Windows/cmd")),
				domi18n.KeyEngineUnsupported,
			)
			out, _ := execution.NewOutcomeNotStarted(execution.StartPhaseValidate, "unsupported", err.Error())
			return out, err
		},
	}
	rtPriv, _, errPriv := newUXRuntime(t, stubWinPriv, "")
	if code := cmdssh.RunExec(context.Background(), rtPriv, []string{"--lang", "zh", "--priv", "win", "--", "whoami"}); code != clikit.ExitSSHError {
		t.Fatalf("win --priv 期望 ExitSSHError，实际=%d", code)
	}
	if strings.Contains(errPriv.String(), "engine:") || !strings.Contains(errPriv.String(), "Windows/cmd") || !strings.Contains(errPriv.String(), "sudo/su/doas") {
		t.Fatalf("win --priv 报错文案不清晰或残留 engine: 前缀: %q", errPriv.String())
	}

	stubNI := &uxExecStub{
		execPrivFn: func(context.Context, engine.PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
			err := domi18n.EF(engine.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
			out, _ := execution.NewOutcomeNotStarted(execution.StartPhaseRequestRejected, "auth", err.Error())
			return out, err
		},
	}
	rtNI, _, errNI := newUXRuntime(t, stubNI, "")
	if code := cmdssh.RunExec(context.Background(), rtNI, []string{"--lang", "en", "--priv", "--privilege-non-interactive", "ubuntu", "--", "id"}); code != clikit.ExitSSHError {
		t.Fatalf("non-interactive 失败期望 ExitSSHError，实际=%d", code)
	}
	if !strings.Contains(errNI.String(), "NOPASSWD") || !strings.Contains(errNI.String(), "vault") {
		t.Fatalf("non-interactive 失败缺少 NOPASSWD/vault 引导: %q", errNI.String())
	}

	stubCancel := &uxExecStub{
		execPrivFn: func(context.Context, engine.PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
			out, _ := execution.NewOutcomeNotStarted(execution.StartPhaseRequestRejected, "canceled", context.Canceled.Error())
			return out, context.Canceled
		},
	}
	rtCancel, _, errCancel := newUXRuntime(t, stubCancel, "")
	if code := cmdssh.RunExec(context.Background(), rtCancel, []string{"--lang", "zh", "--priv", "--prompt-password", "ubuntu", "--", "id"}); code != sshfmt.ExitInterrupted {
		t.Fatalf("Ctrl-C 取消期望退出码 130，实际=%d stderr=%q", code, errCancel.String())
	}
	if strings.Contains(errCancel.String(), "上下文已取消") || !strings.Contains(errCancel.String(), "操作已取消") {
		t.Fatalf("Ctrl-C 取消文案应为友好中文 '操作已取消': %q", errCancel.String())
	}
}

func TestUX_MuxHelpAndSocketLimit(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, lang := range []string{"zh", "en"} {
		rtH, outH, _ := newUXRuntime(t, &uxExecStub{}, "")
		if code := cmdssh.RunMux(context.Background(), rtH, []string{"--lang", lang, "--help"}); code != clikit.ExitOK {
			t.Fatalf("mux --help(%s) 失败: code=%d", lang, code)
		}
		if strings.Contains(outH.String(), "mux daemon") || strings.Contains(outH.String(), "--detached-handshake") {
			t.Fatalf("mux --help(%s) 不应暴露内部 mux daemon / --detached-handshake: %q", lang, outH.String())
		}
	}

	longSock := "/tmp/" + strings.Repeat("a", 120) + ".sock"
	rtLong, _, errLong := newUXRuntime(t, &uxExecStub{}, "")
	rtLong.Hooks.SpawnDetachedMux = func(context.Context, clikit.DetachedMuxSpawnRequest) (clikit.DetachedMuxSpawnResult, error) {
		t.Fatal("超长 socket 路径应在 SpawnDetachedMux 之前快速失败")
		return clikit.DetachedMuxSpawnResult{}, nil
	}
	if code := cmdssh.RunMux(context.Background(), rtLong, []string{"--lang", "zh", "start", "-f", "-S", longSock, "ubuntu"}); code != clikit.ExitUsage {
		t.Fatalf("超长 socket 路径期望 ExitUsage，实际=%d stderr=%q", code, errLong.String())
	}
	if !strings.Contains(errLong.String(), "/tmp/xops-ubuntu.sock") || strings.Count(errLong.String(), "错误：") != 1 {
		t.Fatalf("超长 socket 路径应仅打印一次清晰中文引导: %q", errLong.String())
	}
}

func TestUX_MuxBilingualStutterAndControlPathHint(t *testing.T) {
	defer goleak.VerifyNone(t)

	stubDisabled := &uxExecStub{
		probeMuxFn: func(context.Context, engine.MuxControlRequest) (zero engine.MuxControlResponse, err error) {
			return zero, engine.ErrControlMasterDisabled
		},
	}
	rtDis, _, errDis := newUXRuntime(t, stubDisabled, "")
	if code := cmdssh.RunMux(context.Background(), rtDis, []string{"--lang", "zh", "check", "ubuntu"}); code != clikit.ExitSSHError {
		t.Fatalf("ControlPath 缺失期望 ExitSSHError，实际=%d", code)
	}
	if strings.Contains(errDis.String(), "ControlPolicy") || !strings.Contains(errDis.String(), "-S /tmp/xops-ubuntu.sock") {
		t.Fatalf("ControlPath 缺失应输出友好引导: %q", errDis.String())
	}

	notRunningResp := mustUnmarshalUX[engine.MuxControlResponse](t, `{"alive":false,"detail":"not running"}`)
	aliveResp := mustUnmarshalUX[engine.MuxControlResponse](t, `{"alive":true,"master_pid":99,"detail":"alive"}`)
	ep, _ := netaddr.ParseEndpoint("10.0.0.50:22")
	u, _ := option.ParseUsername("wuyue")
	hopDig := plan.HopDigestFromSHA256([32]byte{1, 2, 3})
	connInfo, err := engine.NewMuxConnInfo(engine.MuxConnInfoSpec{
		MasterPID: 99, Endpoint: ep, User: algebraic.Some(u), HopCount: 1, HopDigest: hopDig,
		Uptime: algebraic.FromStdDuration(4567890123 * time.Nanosecond),
		Idle:   algebraic.FromStdDuration(234567 * time.Nanosecond),
	})
	if err != nil {
		t.Fatalf("NewMuxConnInfo: %v", err)
	}
	stubMux := &uxExecStub{
		probeMuxFn: func(context.Context, engine.MuxControlRequest) (engine.MuxControlResponse, error) {
			return notRunningResp, nil
		},
		connInfoFn: func(context.Context, engine.MuxControlRequest) (engine.MuxConnInfo, error) { return connInfo, nil },
	}
	rtSSHNotRun, outSSHNotRun, _ := newUXRuntime(t, stubMux, "")
	_ = cmdssh.RunSSH(context.Background(), rtSSHNotRun, []string{"--lang", "zh", "-O", "check", "ubuntu"})
	if got := strings.TrimSpace(outSSHNotRun.String()); got != "mux check: master not running" {
		t.Fatalf("ssh -O check 应无 'not running' 重复词: got=%q", got)
	}
	stubMux.probeMuxFn = func(context.Context, engine.MuxControlRequest) (engine.MuxControlResponse, error) {
		return aliveResp, nil
	}
	rtSSHAlive, outSSHAlive, _ := newUXRuntime(t, stubMux, "")
	_ = cmdssh.RunSSH(context.Background(), rtSSHAlive, []string{"--lang", "zh", "-O", "check", "ubuntu"})
	if got := strings.TrimSpace(outSSHAlive.String()); got != "mux check: master running (pid=99)" {
		t.Fatalf("ssh -O check 应无 'alive' 重复词: got=%q", got)
	}
	rtInfo, outInfo, _ := newUXRuntime(t, stubMux, "")
	if code := cmdssh.RunMux(context.Background(), rtInfo, []string{"--lang", "zh", "info", "ubuntu"}); code != clikit.ExitOK {
		t.Fatalf("mux info 失败: code=%d", code)
	}
	if !strings.Contains(outInfo.String(), "运行时长：4.6s") || !strings.Contains(outInfo.String(), "空闲时长：0.2ms") {
		t.Fatalf("mux info 应为中文并格式化人类可读时长: %q", outInfo.String())
	}
}

func TestUX_TunnelDynamicNoDanglingArrowAndStreamCRLF(t *testing.T) {
	defer goleak.VerifyNone(t)

	rtDyn, outDyn, _ := newUXRuntime(t, &uxExecStub{}, "")
	rtDyn = rtDyn.WithCommon(clikit.CommonFlags{Locale: algebraic.Some(domi18n.LocaleEn)})
	sshfmt.RenderDetachedMuxResult(rtDyn, false, "ubuntu", clikit.DetachedMuxSpawnResult{
		PID: 1234,
		Forwards: []clikit.DetachedMuxForwardResult{
			{Direction: engine.ForwardDynamic, BindAddr: "127.0.0.1:42537"},
		},
	})
	if strings.Contains(outDyn.String(), "->") || !strings.Contains(outDyn.String(), "127.0.0.1:42537 (SOCKS5)") {
		t.Fatalf("tunnel -D 不应输出悬空 '->' 箭头: got=%q", outDyn.String())
	}

	var outBuf, errBuf bytes.Buffer
	var outMu sync.Mutex
	var streamed atomic.Bool
	nid, _ := inventory.ParseNodeID("wentf-10-0-0-46-22")
	labels := sshfmt.NewNodeLabelMap()
	labels.SetAll(map[inventory.NodeID]string{nid: "win"})
	traceID, _ := security.ParseTraceID("trc_0123456789abcdef0123456789abcdef")
	opID, _ := security.ParseOperationID("op_0123456789abcdef0123456789abcdef")

	err := conc.RunWait(context.Background(), func(ctx context.Context, n *conc.Nursery) error {
		factory := sshfmt.NewNodeStreamFactory(n, &outMu, &outBuf, &errBuf, &streamed, labels)
		st, fErr := factory(nid, traceID, opID)
		if fErr != nil {
			return fErr
		}
		defer st.Close()
		meta, mErr := events.NewEventMeta(events.EventMetaSpec{
			TraceID: traceID, OperationID: algebraic.Some(opID), NodeID: algebraic.Some(nid),
			OccurredAt: time.Now().UTC(), Seq: 1,
		})
		if mErr != nil {
			return mErr
		}
		ev1, cErr := events.NewOutputChunkEvent(events.OutputChunkSpec{
			Meta: meta, Stream: events.OutputStreamStderr, ChunkIndex: 0,
			Data: []byte("'uname' 不是内部或外部命令，也不是可运行的程序\r\n或批处理文件。\r\n"),
		})
		if cErr != nil {
			return cErr
		}
		return st.Emit(ctx, ev1)
	})
	if err != nil {
		t.Fatalf("RunWait: %v", err)
	}
	wantErr := "[win] 'uname' 不是内部或外部命令，也不是可运行的程序\n[win] 或批处理文件。\n"
	if errBuf.String() != wantErr {
		t.Fatalf("--stream CRLF 按行前缀失配:\ngot:  %q\nwant: %q", errBuf.String(), wantErr)
	}

	for _, tc := range []struct {
		d    time.Duration
		want string
	}{
		{0, "0ms"},
		{420 * time.Microsecond, "0.4ms"},
		{115923671 * time.Nanosecond, "116ms"},
		{1420 * time.Millisecond, "1.4s"},
		{135 * time.Second, "2m15s"},
	} {
		if got := sshfmt.FormatDuration(tc.d); got != tc.want {
			t.Fatalf("FormatDuration(%v) = %q, want %q", tc.d, got, tc.want)
		}
	}
}

func TestUX_MuxExitAndMidFlightCancel(t *testing.T) {
	defer goleak.VerifyNone(t)

	exitResp := mustUnmarshalUX[engine.MuxControlResponse](t, `{"alive":true,"master_pid":77,"detail":"exit"}`)
	stubExit := &uxExecStub{
		ctrlMuxFn: func(context.Context, engine.MuxControlRequest) (engine.MuxControlResponse, error) {
			return exitResp, nil
		},
	}
	rtMuxExitZh, outMuxExitZh, _ := newUXRuntime(t, stubExit, "")
	if code := cmdssh.RunMux(context.Background(), rtMuxExitZh, []string{"--lang", "zh", "exit", "ubuntu"}); code != clikit.ExitOK {
		t.Fatalf("mux exit(zh) 失败: code=%d", code)
	}
	if got := strings.TrimSpace(outMuxExitZh.String()); got != "多路复用 exit：成功" {
		t.Fatalf("mux exit(zh) 输出不符预期: got=%q", got)
	}
	rtSSHExit, outSSHExit, _ := newUXRuntime(t, stubExit, "")
	if code := cmdssh.RunSSH(context.Background(), rtSSHExit, []string{"--lang", "zh", "-O", "exit", "ubuntu"}); code != clikit.ExitOK {
		t.Fatalf("ssh -O exit 失败: code=%d", code)
	}
	if got := strings.TrimSpace(outSSHExit.String()); got != "mux exit: master running (pid=77)" {
		t.Fatalf("ssh -O exit 不应重复打印 detail='exit': got=%q", got)
	}

	stubMidCancel := &uxExecStub{
		execFn: func(context.Context, engine.ExecRequest) (execution.ExecutionOutcome, error) {
			out, _ := execution.NewOutcomeUnknown(execution.ExecPhaseCanceled, "canceled", context.Canceled.Error())
			return out, context.Canceled
		},
	}
	rtMid, _, errMid := newUXRuntime(t, stubMidCancel, "")
	if code := cmdssh.RunExec(context.Background(), rtMid, []string{"--lang", "zh", "ubuntu", "sleep", "5"}); code != sshfmt.ExitInterrupted {
		t.Fatalf("中途取消期望退出码 130，实际=%d stderr=%q", code, errMid.String())
	}
	if strings.Contains(errMid.String(), "上下文已取消") || !strings.Contains(errMid.String(), "操作已取消") || !strings.Contains(errMid.String(), "请勿盲目重试") {
		t.Fatalf("中途取消应输出友好禁重试中文文案: %q", errMid.String())
	}
}
