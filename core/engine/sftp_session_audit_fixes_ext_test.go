package engine_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/sim"
)

func TestEngine_SFTPSession_CanceledCtxCloseAnd100CyclesZeroLeak(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newSFTPSessRig(t, sftpSessRigOpts{})
	defer rig.close(t)

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	assertCanceledCtxCloseDeterministic(t, ctx, rig, canceledCtx)
	assertSFTPSession100CyclesZeroLeak(t, ctx, rig, canceledCtx)
	assertEngineCloseReapsActiveSessions(t, ctx, rig)
}

func assertCanceledCtxCloseDeterministic(t *testing.T, ctx context.Context, rig *sftpSessRig, canceledCtx context.Context) {
	t.Helper()
	sess, err := rig.eng.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}},
		ExplicitCLI: true,
	})
	if err != nil {
		t.Fatalf("OpenSFTPSession: %v", err)
	}
	disconnCh := sess.Disconnected()

	if err := sess.Close(canceledCtx); err != nil {
		t.Fatalf("已取消 ctx 下 sess.Close 必须成功回收资源，实际=%v", err)
	}
	if !sess.IsClosed() || sess.IsValid() {
		t.Fatal("已取消 ctx Close 后 sess 必须处于关闭态")
	}
	select {
	case <-disconnCh:
	default:
		t.Fatal("已取消 ctx Close 后原有 Disconnected() 通道必须立即就绪")
	}
	if err := sess.DisconnectErr(); !errors.Is(err, engine.ErrHandleRevoked) {
		t.Fatalf("已取消 ctx Close 后 DisconnectErr 期望 ErrHandleRevoked，实际=%v", err)
	}
	if _, err := sess.RealPath(ctx, mustSFTPRemotePath(t, "/")); !errors.Is(err, engine.ErrHandleRevoked) {
		t.Fatalf("已取消 ctx Close 后再次操作期望 ErrHandleRevoked，实际=%v", err)
	}
	if err := sess.Close(canceledCtx); err != nil {
		t.Fatalf("重复已取消 ctx Close 须幂等返回 nil，实际=%v", err)
	}
}

func assertSFTPSession100CyclesZeroLeak(t *testing.T, ctx context.Context, rig *sftpSessRig, canceledCtx context.Context) {
	t.Helper()
	for i := range 100 {
		s, oErr := rig.eng.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
			RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}},
			ExplicitCLI: true,
		})
		if oErr != nil {
			t.Fatalf("cycle %d OpenSFTPSession: %v", i, oErr)
		}
		rig.dialer.currentConn().simulateDrop()
		<-s.Disconnected()
		if cErr := s.Close(canceledCtx); cErr != nil {
			t.Fatalf("cycle %d Close(canceledCtx): %v", i, cErr)
		}
	}
}

func assertEngineCloseReapsActiveSessions(t *testing.T, ctx context.Context, rig *sftpSessRig) {
	t.Helper()
	s1, err := rig.eng.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}},
		ExplicitCLI: true,
	})
	if err != nil {
		t.Fatalf("OpenSFTPSession(s1): %v", err)
	}
	s2, err := rig.eng.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}},
		ExplicitCLI: true,
	})
	if err != nil {
		t.Fatalf("OpenSFTPSession(s2): %v", err)
	}
	rig.close(t)
	for idx, s := range []*engine.SFTPSession{s1, s2} {
		<-s.Disconnected()
		if !s.IsClosed() || !errors.Is(s.DisconnectErr(), engine.ErrEngineClosed) {
			t.Fatalf("Engine.Close 后会话 %d 状态失配: closed=%v err=%v", idx, s.IsClosed(), s.DisconnectErr())
		}
	}
}

func TestEngine_SFTPSessionExec_RequestTTYAndEscapeForwarding(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertSFTPExecRequestTTYContract(t, ctx)
	assertNonPrivExecEscapeForwarding(t, ctx)
}

func assertSFTPExecRequestTTYContract(t *testing.T, ctx context.Context) {
	t.Helper()
	rigInter := newSFTPSessRig(t, sftpSessRigOpts{interactiveTerm: true})
	defer rigInter.close(t)
	sessInter, err := rigInter.eng.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}},
		ExplicitCLI: true,
	})
	if err != nil {
		t.Fatalf("OpenSFTPSession(interactive): %v", err)
	}
	defer func() { _ = sessInter.Close(ctx) }()

	for _, tc := range []struct {
		name    string
		mode    engine.RequestTTYMode
		wantPTY bool
	}{
		{"interactive_tty_yes", engine.RequestTTYYes, true},
		{"interactive_tty_no", engine.RequestTTYNo, false},
		{"interactive_tty_auto_openssh", engine.RequestTTYAuto, false},
	} {
		var outBuf bytes.Buffer
		out, execErr := sessInter.Exec(ctx, engine.SFTPExecRequest{
			Command:    "vim",
			Stdin:      strings.NewReader(""),
			Stdout:     &outBuf,
			RequestTTY: tc.mode,
		})
		if execErr != nil || !outcomeSucceeded(out) {
			t.Fatalf("%s 失败: out=%+v err=%v", tc.name, out, execErr)
		}
		_, gotPTY, ok := rigInter.dialer.lastExecRecord()
		if !ok || gotPTY != tc.wantPTY {
			t.Fatalf("%s PTY 分配失配: ok=%v gotPTY=%v wantPTY=%v", tc.name, ok, gotPTY, tc.wantPTY)
		}
	}

	rigBatch := newSFTPSessRig(t, sftpSessRigOpts{interactiveTerm: false})
	defer rigBatch.close(t)
	sessBatch, err := rigBatch.eng.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}},
		ExplicitCLI: true,
	})
	if err != nil {
		t.Fatalf("OpenSFTPSession(non-interactive): %v", err)
	}
	defer func() { _ = sessBatch.Close(ctx) }()

	var batchOut bytes.Buffer
	out, execErr := sessBatch.Exec(ctx, engine.SFTPExecRequest{
		Command:    "vim",
		Stdin:      strings.NewReader(""),
		Stdout:     &batchOut,
		RequestTTY: engine.RequestTTYYes,
	})
	if execErr != nil || !outcomeSucceeded(out) {
		t.Fatalf("non-interactive RequestTTYYes 失败: out=%+v err=%v", out, execErr)
	}
	_, gotPTY, ok := rigBatch.dialer.lastExecRecord()
	if !ok || gotPTY {
		t.Fatalf("非交互终端下 RequestTTYYes 不应分配 PTY: ok=%v gotPTY=%v", ok, gotPTY)
	}
}

func assertNonPrivExecEscapeForwarding(t *testing.T, ctx context.Context) {
	t.Helper()
	defaultEsc := option.DefaultEscapeCharSpec()
	ctrlA, err := option.ParseEscapeChar("^a")
	if err != nil {
		t.Fatalf("ParseEscapeChar(^a): %v", err)
	}
	noneEsc, err := option.ParseEscapeChar("none")
	if err != nil {
		t.Fatalf("ParseEscapeChar(none): %v", err)
	}

	term1 := sim.NewSimTerminalPort(true, 100, 30)
	term1.SetInput([]byte("\r~?\r~."))
	term1.SetBlockInputAfterData(false)
	eng1, _, clean1 := mustBuildPolicyEscapeEngine(t, ctx, term1, nil, defaultEsc, false)
	defer clean1()
	sess1, err := eng1.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "node-pol-esc"}},
		ExplicitCLI: true,
	})
	if err != nil {
		t.Fatalf("OpenSFTPSession(escape help): %v", err)
	}
	defer func() { _ = sess1.Close(ctx) }()
	out1, err := sess1.Exec(ctx, engine.SFTPExecRequest{
		Command:        "vim",
		Stdin:          bytes.NewReader(nil),
		RequestTTY:     engine.RequestTTYYes,
		EscapeChar:     algebraic.Some(defaultEsc),
		EscapeHelpText: "SFTP_NONPRIV_ESCAPE_HELP\r\n",
	})
	if err != nil {
		t.Fatalf("SFTPSession.Exec(EscapeHelpText): %v", err)
	}
	assertEngineOutcomeCode(t, "sftp_exec_escape_help", out1, 255)
	if !strings.Contains(string(term1.Output()), "SFTP_NONPRIV_ESCAPE_HELP") {
		t.Fatalf("非提权 SFTPSession.Exec 未透传 EscapeHelpText: out=%q", string(term1.Output()))
	}

	term2 := sim.NewSimTerminalPort(true, 100, 30)
	eng2, dial2, clean2 := mustBuildPolicyEscapeEngine(t, ctx, term2, nil, defaultEsc, true)
	defer clean2()
	sess2, err := eng2.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "node-pol-esc"}},
		ExplicitCLI: true,
	})
	if err != nil {
		t.Fatalf("OpenSFTPSession(escape none): %v", err)
	}
	defer func() { _ = sess2.Close(ctx) }()
	if _, err := sess2.Exec(ctx, engine.SFTPExecRequest{
		Command:    "vim",
		Stdin:      bytes.NewReader(nil),
		RequestTTY: engine.RequestTTYYes,
		EscapeChar: algebraic.Some(noneEsc),
	}); err != nil {
		t.Fatalf("SFTPSession.Exec(EscapeChar=none): %v", err)
	}
	if got, ok := dial2.lastEscapeChar().Get(); !ok || !got.Equal(noneEsc) {
		t.Fatalf("非提权 SFTPSession.Exec 未透传显式 EscapeChar=none: ok=%v got=%v", ok, got)
	}

	term3 := sim.NewSimTerminalPort(true, 100, 30)
	term3.SetInput([]byte("\r\x01?\r\x01."))
	term3.SetBlockInputAfterData(false)
	eng3, _, clean3 := mustBuildPolicyEscapeEngine(t, ctx, term3, nil, ctrlA, false)
	defer clean3()
	out3, err := eng3.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec:     "node-pol-esc",
		Command:        "vim",
		Stdin:          bytes.NewReader(nil),
		RequestTTY:     engine.RequestTTYYes,
		EscapeHelpText: "STALE_DEFAULT_HELP\r\n",
	})
	if err != nil {
		t.Fatalf("Engine.Exec(policy ^A): %v", err)
	}
	assertEngineOutcomeCode(t, "engine_exec_policy_ctrla", out3, 255)
	got3 := string(term3.Output())
	if !strings.Contains(got3, "^A?") || strings.Contains(got3, "STALE_DEFAULT_HELP") {
		t.Fatalf("Engine.Exec 继承 ^A 策略应渲染 ^A 帮助并清除失配默认帮助，实际=%q", got3)
	}

	term4 := sim.NewSimTerminalPort(true, 100, 30)
	term4.SetInput([]byte("\r~?\r~."))
	term4.SetBlockInputAfterData(false)
	eng4, _, clean4 := mustBuildPolicyEscapeEngine(t, ctx, term4, nil, defaultEsc, false)
	defer clean4()
	spillRes, err := eng4.Session().ExecWithSpill(ctx, engine.ExecRequest{
		TargetSpec:     "node-pol-esc",
		Command:        "vim",
		Stdin:          bytes.NewReader(nil),
		RequestTTY:     engine.RequestTTYYes,
		EscapeHelpText: "ENGINE_EXEC_SPILL_HELP\r\n",
	}, engine.RemoteSpillSpec{})
	if err != nil {
		t.Fatalf("Engine.ExecWithSpill(EscapeHelpText): %v", err)
	}
	assertEngineOutcomeCode(t, "engine_exec_spill_help", spillRes.Outcome, 255)
	if !strings.Contains(string(term4.Output()), "ENGINE_EXEC_SPILL_HELP") {
		t.Fatalf("Engine.ExecWithSpill 未透传 EscapeHelpText: out=%q", string(term4.Output()))
	}
}
