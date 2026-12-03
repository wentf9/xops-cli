package tcktransport

// 本文件承载 DialerPort / TransportConn / RemoteSession 出站端口的 TCK 契约测试套件。

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck/internal/tckutil"
)

// DialerFixture 描述 DialerPort / TransportConn / RemoteSession 契约测试夹具。
type DialerFixture struct {
	// NewDialer 返回待测拨号器；可与已连接的仿真/回环服务端交互。
	NewDialer func(t *testing.T) ports.DialerPort
	// TestCommand 指定用于验证 RemoteSession.Start + Wait 的只读命令（为空时默认 "echo tck-ok"）。
	TestCommand string
	// CheckMultiHop 为 true 时额外验证基于首跳 parent TransportConn 的二跳拨号契约。
	CheckMultiHop bool
	// CheckRemoteFS 为 true 时验证 TransportConn.OpenRemoteFS 可打开可用 RemoteFSPort。
	CheckRemoteFS bool
	// CheckTunnelExtensions 为 true 时验证 DialStreamLocal、ListenStreamLocal 与 OpenTUN 成功返回并可关闭。
	CheckTunnelExtensions bool
}

// RunDialerSuite 验证 DialerPort、TransportConn 与 RemoteSession 的单跳/多跳拨号、命令执行、保活与关闭幂等契约。
func RunDialerSuite(t *testing.T, fx DialerFixture) {
	t.Helper()
	tckutil.RequireTrue(t, fx.NewDialer != nil, "DialerFixture.NewDialer 不能为 nil")
	cmdText := fx.TestCommand
	if cmdText == "" {
		cmdText = "echo tck-ok"
	}
	t.Run("ValidationAndSingleHopLifecycle", func(t *testing.T) {
		defer tckutil.VerifyNoLeaks(t)
		ctx := context.Background()
		dialer := fx.NewDialer(t)
		singlePlan, multiPlan := tckutil.MustHopAndPlan(t)
		hop0, ok := singlePlan.HopAt(0)
		tckutil.RequireTrue(t, ok, "HopAt(0)")
		dig0, ok := singlePlan.HopDigestAt(0)
		tckutil.RequireTrue(t, ok, "HopDigestAt(0)")
		var nilCtx context.Context
		var zeroHop plan.HopSpec
		var zeroDig plan.HopDigest
		_, err := dialer.DialHop(nilCtx, hop0, dig0, nil)
		tckutil.RequireErrIs(t, err, ports.ErrNilContext, "DialHop(nil ctx)")
		_, err = dialer.DialHop(ctx, zeroHop, dig0, nil)
		tckutil.RequireErr(t, err, "DialHop(zero hop)")
		_, err = dialer.DialHop(ctx, hop0, zeroDig, nil)
		tckutil.RequireErr(t, err, "DialHop(zero digest)")
		conn, err := dialer.DialHop(ctx, hop0, dig0, nil)
		tckutil.RequireNoErr(t, err, "DialHop(hop0)")
		tckutil.RequireTrue(t, conn.IsAlive() && conn.HopDigest().Equal(dig0) && conn.Endpoint().Equal(hop0.Endpoint()), "TransportConn 元信息须与 HopSpec/HopDigest 一致")
		tckutil.RequireNoErr(t, conn.SendKeepalive(ctx), "SendKeepalive")
		verifyRemoteSessionLifecycle(t, ctx, conn, cmdText)
		verifySubsystemAndActiveChannels(t, ctx, conn)
		verifyTransportTunnelExtensions(t, ctx, conn, fx.CheckTunnelExtensions)
		if fx.CheckRemoteFS {
			rfs, rErr := conn.OpenRemoteFS(ctx)
			tckutil.RequireNoErr(t, rErr, "OpenRemoteFS")
			tckutil.RequireNoErr(t, rfs.Close(), "RemoteFS.Close")
		}
		if fx.CheckMultiHop {
			hop1, okH := multiPlan.HopAt(1)
			dig1, okD := multiPlan.HopDigestAt(1)
			tckutil.RequireTrue(t, okH && okD, "multiPlan hop1")
			conn2, dErr := dialer.DialHop(ctx, hop1, dig1, conn)
			tckutil.RequireNoErr(t, dErr, "DialHop(hop1 via parent)")
			tckutil.RequireTrue(t, conn2.IsAlive() && conn2.HopDigest().Equal(dig1), "二跳连接摘要须匹配")
			tckutil.RequireNoErr(t, conn2.Close(), "conn2.Close")
		}
		tckutil.RequireNoErr(t, conn.Close(), "conn.Close(1)")
		tckutil.RequireNoErr(t, conn.Close(), "conn.Close(2, idempotent)")
		tckutil.RequireTrue(t, !conn.IsAlive(), "关闭后 IsAlive 须为 false")
		tckutil.RequireErrIs(t, conn.SendKeepalive(ctx), ports.ErrClosed, "关闭后 SendKeepalive 须返回 ErrClosed")
	})
}

// verifyRemoteSessionLifecycle 验证 RemoteSession 的命令执行、关闭幂等与 PTY Shell 启动契约。
func verifyRemoteSessionLifecycle(t *testing.T, ctx context.Context, conn ports.TransportConn, cmdText string) {
	t.Helper()
	sess, err := conn.OpenSession(ctx)
	tckutil.RequireNoErr(t, err, "OpenSession")
	var stdout, stderr bytes.Buffer
	err = sess.Start(ctx, tckutil.MustCommandPlan(t, cmdText), ports.ExecStreams{Stdout: &stdout, Stderr: &stderr})
	tckutil.RequireNoErr(t, err, "RemoteSession.Start")
	out, err := sess.Wait(ctx)
	tckutil.RequireNoErr(t, err, "RemoteSession.Wait")
	tckutil.RequireTrue(t, out != nil && out.IsValid(), "ExecutionOutcome 必须有效")
	completed, ok := out.(*execution.OutcomeCompleted)
	tckutil.RequireTrue(t, ok && completed.Succeeded(), "测试命令须以成功 ExitStatus 完成")
	tckutil.RequireNoErr(t, sess.Close(), "RemoteSession.Close(1)")
	tckutil.RequireNoErr(t, sess.Close(), "RemoteSession.Close(2, idempotent)")
	// 验证统一 ExecStreams.PTY + Env 驱动的 StartShell 契约。
	shellSess, err := conn.OpenSession(ctx)
	tckutil.RequireNoErr(t, err, "OpenSession(shell)")
	sz, err := ports.NewTerminalSize(80, 24)
	tckutil.RequireNoErr(t, err, "NewTerminalSize")
	ptyReq, err := ports.NewPTYRequest("xterm-256color", sz)
	tckutil.RequireNoErr(t, err, "NewPTYRequest")
	err = shellSess.StartShell(ctx, ports.ExecStreams{PTY: algebraic.Some(ptyReq), Env: map[string]string{"LANG": "C.UTF-8"}})
	tckutil.RequireNoErr(t, err, "RemoteSession.StartShell")
	_, pErr := shellSess.StdinPipe()
	tckutil.RequireErr(t, pErr, "StartShell 后获取 StdinPipe 必须拒绝")
	tckutil.RequireNoErr(t, shellSess.Close(), "RemoteSession(shell).Close")
	verifyRemoteSessionPipes(t, ctx, conn, cmdText)
	verifyRemoteSessionScriptStdinContract(t, ctx, conn)
}

// verifyRemoteSessionScriptStdinContract 验证 ADR-022 R-B1/R-B8：
// PlanKindScript 独占远端标准输入，非空 ExecStreams.Stdin 或预先借出 StdinPipe 均须返回 ErrInvalidArgument，
// 仅 Stdin: nil 时正常启动并完成执行。
func verifyRemoteSessionScriptStdinContract(t *testing.T, ctx context.Context, conn ports.TransportConn) {
	t.Helper()
	shProf, err := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeDisabled)
	tckutil.RequireNoErr(t, err, "POSIXLaunchProfile(sh)")
	scriptCmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindScript,
		Profile: shProf,
		Command: "echo tck-script\n",
	})
	tckutil.RequireNoErr(t, err, "NewCommandPlan(script)")

	sDup, err := conn.OpenSession(ctx)
	tckutil.RequireNoErr(t, err, "OpenSession(script-dup)")
	tckutil.RequireErrIs(t, sDup.Start(ctx, scriptCmd, ports.ExecStreams{Stdin: strings.NewReader("extra")}), ports.ErrInvalidArgument, "PlanKindScript 携带非空 ExecStreams.Stdin 须返回 ErrInvalidArgument")
	tckutil.RequireNoErr(t, sDup.Close(), "Close(script-dup)")

	sPipe, err := conn.OpenSession(ctx)
	tckutil.RequireNoErr(t, err, "OpenSession(script-pipe)")
	_, err = sPipe.StdinPipe()
	tckutil.RequireNoErr(t, err, "StdinPipe(script-pipe)")
	tckutil.RequireErrIs(t, sPipe.Start(ctx, scriptCmd, ports.ExecStreams{}), ports.ErrInvalidArgument, "PlanKindScript 与 StdinPipe 混用须返回 ErrInvalidArgument")
	tckutil.RequireNoErr(t, sPipe.Close(), "Close(script-pipe)")

	sOK, err := conn.OpenSession(ctx)
	tckutil.RequireNoErr(t, err, "OpenSession(script-ok)")
	var outBuf bytes.Buffer
	tckutil.RequireNoErr(t, sOK.Start(ctx, scriptCmd, ports.ExecStreams{Stdout: &outBuf}), "Start(script, Stdin=nil)")
	out, err := sOK.Wait(ctx)
	tckutil.RequireNoErr(t, err, "Wait(script-ok)")
	completed, ok := out.(*execution.OutcomeCompleted)
	tckutil.RequireTrue(t, ok && completed.Succeeded(), "PlanKindScript(Stdin=nil) 须成功完成")
	tckutil.RequireNoErr(t, sOK.Close(), "Close(script-ok)")
}

// verifyRemoteSessionPipes 验证 RemoteSession 标准管道的单次获取、与 ExecStreams 互斥及启动/关闭后拒绝契约。
func verifyRemoteSessionPipes(t *testing.T, ctx context.Context, conn ports.TransportConn, cmdText string) {
	t.Helper()
	sess, err := conn.OpenSession(ctx)
	tckutil.RequireNoErr(t, err, "OpenSession(pipes)")
	stdinW, err := sess.StdinPipe()
	tckutil.RequireNoErr(t, err, "StdinPipe")
	stdoutR, err := sess.StdoutPipe()
	tckutil.RequireNoErr(t, err, "StdoutPipe")
	stderrR, err := sess.StderrPipe()
	tckutil.RequireNoErr(t, err, "StderrPipe")
	// 重复获取与非空 ExecStreams 混用均须严格拒绝。
	_, err = sess.StdinPipe()
	tckutil.RequireErr(t, err, "重复 StdinPipe 必须拒绝")
	_, err = sess.StdoutPipe()
	tckutil.RequireErr(t, err, "重复 StdoutPipe 必须拒绝")
	_, err = sess.StderrPipe()
	tckutil.RequireErr(t, err, "重复 StderrPipe 必须拒绝")
	cmd := tckutil.MustCommandPlan(t, cmdText)
	var clash bytes.Buffer
	tckutil.RequireErr(t, sess.Start(ctx, cmd, ports.ExecStreams{Stdin: strings.NewReader("x")}), "StdinPipe 与 ExecStreams.Stdin 互斥")
	tckutil.RequireErr(t, sess.Start(ctx, cmd, ports.ExecStreams{Stdout: &clash}), "StdoutPipe 与 ExecStreams.Stdout 互斥")
	tckutil.RequireErr(t, sess.Start(ctx, cmd, ports.ExecStreams{Stderr: &clash}), "StderrPipe 与 ExecStreams.Stderr 互斥")
	tckutil.RequireNoErr(t, sess.Start(ctx, cmd, ports.ExecStreams{}), "Start(pipes)")
	_, err = sess.StdoutPipe()
	tckutil.RequireErr(t, err, "Start 后 StdoutPipe 必须拒绝")
	tckutil.RequireNoErr(t, stdinW.Close(), "StdinPipe.Close")
	outBytes, err := io.ReadAll(stdoutR)
	tckutil.RequireNoErr(t, err, "ReadAll(StdoutPipe)")
	_, err = io.ReadAll(stderrR)
	tckutil.RequireNoErr(t, err, "ReadAll(StderrPipe)")
	tckutil.RequireTrue(t, len(outBytes) > 0, "StdoutPipe 应读到命令输出")
	out, err := sess.Wait(ctx)
	tckutil.RequireNoErr(t, err, "Wait(pipes)")
	tckutil.RequireTrue(t, out != nil && out.IsValid(), "Wait(pipes) Outcome 必须有效")
	tckutil.RequireNoErr(t, sess.Close(), "Close(pipes)")
	_, err = sess.StdinPipe()
	tckutil.RequireErr(t, err, "Close 后 StdinPipe 必须拒绝")
}

// verifyTransportTunnelExtensions 验证 DialStreamLocal、ListenStreamLocal 与 OpenTUN 的零值拒绝及可选成功路径契约。
func verifyTransportTunnelExtensions(t *testing.T, ctx context.Context, conn ports.TransportConn, requireOK bool) {
	t.Helper()
	var zeroRP pathalg.RemotePath
	var zeroTUN ports.TUNSpec
	_, err := conn.DialStreamLocal(ctx, zeroRP)
	tckutil.RequireErr(t, err, "DialStreamLocal(zero path)")
	_, err = conn.ListenStreamLocal(ctx, zeroRP)
	tckutil.RequireErr(t, err, "ListenStreamLocal(zero path)")
	_, err = conn.OpenTUN(ctx, zeroTUN)
	tckutil.RequireErr(t, err, "OpenTUN(zero spec)")
	if !requireOK {
		return
	}
	rp, err := pathalg.ParseRemotePath("/run/tck.sock")
	tckutil.RequireNoErr(t, err, "ParseRemotePath")
	c, err := conn.DialStreamLocal(ctx, rp)
	tckutil.RequireNoErr(t, err, "DialStreamLocal")
	tckutil.RequireNoErr(t, c.Close(), "DialStreamLocal.Close")
	ln, err := conn.ListenStreamLocal(ctx, rp)
	tckutil.RequireNoErr(t, err, "ListenStreamLocal")
	tckutil.RequireNoErr(t, ln.Close(), "ListenStreamLocal.Close")
	ts, err := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, 0)
	tckutil.RequireNoErr(t, err, "NewTUNSpec")
	tun, err := conn.OpenTUN(ctx, ts)
	tckutil.RequireNoErr(t, err, "OpenTUN")
	tckutil.RequireNoErr(t, tun.Close(), "OpenTUN.Close")
}
