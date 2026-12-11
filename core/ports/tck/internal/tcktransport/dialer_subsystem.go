package tcktransport

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck/internal/tckutil"
)

func verifySubsystemAndActiveChannels(t *testing.T, ctx context.Context, conn ports.TransportConn) {
	t.Helper()
	sess, err := conn.OpenSession(ctx)
	tckutil.RequireNoErr(t, err, "OpenSession(subsystem)")
	if subSess, ok := sess.(ports.SubsystemRemoteSession); ok {
		var nilCtx context.Context
		var zeroAgent inventory.AgentSpec
		ag, aErr := inventory.ParseAgentSpec("$SSH_AUTH_SOCK")
		tckutil.RequireNoErr(t, aErr, "ParseAgentSpec")
		tckutil.RequireErrIs(t, subSess.StartSubsystem(nilCtx, "sftp", ports.ExecStreams{}), ports.ErrNilContext, "StartSubsystem(nil ctx)")
		for _, badSub := range []string{"", " ", "sftp ", " sftp", "sf tp", "sftp\t", "sftp\n", "sftp\x00", "sftp\x7f", "子系统", strings.Repeat("x", 129)} {
			tckutil.RequireErr(t, subSess.StartSubsystem(ctx, badSub, ports.ExecStreams{}), "StartSubsystem 必须拒绝非法子系统名 "+badSub)
		}
		tckutil.RequireErr(t, subSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{ForwardAgent: algebraic.Some(zeroAgent)}), "StartSubsystem(zero agent)")
		tckutil.RequireNoErr(t, subSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{ForwardAgent: algebraic.Some(ag)}), "StartSubsystem(sftp)")
		tckutil.RequireErr(t, subSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{}), "重复 StartSubsystem 必须拒绝")
		tckutil.RequireErr(t, sess.StartShell(ctx, ports.ExecStreams{}), "StartSubsystem 后 StartShell 必须拒绝")
		_, pErr := sess.StdinPipe()
		tckutil.RequireErr(t, pErr, "StartSubsystem 后 StdinPipe 必须拒绝")
		out, wErr := sess.Wait(ctx)
		tckutil.RequireNoErr(t, wErr, "StartSubsystem.Wait")
		tckutil.RequireTrue(t, out != nil && out.IsValid(), "StartSubsystem Wait Outcome 必须有效")
		verifySubsystemPipeMutualExclusion(t, ctx, conn)
	}
	if _, ok := conn.(ports.ActiveChannelSnapshotProvider); ok {
		var nilCtx context.Context
		_, qErr := ports.QueryConnActiveChannels(nilCtx, conn)
		tckutil.RequireErrIs(t, qErr, ports.ErrNilContext, "QueryConnActiveChannels(nil ctx)")
		snap, qErr := ports.QueryConnActiveChannels(ctx, conn)
		tckutil.RequireNoErr(t, qErr, "QueryConnActiveChannels")
		tckutil.RequireTrue(t, snap.IsValid(), "ActiveChannelSnapshot 必须有效")
	}
	tckutil.RequireNoErr(t, sess.Close(), "OpenSession(subsystem).Close")
}

func verifySubsystemPipeMutualExclusion(t *testing.T, ctx context.Context, conn ports.TransportConn) {
	t.Helper()
	pipeSess, err := conn.OpenSession(ctx)
	tckutil.RequireNoErr(t, err, "OpenSession(subsystem-pipes)")
	subSess, ok := pipeSess.(ports.SubsystemRemoteSession)
	tckutil.RequireTrue(t, ok, "OpenSession 返回会话须一致实现 SubsystemRemoteSession")
	stdinW, err := pipeSess.StdinPipe()
	tckutil.RequireNoErr(t, err, "Subsystem.StdinPipe")
	_, err = pipeSess.StdoutPipe()
	tckutil.RequireNoErr(t, err, "Subsystem.StdoutPipe")
	_, err = pipeSess.StderrPipe()
	tckutil.RequireNoErr(t, err, "Subsystem.StderrPipe")
	var clash bytes.Buffer
	tckutil.RequireErr(t, subSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{Stdin: strings.NewReader("x")}), "StdinPipe 与 StartSubsystem ExecStreams.Stdin 互斥")
	tckutil.RequireErr(t, subSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{Stdout: &clash}), "StdoutPipe 与 StartSubsystem ExecStreams.Stdout 互斥")
	tckutil.RequireErr(t, subSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{Stderr: &clash}), "StderrPipe 与 StartSubsystem ExecStreams.Stderr 互斥")
	tckutil.RequireNoErr(t, subSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{}), "StartSubsystem(pipes)")
	tckutil.RequireErr(t, subSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{}), "管道模式下重复 StartSubsystem 必须拒绝")
	_, err = pipeSess.StdoutPipe()
	tckutil.RequireErr(t, err, "StartSubsystem 后 StdoutPipe 必须拒绝")
	tckutil.RequireNoErr(t, stdinW.Close(), "Subsystem.StdinPipe.Close")
	tckutil.RequireNoErr(t, pipeSess.Close(), "OpenSession(subsystem-pipes).Close")
}
