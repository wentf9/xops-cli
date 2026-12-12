package muxstream

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"math"
	"net"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/ports"
)

type startedSessionIO struct {
	stdinR  *io.PipeReader
	stdinW  *io.PipeWriter
	stdoutR io.Reader
	stderrR io.Reader
}

func (ioSet startedSessionIO) closeStdin() {
	if ioSet.stdinR != nil {
		_ = ioSet.stdinR.Close()
	}
	if ioSet.stdinW != nil {
		_ = ioSet.stdinW.Close()
	}
}

func ServeSessionBridge(ctx context.Context, conn net.Conn, sess ports.RemoteSession) {
	ServeSessionBridgeWithPolicies(ctx, conn, sess, nil, nil)
}

func ServeSessionBridgeWithPolicy(ctx context.Context, conn net.Conn, sess ports.RemoteSession, resolveAgent SessionAgentResolver) {
	ServeSessionBridgeWithPolicies(ctx, conn, sess, resolveAgent, nil)
}

func ServeSessionBridgeWithPolicies(
	ctx context.Context,
	conn net.Conn,
	sess ports.RemoteSession,
	resolveAgent SessionAgentResolver,
	resolveX11 SessionX11Resolver,
) {
	fw := NewSyncFrameWriter(conn)
	var (
		msgType uint32
		body    []byte
	)
	if err := chanconn.RunWithAbortWatchdog(ctx, func() { _ = conn.Close() }, func() error {
		t, b, err := ReadPacket(conn)
		if err != nil {
			return err
		}
		msgType, body = t, b
		return nil
	}); err != nil {
		return
	}
	ioSet, err := claimAndStartRemoteSession(ctx, sess, msgType, body, resolveAgent, resolveX11)
	if err != nil {
		failBody := AppendU32(AppendStr(AppendU32(nil, 0), err.Error()), encodeSessionStartErrCode(err))
		_ = fw.Write(SessMsgStarted, failBody)
		GracefulHalfClose(conn, DefaultHalfCloseDrainTimeout)
		return
	}
	defer ioSet.closeStdin()
	if err := fw.Write(SessMsgStarted, AppendStr(AppendU32(nil, 1), "")); err != nil {
		return
	}
	runSessionPumps(ctx, conn, fw, sess, ioSet)
}

func claimAndStartRemoteSession(
	ctx context.Context,
	sess ports.RemoteSession,
	msgType uint32,
	body []byte,
	resolveAgent SessionAgentResolver,
	resolveX11 SessionX11Resolver,
) (startedSessionIO, error) {
	stdoutR, e1 := sess.StdoutPipe()
	stderrR, e2 := sess.StderrPipe()
	if err := cmp.Or(e1, e2); err != nil {
		return startedSessionIO{}, err
	}
	rd := NewReader(body)
	var (
		inR      *io.PipeReader
		inW      *io.PipeWriter
		startErr error
	)
	switch msgType {
	case SessMsgStartExec:
		inR, inW, startErr = startExecOnUpstream(ctx, sess, &rd, resolveAgent, resolveX11)
	case SessMsgStartShell:
		inR, inW = io.Pipe()
		startErr = startShellOnUpstream(ctx, sess, &rd, inR, resolveAgent, resolveX11)
	case SessMsgStartSubsystem:
		inR, inW = io.Pipe()
		startErr = startSubsystemOnUpstream(ctx, sess, &rd, inR, resolveAgent, resolveX11)
	default:
		startErr = domi18n.EF(ports.ErrCorruptData, domi18n.KeyMuxUnexpectedFrame, domi18n.Str("actual", fmt.Sprintf("%#x", msgType)), domi18n.Str("expected", "SessMsgStart"))
	}
	ioSet := startedSessionIO{stdinR: inR, stdinW: inW, stdoutR: stdoutR, stderrR: stderrR}
	if startErr != nil {
		ioSet.closeStdin()
		return startedSessionIO{}, startErr
	}
	return ioSet, nil
}

func decodeUpstreamStreams(
	rd *Reader,
	inR io.Reader,
	resolveAgent SessionAgentResolver,
	resolveX11 SessionX11Resolver,
) (ports.ExecStreams, error) {
	ptyOpt, env, err := DecodePTYAndEnv(rd)
	if err != nil {
		return ports.ExecStreams{}, err
	}
	reqAgent, err := DecodeForwardAgentOpt(rd)
	if err != nil {
		return ports.ExecStreams{}, err
	}
	reqX11, err := DecodeForwardX11Opt(rd)
	if err != nil {
		return ports.ExecStreams{}, err
	}
	effAgent := reqAgent
	if resolveAgent != nil {
		effAgent, err = resolveAgent(reqAgent)
		if err != nil {
			return ports.ExecStreams{}, err
		}
	}
	effX11 := reqX11
	if resolveX11 != nil {
		effX11, err = resolveX11(reqX11)
		if err != nil {
			return ports.ExecStreams{}, err
		}
	}
	return ports.ExecStreams{Stdin: inR, PTY: ptyOpt, Env: env, ForwardAgent: effAgent, ForwardX11: effX11}, nil
}

func startExecOnUpstream(
	ctx context.Context,
	sess ports.RemoteSession,
	rd *Reader,
	resolveAgent SessionAgentResolver,
	resolveX11 SessionX11Resolver,
) (*io.PipeReader, *io.PipeWriter, error) {
	rawCmd, err := rd.ReadBytes()
	if err != nil {
		return nil, nil, err
	}
	cmd, err := DecodeCommandPlan(rawCmd)
	if err != nil {
		return nil, nil, err
	}
	// PlanKindScript 独占 stdin，禁建 io.Pipe 且须传无类型 nil io.Reader，杜绝 Go typed-nil 陷阱。
	var (
		inR      *io.PipeReader
		inW      *io.PipeWriter
		streamIn io.Reader
	)
	if _, hasScript := cmd.StdinPayload(); !hasScript {
		inR, inW = io.Pipe()
		streamIn = inR
	}
	streams, err := decodeUpstreamStreams(rd, streamIn, resolveAgent, resolveX11)
	if err != nil {
		return inR, inW, err
	}
	return inR, inW, sess.Start(ctx, cmd, streams)
}

func startShellOnUpstream(
	ctx context.Context,
	sess ports.RemoteSession,
	rd *Reader,
	inR io.Reader,
	resolveAgent SessionAgentResolver,
	resolveX11 SessionX11Resolver,
) error {
	streams, err := decodeUpstreamStreams(rd, inR, resolveAgent, resolveX11)
	if err != nil {
		return err
	}
	return sess.StartShell(ctx, streams)
}

func startSubsystemOnUpstream(
	ctx context.Context,
	sess ports.RemoteSession,
	rd *Reader,
	inR io.Reader,
	resolveAgent SessionAgentResolver,
	resolveX11 SessionX11Resolver,
) error {
	subsystem, err := rd.ReadString()
	if err != nil {
		return err
	}
	if !IsValidSubsystemName(subsystem) {
		return ports.ErrInvalidArgument
	}
	streams, err := decodeUpstreamStreams(rd, inR, resolveAgent, resolveX11)
	if err != nil {
		return err
	}
	if streams.ForwardX11.IsSome() {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "subsystem_forward_x11"))
	}
	subSess, ok := sess.(ports.SubsystemRemoteSession)
	if !ok {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxRawSubsysUnsup, domi18n.BoundStr("subsystem", subsystem))
	}
	return subSess.StartSubsystem(ctx, subsystem, streams)
}

func runSessionPumps(ctx context.Context, conn net.Conn, fw *SyncFrameWriter, sess ports.RemoteSession, ioSet startedSessionIO) {
	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	_ = conc.RunScoped(sessCtx, func(wCtx context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			<-c.Done()
			ioSet.closeStdin()
			_ = sess.Close()
			_ = conn.Close()
			return nil
		})
		clientReadDone := make(chan struct{})
		_ = n.Go(func(c context.Context) error {
			defer close(clientReadDone)
			defer func() {
				if ioSet.stdinW != nil {
					_ = ioSet.stdinW.Close()
				}
			}()
			pumpClientSessionFrames(c, conn, fw, sess, ioSet.stdinW, cancel)
			return nil
		})
		outDone := make(chan struct{})
		_ = n.Go(func(context.Context) error {
			defer close(outDone)
			_ = conc.RunWait(wCtx, func(_ context.Context, pn *conc.Nursery) error {
				_ = pn.Go(func(context.Context) error {
					pumpRemoteOutputFrames(fw, ioSet.stdoutR, SessMsgStdoutData, SessMsgStdoutEOF)
					return nil
				})
				pumpRemoteOutputFrames(fw, ioSet.stderrR, SessMsgStderrData, SessMsgStderrEOF)
				return nil
			})
			return nil
		})
		outcome, waitErr := sess.Wait(wCtx)
		if ioSet.stdinR != nil {
			_ = ioSet.stdinR.Close()
		}
		// 先等待上游自然关输出管道；有界窗口后主动 Close 上游，兼容仅在 Close 后释放管道的实现（如仿真 Shell/Subsystem）。
		waitOutputDrain(wCtx, outDone, sess)
		if payload, pErr := EncodeOutcomePayload(outcome, waitErr); pErr == nil {
			_ = fw.Write(SessMsgOutcome, payload)
		}
		// 写出 SessMsgOutcome 后半关闭排空，防 Windows afunix.sys 立即 closesocket 截断结果帧引发 WSAECONNRESET。
		waitPeerHalfClose(wCtx, conn, clientReadDone)
		cancel()
		return nil
	})
}

func waitOutputDrain(ctx context.Context, outDone <-chan struct{}, sess ports.RemoteSession) {
	timer := time.NewTimer(50 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-outDone:
		return
	case <-ctx.Done():
		_ = sess.Close()
	case <-timer.C:
		_ = sess.Close()
	}
	<-outDone
}

func waitPeerHalfClose(ctx context.Context, conn net.Conn, clientReadDone <-chan struct{}) {
	if hc, ok := conn.(HalfWriteCloser); ok {
		_ = hc.CloseWrite()
	}
	timer := time.NewTimer(DefaultHalfCloseDrainTimeout)
	defer timer.Stop()
	select {
	case <-clientReadDone:
	case <-ctx.Done():
	case <-timer.C:
	}
}

func pumpRemoteOutputFrames(fw *SyncFrameWriter, src io.Reader, dataType, eofType uint32) {
	buf := make([]byte, CopyChunkBytes)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if wErr := fw.Write(dataType, AppendBytes(nil, buf[:n])); wErr != nil {
				return
			}
		}
		if err != nil {
			_ = fw.Write(eofType, nil)
			return
		}
	}
}

func pumpClientSessionFrames(ctx context.Context, conn net.Conn, fw *SyncFrameWriter, sess ports.RemoteSession, stdinW *io.PipeWriter, cancel context.CancelFunc) {
	for {
		msgType, body, err := ReadPacket(conn)
		if err != nil {
			cancel()
			return
		}
		if stop, _ := handleSingleSessionFrame(ctx, fw, sess, stdinW, msgType, body); stop {
			cancel()
			return
		}
	}
}

func handleSingleSessionFrame(ctx context.Context, fw *SyncFrameWriter, sess ports.RemoteSession, stdinW *io.PipeWriter, msgType uint32, body []byte) (bool, error) {
	rd := NewReader(body)
	switch msgType {
	case SessMsgStdinData:
		return handleSessionStdinDataFrame(sess, stdinW, &rd)
	case SessMsgStdinEOF:
		// PlanKindScript 未建 stdin 管道（stdinW==nil），幂等忽略客户端兼容发出的 EOF 帧。
		if stdinW != nil {
			_ = stdinW.Close()
		}
	case SessMsgResizePTY:
		handleSessionResizeFrame(ctx, fw, sess, &rd)
	case SessMsgSignal:
		handleSessionSignalFrame(ctx, fw, sess, &rd)
	case SessMsgClose:
		_ = sess.Close()
		return true, nil
	}
	return false, nil
}

func handleSessionStdinDataFrame(sess ports.RemoteSession, stdinW *io.PipeWriter, rd *Reader) (bool, error) {
	data, err := rd.ReadBytes()
	if err != nil {
		return false, err
	}
	if len(data) == 0 {
		return false, nil
	}
	if stdinW == nil {
		_ = sess.Close()
		return true, ports.ErrInvalidArgument
	}
	_, _ = stdinW.Write(data)
	return false, nil
}

func handleSessionResizeFrame(ctx context.Context, fw *SyncFrameWriter, sess ports.RemoteSession, rd *Reader) {
	reqID, e0 := rd.ReadUint32()
	cols, e1 := rd.ReadUint32()
	rows, e2 := rd.ReadUint32()
	if err := cmp.Or(e0, e1, e2); err != nil {
		sendSessionCtrlReply(fw, reqID, err)
		return
	}
	if cols == 0 || cols > math.MaxUint16 || rows == 0 || rows > math.MaxUint16 {
		sendSessionCtrlReply(fw, reqID, domi18n.EF(ports.ErrInvalidTTYSize, domi18n.KeyMuxPTYSizeInvalid, domi18n.Uint64("cols", uint64(cols)), domi18n.Uint64("rows", uint64(rows))))
		return
	}
	sz, err := ports.NewTerminalSize(uint16(cols), uint16(rows))
	if err == nil {
		err = sess.ResizePTY(ctx, sz)
	}
	sendSessionCtrlReply(fw, reqID, err)
}

func handleSessionSignalFrame(ctx context.Context, fw *SyncFrameWriter, sess ports.RemoteSession, rd *Reader) {
	reqID, e0 := rd.ReadUint32()
	sig, e1 := rd.ReadString()
	err := cmp.Or(e0, e1)
	if err == nil {
		err = sess.Signal(ctx, sig)
	}
	sendSessionCtrlReply(fw, reqID, err)
}

func sendSessionCtrlReply(fw *SyncFrameWriter, reqID uint32, err error) {
	if err == nil {
		_ = fw.Write(SessMsgCtrlReply, AppendStr(AppendU32(AppendU32(nil, reqID), 1), ""))
		return
	}
	_ = fw.Write(SessMsgCtrlReply, AppendStr(AppendU32(AppendU32(nil, reqID), 0), err.Error()))
}
