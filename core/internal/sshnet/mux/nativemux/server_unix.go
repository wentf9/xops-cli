//go:build unix

package nativemux

import (
	"context"
	"io"
	"maps"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

// DispatchPacket 在服务端处理入站原生 OpenSSH PROTOCOL.mux v4（NEW_SESSION / NEW_STDIO_FWD）请求。
func DispatchPacket(ctx context.Context, conn net.Conn, msgType uint32, body []byte, h ServerHooks) (bool, bool, error) {
	switch msgType {
	case CNewSession:
		handleNewSession(ctx, conn, body, h)
		return true, true, nil
	case CNewStdioFwd:
		handleNewStdioFwd(ctx, conn, body, h)
		return true, true, nil
	default:
		return false, false, nil
	}
}

const defaultNativeHandshakeTimeout = 5 * time.Second

func (h ServerHooks) handshakeDeadline(ctx context.Context) time.Time {
	timeout := h.HandshakeTimeout
	if timeout <= 0 {
		timeout = defaultNativeHandshakeTimeout
	}
	dl := time.Now().Add(timeout)
	if ctx != nil {
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
			return ctxDL
		}
	}
	return dl
}

func (h ServerHooks) writeBoundedPacket(ctx context.Context, conn net.Conn, msgType uint32, body []byte) error {
	_ = conn.SetWriteDeadline(h.handshakeDeadline(ctx))
	err := muxstream.WritePacket(conn, msgType, body)
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

func (h ServerHooks) writeBoundedStatusReply(ctx context.Context, conn net.Conn, msgType, reqID uint32, reason string) error {
	_ = conn.SetWriteDeadline(h.handshakeDeadline(ctx))
	err := muxstream.WriteStatusReply(conn, msgType, reqID, reason)
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

func replyDenied(ctx context.Context, conn net.Conn, reqID uint32, reason string, h ServerHooks, drainFDs int) {
	replyTerminalStatus(ctx, conn, muxstream.SPermissionDenied, reqID, reason, h, drainFDs)
}

func replyFailure(ctx context.Context, conn net.Conn, reqID uint32, reason string, h ServerHooks, drainFDs int) {
	replyTerminalStatus(ctx, conn, muxstream.SFailure, reqID, reason, h, drainFDs)
}

// replyTerminalStatus 先以新鲜写截止时间发送拒绝/失败应答，再半关闭写方向并在有界窗口内安全排空
// 真实 /usr/bin/ssh 客户端可能已紧随报文提前发出的 SCM_RIGHTS 句柄（立即关闭零泄漏），
// 对未发送 FD 的轻量客户端则随其关闭连接立刻读到 EOF 零等待返回。
func replyTerminalStatus(ctx context.Context, conn net.Conn, msgType, reqID uint32, reason string, h ServerHooks, drainFDs int) {
	_ = h.writeBoundedStatusReply(ctx, conn, msgType, reqID, reason)
	uc, ok := conn.(*net.UnixConn)
	if !ok || drainFDs <= 0 {
		muxstream.GracefulHalfClose(conn, muxstream.DefaultHalfCloseDrainTimeout)
		return
	}
	_ = uc.CloseWrite()
	_ = uc.SetReadDeadline(time.Now().Add(muxstream.DefaultHalfCloseDrainTimeout))
	for range drainFDs {
		f, err := osfs.RecvUnixFD(uc)
		if f != nil {
			_ = f.Close()
		}
		if err != nil {
			return
		}
	}
	var drain [64]byte
	for {
		if _, err := uc.Read(drain[:]); err != nil {
			return
		}
	}
}

func emitServerDiag(ctx context.Context, h ServerHooks, level uint8, msg string) {
	if h.EmitDiag != nil && h.Upstream != nil {
		h.EmitDiag(ctx, level, "mux", h.Upstream.Endpoint().String(), msg)
	}
}

func authorizeSession(ctx context.Context, w NewSessionWire, h ServerHooks) string {
	if w.WantX11 {
		return "X11 forwarding is not permitted"
	}
	if w.WantAgent {
		if !h.AgentEnabled {
			return "agent forwarding is disabled on ControlMaster"
		}
		if bound, hasBound := h.BoundAgent.Get(); hasBound && (!bound.IsValid() || muxstream.IsDisabledAgentSpec(bound)) {
			return "agent forwarding is disabled on ControlMaster"
		}
	}
	req := SessionRequest{
		Command: w.Cmd, Subsystem: w.Subsystem, WantTTY: w.WantTTY,
		WantAgent: w.WantAgent, Term: w.Term, Env: maps.Clone(w.Env),
	}
	if h.OnAuthorizeSession != nil {
		if err := h.OnAuthorizeSession(ctx, req); err != nil {
			return err.Error()
		}
		return ""
	}
	if !h.AllowUnchecked {
		return "native mux sessions require explicit authorization"
	}
	return ""
}

func handleNewSession(ctx context.Context, conn net.Conn, body []byte, h ServerHooks) {
	w, err := DecodeNewSession(body)
	if err != nil {
		replyFailure(ctx, conn, w.ReqID, err.Error(), h, 3)
		return
	}
	if denyReason := authorizeSession(ctx, w, h); denyReason != "" {
		emitServerDiag(ctx, h, 1, "denied native OpenSSH mux session")
		replyDenied(ctx, conn, w.ReqID, denyReason, h, 3)
		return
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		replyFailure(ctx, conn, w.ReqID, "native mux session requires AF_UNIX connection", h, 0)
		return
	}
	_ = uc.SetReadDeadline(h.handshakeDeadline(ctx))
	fds, err := RecvFDs(uc, 3)
	_ = uc.SetReadDeadline(time.Time{})
	if err != nil {
		replyFailure(ctx, conn, w.ReqID, err.Error(), h, 0)
		return
	}
	defer closeFiles(fds...)

	sess, err := h.Upstream.OpenSession(ctx)
	if err != nil {
		replyFailure(ctx, conn, w.ReqID, err.Error(), h, 0)
		return
	}
	defer func() { _ = sess.Close() }()
	if err := startUpstreamSession(ctx, sess, w, fds, h); err != nil {
		replyFailure(ctx, conn, w.ReqID, err.Error(), h, 0)
		return
	}
	sessID := h.NextSessionID()
	if err := h.writeBoundedPacket(ctx, conn, SSessionOpened, muxstream.AppendU32(muxstream.AppendU32(nil, w.ReqID), sessID)); err != nil {
		return
	}
	if h.OnSessionDelta != nil {
		h.OnSessionDelta(1)
		defer h.OnSessionDelta(-1)
	}
	exitCode := runSessionLifecycle(ctx, uc, sess, w.WantTTY, fds, h)
	// 先关闭 3 枚已交付 FD 确保客户端观察到完整 stdout/stderr EOF，再发送退出帧。
	closeFiles(fds...)
	fds[0], fds[1], fds[2] = nil, nil, nil
	_ = uc.SetReadDeadline(time.Time{})
	_ = h.writeBoundedPacket(ctx, conn, SExitMessage, muxstream.AppendU32(muxstream.AppendU32(nil, sessID), exitCode))
	muxstream.GracefulHalfClose(conn, muxstream.DefaultHalfCloseDrainTimeout)
}

func startUpstreamSession(ctx context.Context, sess ports.RemoteSession, w NewSessionWire, fds []*os.File, h ServerHooks) error {
	streams := ports.ExecStreams{Stdin: fds[0], Stdout: fds[1], Stderr: fds[2], Env: w.Env}
	if w.WantAgent {
		if bound, hasBound := h.BoundAgent.Get(); hasBound && bound.IsValid() && !muxstream.IsDefaultAgentSpec(bound) && !muxstream.IsDisabledAgentSpec(bound) {
			streams.ForwardAgent = algebraic.Some(bound)
		} else if defAg, err := inventory.ParseAgentSpec("default"); err == nil {
			// 无绑定默认 -A Master 严格传递规范 "default"（绝不传字面 "$SSH_AUTH_SOCK" 导致 DialAgent 误当相对路径或绕过 IdentityAgent=none）。
			streams.ForwardAgent = algebraic.Some(defAg)
		}
	}
	if w.WantTTY {
		streams.PTY = buildPTYRequest(w.Term, fds[0], fds[1])
	}
	if w.Subsystem {
		subSess, ok := sess.(ports.SubsystemRemoteSession)
		if !ok {
			return ports.ErrUnsupported
		}
		return subSess.StartSubsystem(ctx, w.Cmd, streams)
	}
	if w.Cmd == "" {
		return sess.StartShell(ctx, streams)
	}
	cmdPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindCommand,
		Profile: execution.DefaultServerLaunchProfile(),
		Command: w.Cmd,
	})
	if err != nil {
		return err
	}
	return sess.Start(ctx, cmdPlan, streams)
}

func buildPTYRequest(term string, ttyIn, ttyOut *os.File) algebraic.Option[ports.PTYRequest] {
	if term == "" {
		term = "xterm"
	}
	sz, err := queryTTYSize(ttyIn, ttyOut)
	if err != nil {
		sz, _ = ports.NewTerminalSize(80, 24)
	}
	if req, rErr := ports.NewPTYRequest(term, sz); rErr == nil {
		return algebraic.Some(req)
	}
	return algebraic.None[ports.PTYRequest]()
}

func queryTTYSize(ttyIn, ttyOut *os.File) (ports.TerminalSize, error) {
	if sz, err := osfs.TerminalSizeOfFD(ttyIn); err == nil {
		return sz, nil
	}
	return osfs.TerminalSizeOfFD(ttyOut)
}

func runSessionLifecycle(ctx context.Context, uc *net.UnixConn, sess ports.RemoteSession, wantTTY bool, fds []*os.File, h ServerHooks) uint32 {
	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var outcome execution.ExecutionOutcome
	_ = conc.RunScoped(sessCtx, func(wCtx context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			<-c.Done()
			_ = sess.Close()
			_ = uc.SetReadDeadline(time.Now())
			return nil
		})
		_ = n.Go(func(context.Context) error {
			var b [1]byte
			_, _ = uc.Read(b[:])
			cancel()
			return nil
		})
		if wantTTY {
			_ = spawnWINCHRelay(wCtx, n, sess, fds[0], fds[1], h)
		}
		outcome, _ = sess.Wait(wCtx)
		cancel()
		return nil
	})
	return exitCodeFromOutcome(outcome)
}

func spawnWINCHRelay(ctx context.Context, n *conc.Nursery, sess ports.RemoteSession, ttyIn, ttyOut *os.File, h ServerHooks) error {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGWINCH)
	if err := n.Go(func(c context.Context) error {
		defer signal.Stop(sigCh)
		for {
			select {
			case <-c.Done():
				return nil
			case <-sigCh:
				if sz, err := queryTTYSize(ttyIn, ttyOut); err == nil {
					_ = sess.ResizePTY(ctx, sz)
					emitServerDiag(ctx, h, 3, "relayed native SIGWINCH resize upstream")
				}
			}
		}
	}); err != nil {
		// Nursery 已取消导致 Go 失败时立即撤销全局信号注册，杜绝 os/signal 槽位泄漏。
		signal.Stop(sigCh)
		return err
	}
	return nil
}

func exitCodeFromOutcome(outcome execution.ExecutionOutcome) uint32 {
	comp, ok := outcome.(*execution.OutcomeCompleted)
	if !ok || !comp.IsValid() {
		return 255
	}
	switch st := comp.Status().(type) {
	case *execution.ExitCode:
		if code, valid := st.Code(); valid && code >= 0 {
			return uint32(code)
		}
		return 255
	case *execution.ExitSignal:
		return 255
	case *execution.ExitUnknown:
		return 255
	default:
		return 255
	}
}

func authorizeStdioFwd(ctx context.Context, w StdioFwdWire, h ServerHooks) string {
	req := StdioFwdRequest{Host: w.Host, Port: w.Port}
	if h.OnAuthorizeStdio != nil {
		if err := h.OnAuthorizeStdio(ctx, req); err != nil {
			return err.Error()
		}
		return ""
	}
	if !h.AllowUnchecked {
		return "native mux stdio forwarding requires explicit authorization"
	}
	return ""
}

func handleNewStdioFwd(ctx context.Context, conn net.Conn, body []byte, h ServerHooks) {
	w, err := DecodeStdioFwd(body)
	if err != nil {
		replyFailure(ctx, conn, w.ReqID, err.Error(), h, 2)
		return
	}
	if denyReason := authorizeStdioFwd(ctx, w, h); denyReason != "" {
		emitServerDiag(ctx, h, 1, "denied native OpenSSH mux stdio forward")
		replyDenied(ctx, conn, w.ReqID, denyReason, h, 2)
		return
	}
	ch, err := netaddr.ParseCanonicalHost(w.Host)
	if err != nil {
		replyFailure(ctx, conn, w.ReqID, err.Error(), h, 2)
		return
	}
	hp, err := netaddr.NewHostPort(ch, w.Port)
	if err != nil {
		replyFailure(ctx, conn, w.ReqID, err.Error(), h, 2)
		return
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		replyFailure(ctx, conn, w.ReqID, "native mux stdio forward requires AF_UNIX connection", h, 0)
		return
	}
	_ = uc.SetReadDeadline(h.handshakeDeadline(ctx))
	fds, err := RecvFDs(uc, 2)
	_ = uc.SetReadDeadline(time.Time{})
	if err != nil {
		replyFailure(ctx, conn, w.ReqID, err.Error(), h, 0)
		return
	}
	defer closeFiles(fds...)

	remote, err := h.Upstream.DialTCP(ctx, hp)
	if err != nil {
		replyFailure(ctx, conn, w.ReqID, err.Error(), h, 0)
		return
	}
	defer func() { _ = remote.Close() }()
	sessID := h.NextSessionID()
	if err := h.writeBoundedPacket(ctx, conn, SSessionOpened, muxstream.AppendU32(muxstream.AppendU32(nil, w.ReqID), sessID)); err != nil {
		return
	}
	// 将活跃原生 -W stdio 隧道计入 Master 活跃会话数，使 -O conninfo 在隧道存活期准确报告 idle == 0。
	if h.OnSessionDelta != nil {
		h.OnSessionDelta(1)
		defer h.OnSessionDelta(-1)
	}
	bridgeStdioPipes(ctx, uc, fds[0], fds[1], remote)
}

func bridgeStdioPipes(ctx context.Context, uc *net.UnixConn, inFile, outFile *os.File, remote net.Conn) {
	bCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	_ = conc.RunScoped(bCtx, func(wCtx context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			<-c.Done()
			_ = remote.Close()
			_ = inFile.Close()
			_ = outFile.Close()
			_ = uc.SetReadDeadline(time.Now())
			return nil
		})
		_ = n.Go(func(context.Context) error {
			var b [1]byte
			_, _ = uc.Read(b[:])
			cancel()
			return nil
		})
		_ = conc.RunWait(wCtx, func(_ context.Context, pn *conc.Nursery) error {
			_ = pn.Go(func(context.Context) error {
				_, _ = io.Copy(remote, inFile)
				if hc, ok := remote.(muxstream.HalfWriteCloser); ok {
					_ = hc.CloseWrite()
				}
				return nil
			})
			_, _ = io.Copy(outFile, remote)
			_ = outFile.Close()
			return nil
		})
		cancel()
		return nil
	})
}
