//go:build unix

package nativemux

import (
	"context"
	"net"
	"time"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/osfs"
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
	if h.EmitDiag == nil {
		return
	}
	hostLabel := ""
	if ep, ok := resolveHookEndpoint(h).Get(); ok {
		hostLabel = ep.String()
	}
	h.EmitDiag(ctx, level, "mux", hostLabel, msg)
}

func handleNewSession(ctx context.Context, conn net.Conn, body []byte, h ServerHooks) {
	w, err := DecodeNewSession(body)
	if err != nil {
		replyFailure(ctx, conn, w.ReqID, err.Error(), h, 3)
		return
	}
	if denyReason := precheckSessionPolicy(w, h); denyReason != "" {
		emitServerDiag(ctx, h, 1, "denied native OpenSSH mux session")
		replyDenied(ctx, conn, w.ReqID, denyReason, h, 3)
		return
	}
	req := buildSessionRequest(w, h)
	scopeFn := resolveSessionScope(h)
	var (
		entered bool
		wireRes sessionWireResult
	)
	authErr := scopeFn(ctx, req, func(authCtx context.Context) (execution.ExecutionOutcome, error) {
		entered = true
		var outcome execution.ExecutionOutcome
		var runErr error
		wireRes, outcome, runErr = executeAuthorizedSession(authCtx, conn, w, h)
		return outcome, runErr
	})
	emitSessionPostScopeReply(ctx, conn, w.ReqID, entered, wireRes, authErr, h)
}

// emitSessionPostScopeReply 严格在 scopeFn（gate.WithAuthorized）返回之后向原生控制套接字写出终态应答
// （MUX_S_PERMISSION_DENIED / 建链前 MUX_S_FAILURE / MUX_S_EXIT_MESSAGE + 优雅半关闭），
// 保证 AuditPhaseFinalized 落盘与 .lock 注销恒先于客户端观测终态，且慢客户端无法卡滞门控作用域。
func emitSessionPostScopeReply(
	ctx context.Context,
	conn net.Conn,
	reqID uint32,
	entered bool,
	res sessionWireResult,
	authErr error,
	h ServerHooks,
) {
	if !entered {
		reason := "native mux session authorization denied"
		if authErr != nil {
			reason = authErr.Error()
		}
		emitServerDiag(ctx, h, 1, "denied native OpenSSH mux session")
		replyDenied(ctx, conn, reqID, reason, h, 3)
		return
	}
	if res.failReason != "" {
		replyFailure(ctx, conn, reqID, res.failReason, h, 0)
		return
	}
	if res.opened {
		// 即使 scopeFn 在会话结束后返回审计后写错误（如 AuditPostWriteError），因 MUX_S_SESSION_OPENED 已发出，
		// 仍按 PROTOCOL.mux v4 回发 MUX_S_EXIT_MESSAGE + 半关闭，杜绝对已开启会话回发非法 MUX_S_FAILURE。
		_ = h.writeBoundedPacket(ctx, conn, SExitMessage, muxstream.AppendU32(muxstream.AppendU32(nil, res.sessID), res.exitCode))
		muxstream.GracefulHalfClose(conn, muxstream.DefaultHalfCloseDrainTimeout)
		return
	}
	if authErr != nil && !res.openReplyFailed {
		replyFailure(ctx, conn, reqID, authErr.Error(), h, 0)
	}
}

func precheckStdioPolicy(h ServerHooks) string {
	if h.DisallowNative {
		return "native mux stdio forwarding is disabled on this ControlMaster"
	}
	if h.AuthorizeStdio == nil && h.OnAuthorizeStdio == nil && !h.AllowUnchecked {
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
	if denyReason := precheckStdioPolicy(h); denyReason != "" {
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
	req := StdioFwdRequest{
		NodeID:     h.NodeID,
		Endpoint:   resolveHookEndpoint(h),
		PlanDigest: h.PlanDigest,
		Host:       w.Host,
		Port:       w.Port,
	}
	scopeFn := resolveStdioScope(h)
	var (
		entered    bool
		failReason string
	)
	authErr := scopeFn(ctx, req, func(authCtx context.Context) error {
		entered = true
		var runErr error
		failReason, runErr = executeAuthorizedStdioFwd(authCtx, conn, w, hp, h)
		return runErr
	})
	emitStdioPostScopeReply(ctx, conn, w.ReqID, entered, failReason, authErr, h)
}

// emitStdioPostScopeReply 严格在 scopeFn（gate.WithAuthorized）返回且终态审计与 .lock 清理落盘之后，
// 回写拒绝或建链前失败应答（已成功发出 MUX_S_SESSION_OPENED 的 stdio 隧道随连接关闭自然收尾）。
func emitStdioPostScopeReply(
	ctx context.Context,
	conn net.Conn,
	reqID uint32,
	entered bool,
	failReason string,
	authErr error,
	h ServerHooks,
) {
	if !entered {
		reason := "native mux stdio forward authorization denied"
		if authErr != nil {
			reason = authErr.Error()
		}
		emitServerDiag(ctx, h, 1, "denied native OpenSSH mux stdio forward")
		replyDenied(ctx, conn, reqID, reason, h, 2)
		return
	}
	if failReason != "" {
		replyFailure(ctx, conn, reqID, failReason, h, 0)
	}
}
