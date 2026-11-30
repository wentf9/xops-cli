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

func resolveHookEndpoint(h ServerHooks) algebraic.Option[netaddr.Endpoint] {
	if h.Endpoint.IsValid() {
		return algebraic.Some(h.Endpoint)
	}
	if h.Upstream != nil && h.Upstream.Endpoint().IsValid() {
		return algebraic.Some(h.Upstream.Endpoint())
	}
	return algebraic.None[netaddr.Endpoint]()
}

func precheckSessionPolicy(w NewSessionWire, h ServerHooks) string {
	if h.DisallowNative {
		return "native mux sessions are disabled on this ControlMaster"
	}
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
	if h.AuthorizeSession == nil && h.OnAuthorizeSession == nil && !h.AllowUnchecked {
		return "native mux sessions require explicit authorization"
	}
	return ""
}

func resolveSessionScope(h ServerHooks) AuthorizeSessionScope {
	if h.AuthorizeSession != nil {
		return h.AuthorizeSession
	}
	if h.OnAuthorizeSession != nil {
		return func(ctx context.Context, req SessionRequest, run func(authCtx context.Context) (execution.ExecutionOutcome, error)) error {
			if err := h.OnAuthorizeSession(ctx, req); err != nil {
				return err
			}
			_, err := run(ctx)
			return err
		}
	}
	return func(ctx context.Context, _ SessionRequest, run func(authCtx context.Context) (execution.ExecutionOutcome, error)) error {
		_, err := run(ctx)
		return err
	}
}

func resolveStdioScope(h ServerHooks) AuthorizeStdioScope {
	if h.AuthorizeStdio != nil {
		return h.AuthorizeStdio
	}
	if h.OnAuthorizeStdio != nil {
		return func(ctx context.Context, req StdioFwdRequest, run func(authCtx context.Context) error) error {
			if err := h.OnAuthorizeStdio(ctx, req); err != nil {
				return err
			}
			return run(ctx)
		}
	}
	return func(ctx context.Context, _ StdioFwdRequest, run func(authCtx context.Context) error) error {
		return run(ctx)
	}
}

func buildSessionRequest(w NewSessionWire, h ServerHooks) SessionRequest {
	return SessionRequest{
		NodeID:     h.NodeID,
		Endpoint:   resolveHookEndpoint(h),
		PlanDigest: h.PlanDigest,
		Command:    w.Cmd,
		Subsystem:  w.Subsystem,
		WantTTY:    w.WantTTY,
		WantAgent:  w.WantAgent,
		Term:       w.Term,
		Env:        maps.Clone(w.Env),
	}
}

func makeNotStartedOutcome(phase execution.StartPhase, code, reason string) execution.ExecutionOutcome {
	out, err := execution.NewOutcomeNotStarted(phase, code, reason)
	if err != nil {
		return nil
	}
	return out
}

func makeUnknownOutcome(phase execution.ExecPhase, code, reason string) execution.ExecutionOutcome {
	out, err := execution.NewOutcomeUnknown(phase, code, reason)
	if err != nil {
		return nil
	}
	return out
}

// sessionWireResult 记录授权作用域内原生会话的终态线缆应答载荷，
// 供 handleNewSession 在 scopeFn（gate.WithAuthorized）退出且终态审计与 .lock 清理完成后统一回写。
type sessionWireResult struct {
	opened          bool
	openReplyFailed bool
	sessID          uint32
	exitCode        uint32
	failReason      string
}

func executeAuthorizedSession(ctx context.Context, conn net.Conn, w NewSessionWire, h ServerHooks) (sessionWireResult, execution.ExecutionOutcome, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		reason := "native mux session requires AF_UNIX connection"
		return sessionWireResult{failReason: reason}, makeNotStartedOutcome(execution.StartPhaseValidate, "native_mux_not_unix", reason), ports.ErrInvalidArgument
	}
	_ = uc.SetReadDeadline(h.handshakeDeadline(ctx))
	fds, err := RecvFDs(uc, 3)
	_ = uc.SetReadDeadline(time.Time{})
	if err != nil {
		return sessionWireResult{failReason: err.Error()}, makeNotStartedOutcome(execution.StartPhaseSessionOpen, "native_mux_recv_fds", err.Error()), err
	}
	defer closeFiles(fds...)

	sess, err := h.Upstream.OpenSession(ctx)
	if err != nil {
		return sessionWireResult{failReason: err.Error()}, makeNotStartedOutcome(execution.StartPhaseSessionOpen, "native_mux_open_session", err.Error()), err
	}
	defer func() { _ = sess.Close() }()
	if err := startUpstreamSession(ctx, sess, w, fds, h); err != nil {
		return sessionWireResult{failReason: err.Error()}, makeNotStartedOutcome(execution.StartPhaseRequestRejected, "native_mux_start_session", err.Error()), err
	}
	sessID := h.NextSessionID()
	// 严格在回写 SSessionOpened 前递增活跃会话计数，建立 happens-before 顺序：
	// 确保客户端观察到 MUX_S_SESSION_OPENED 时 Master 的 activeSessions 已 >= 1，
	// 若回写失败则由 defer 精确回滚计数。
	if h.OnSessionDelta != nil {
		h.OnSessionDelta(1)
		defer h.OnSessionDelta(-1)
	}
	if err := h.writeBoundedPacket(ctx, conn, SSessionOpened, muxstream.AppendU32(muxstream.AppendU32(nil, w.ReqID), sessID)); err != nil {
		return sessionWireResult{openReplyFailed: true}, makeUnknownOutcome(execution.ExecPhaseTransportLost, "native_mux_reply_opened", err.Error()), err
	}
	exitCode, outcome, waitErr := runSessionLifecycle(ctx, uc, sess, w.WantTTY, fds, h)
	// 先关闭 3 枚已交付 FD 确保客户端观察到完整 stdout/stderr EOF，再立即退出作用域落盘终态审计与清理 .lock；
	// MUX_S_EXIT_MESSAGE 与优雅半关闭由 handleNewSession 严格在 scopeFn 返回后发送。
	closeFiles(fds...)
	fds[0], fds[1], fds[2] = nil, nil, nil
	_ = uc.SetReadDeadline(time.Time{})
	return sessionWireResult{opened: true, sessID: sessID, exitCode: exitCode}, outcome, waitErr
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

func runSessionLifecycle(ctx context.Context, uc *net.UnixConn, sess ports.RemoteSession, wantTTY bool, fds []*os.File, h ServerHooks) (uint32, execution.ExecutionOutcome, error) {
	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var outcome execution.ExecutionOutcome
	var waitErr error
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
		outcome, waitErr = sess.Wait(wCtx)
		cancel()
		return nil
	})
	if outcome == nil || !outcome.IsValid() {
		reason := "native mux session ended without valid outcome"
		if waitErr != nil {
			reason = waitErr.Error()
		} else if ctx.Err() != nil {
			reason = ctx.Err().Error()
		}
		outcome = makeUnknownOutcome(execution.ExecPhaseTransportLost, "native_mux_wait_failed", reason)
	}
	return exitCodeFromOutcome(outcome), outcome, waitErr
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

func executeAuthorizedStdioFwd(ctx context.Context, conn net.Conn, w StdioFwdWire, hp netaddr.HostPort, h ServerHooks) (string, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return "native mux stdio forward requires AF_UNIX connection", ports.ErrInvalidArgument
	}
	_ = uc.SetReadDeadline(h.handshakeDeadline(ctx))
	fds, err := RecvFDs(uc, 2)
	_ = uc.SetReadDeadline(time.Time{})
	if err != nil {
		return err.Error(), err
	}
	defer closeFiles(fds...)

	remote, err := h.Upstream.DialTCP(ctx, hp)
	if err != nil {
		return err.Error(), err
	}
	defer func() { _ = remote.Close() }()
	sessID := h.NextSessionID()
	// 严格在回写 SSessionOpened 前将活跃原生 -W stdio 隧道计入 Master 活跃会话数，
	// 建立 happens-before 顺序以确保客户端观察到 MUX_S_SESSION_OPENED 时 -O conninfo 准确报告 idle == 0；
	// 若回写失败则由 defer 精确回滚计数。
	if h.OnSessionDelta != nil {
		h.OnSessionDelta(1)
		defer h.OnSessionDelta(-1)
	}
	if err := h.writeBoundedPacket(ctx, conn, SSessionOpened, muxstream.AppendU32(muxstream.AppendU32(nil, w.ReqID), sessID)); err != nil {
		return "", err
	}
	err = bridgeStdioPipes(ctx, uc, fds[0], fds[1], remote)
	closeFiles(fds...)
	fds[0], fds[1] = nil, nil
	_ = uc.SetReadDeadline(time.Time{})
	return "", err
}

func bridgeStdioPipes(ctx context.Context, uc *net.UnixConn, inFile, outFile *os.File, remote net.Conn) error {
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
	return ctx.Err()
}
