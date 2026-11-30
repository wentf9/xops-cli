package mux_test

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/forward"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

// TestMuxSocket_StopListeningDrainsAndEphemeralForwards 验证：
//  1. 多个临时端口 :0 转发共存不误报重复，且可分别取消；
//  2. ListenTCP 对非法地址失败关闭；
//  3. 单次调用 ctx 取消绝不误杀健康的 MuxTransportConn.IsAlive()；
//  4. CStopListening (-O stop) 停止接收新连接同时允许已在途代理连接平滑排空退出。
func TestMuxSocket_StopListeningDrainsAndEphemeralForwards(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "drain.sock"))

	proxyRelease := make(chan struct{})
	m := mux.NewMuxSocket(mux.Config{
		ProxyHandler: func(pCtx context.Context, conn net.Conn, _ ports.TransportConn) error {
			select {
			case <-proxyRelease:
				_, err := conn.Write([]byte("DRAINED"))
				return err
			case <-pCtx.Done():
				return pCtx.Err()
			}
		},
	})
	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	up, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = up.Close() }()
	fwd := forward.NewForwarder(forward.Config{})

	ready := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			return m.WithListener(c, sockPath, func(ln net.Listener) error {
				close(ready)
				return m.Serve(c, ln, up, fwd)
			})
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error {
			select {
			case <-ready:
			case <-c.Done():
				return c.Err()
			}
			return runMuxHardeningChecks(c, m, sockPath, proxyRelease)
		})
	})
	if err != nil {
		t.Fatalf("Mux 强化回归验证失败: %v", err)
	}
}

func runMuxHardeningChecks(
	ctx context.Context,
	m *mux.MuxSocket,
	sockPath pathalg.LocalSourcePath,
	proxyRelease chan struct{},
) error {
	// 1. 同一目标启动两个临时 :0 转发必须同时成功并支持逐一取消。
	fwdSpec, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:0", "10.0.0.8:80")
	openReq, _ := ports.NewMuxControlRequest(ports.MuxActionForward, sockPath, algebraic.Some(fwdSpec))
	if _, err := m.Control(ctx, openReq); err != nil {
		return err
	}
	if _, err := m.Control(ctx, openReq); err != nil {
		return errors.Join(errors.New("第二个临时 :0 转发不应误报重复"), err)
	}
	cancelReq, _ := ports.NewMuxControlRequest(ports.MuxActionCancel, sockPath, algebraic.Some(fwdSpec))
	if _, err := m.Control(ctx, cancelReq); err != nil {
		return err
	}
	if _, err := m.Control(ctx, cancelReq); err != nil {
		return err
	}

	// 2. 打开一条活跃代理流，然后发送 Control(Stop)：新连接被拒绝，但已打开的代理流必须完好排空。
	pConn, err := m.OpenProxy(ctx, sockPath)
	if err != nil {
		return err
	}
	defer func() { _ = pConn.Close() }()

	stopReq, _ := ports.NewMuxControlRequest(ports.MuxActionStop, sockPath, algebraic.None[ports.ForwardSpec]())
	if _, err := m.Control(ctx, stopReq); err != nil {
		return err
	}
	close(proxyRelease)
	var drained [7]byte
	if _, err := io.ReadFull(pConn, drained[:]); err != nil || string(drained[:]) != "DRAINED" {
		return errors.Join(errors.New("CStopListening 提前中断了在途活跃代理流"), err)
	}
	return nil
}

// TestMuxSocket_ClientCancelDoesNotPoisonAliveAndListenTCPValidation 验证 #123 m1 与 #124 m4 修复。
func TestMuxSocket_ClientCancelDoesNotPoisonAliveAndListenTCPValidation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "alive.sock"))
	m := mux.NewMuxSocket(mux.Config{})

	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	up, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = up.Close() }()

	ready := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			return m.WithListener(c, sockPath, func(ln net.Listener) error {
				close(ready)
				return m.Serve(c, ln, up, nil)
			})
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error {
			select {
			case <-ready:
			case <-c.Done():
				return c.Err()
			}
			mc, dErr := m.DialMux(c, sockPath, dig0, hop0.Endpoint())
			if dErr != nil {
				return dErr
			}
			defer func() { _ = mc.Close() }()
			return runClientAliveAndListenTCPChecks(c, m, sockPath, mc)
		})
	})
	if err != nil {
		t.Fatalf("客户端存活隔离与 ListenTCP 校验失败: %v", err)
	}
}

func runClientAliveAndListenTCPChecks(
	ctx context.Context,
	m *mux.MuxSocket,
	sockPath pathalg.LocalSourcePath,
	mc ports.TransportConn,
) error {
	// 1. 非法 ListenTCP 地址立即失败关闭。
	if _, lErr := mc.ListenTCP(ctx, "missing-port"); !errors.Is(lErr, ports.ErrInvalidArgument) {
		return errors.New("非法 ListenTCP 地址应返回 ErrInvalidArgument")
	}
	// 2. 已取消的调用方 ctx 绝不能把健康的 MuxTransportConn.IsAlive() 误置为 false。
	canceledCtx, cCancel := context.WithCancel(ctx)
	cCancel()
	if kErr := mc.SendKeepalive(canceledCtx); !errors.Is(kErr, context.Canceled) {
		return errors.New("已取消 ctx 应返回 context.Canceled")
	}
	if !mc.IsAlive() {
		return errors.New("单次调用方 ctx 取消错误地污染了 MuxTransportConn.IsAlive()")
	}
	if kErr := mc.SendKeepalive(ctx); kErr != nil {
		return kErr
	}
	exitReq, _ := ports.NewMuxControlRequest(ports.MuxActionExit, sockPath, algebraic.None[ports.ForwardSpec]())
	_, cErr := m.Control(ctx, exitReq)
	return cErr
}

type waitDoneUpstream struct {
	ports.TransportConn
	doneCh chan struct{}
}

func (u *waitDoneUpstream) WaitDone() <-chan struct{} { return u.doneCh }

// TestMuxSocket_StopListeningDrainCancelsOnUpstreamDrop 验证 #144 Nit #1 / #147 Minor #2：
// 发送 CStopListening (-O stop) 后，在途代理流排空期间若上游传输断开（WaitDone 关闭），
// Serve 仍保持上游监听器存活并立即取消活跃代理处理器的上下文（0 悬挂、0 泄漏）。
func TestMuxSocket_StopListeningDrainCancelsOnUpstreamDrop(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "drop-drain.sock"))

	proxyEntered := make(chan struct{})
	proxyCanceled := make(chan struct{})
	m := mux.NewMuxSocket(mux.Config{
		ProxyHandler: func(pCtx context.Context, _ net.Conn, _ ports.TransportConn) error {
			close(proxyEntered)
			<-pCtx.Done()
			close(proxyCanceled)
			return pCtx.Err()
		},
	})
	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	rawUp, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = rawUp.Close() }()
	up := &waitDoneUpstream{TransportConn: rawUp, doneCh: make(chan struct{})}

	ready := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			return m.WithListener(c, sockPath, func(ln net.Listener) error {
				close(ready)
				return m.Serve(c, ln, up, nil)
			})
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error {
			return runUpstreamDropDuringDrainClient(c, m, sockPath, up.doneCh, ready, proxyEntered, proxyCanceled)
		})
	})
	if err != nil {
		t.Fatalf("排空期上游断连取消验证失败: %v", err)
	}
}

func runUpstreamDropDuringDrainClient(
	ctx context.Context,
	m *mux.MuxSocket,
	sockPath pathalg.LocalSourcePath,
	upstreamDone chan struct{},
	ready, proxyEntered, proxyCanceled <-chan struct{},
) error {
	if err := waitSignalOrCancel(ctx, ready); err != nil {
		return err
	}
	pConn, err := m.OpenProxy(ctx, sockPath)
	if err != nil {
		return err
	}
	defer func() { _ = pConn.Close() }()
	if err := waitSignalOrCancel(ctx, proxyEntered); err != nil {
		return err
	}
	stopReq, _ := ports.NewMuxControlRequest(ports.MuxActionStop, sockPath, algebraic.None[ports.ForwardSpec]())
	if _, err := m.Control(ctx, stopReq); err != nil {
		return err
	}
	// 触发上游断连：排空窗口内 watcherStop 尚未关闭，必须立即取消代理处理器 ctx。
	close(upstreamDone)
	if err := waitSignalOrCancel(ctx, proxyCanceled); err != nil {
		return errors.New("CStopListening 排空期间上游断连未取消活跃 ProxyHandler")
	}
	return nil
}

func waitSignalOrCancel(ctx context.Context, ch <-chan struct{}) error {
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type unauthInjectingMuxListener struct {
	net.Listener
	mu          sync.Mutex
	rejectErrs  []error
	allRejected chan struct{}
	rejOnce     sync.Once
}

func newUnauthInjectingMuxListener(base net.Listener, rejectErrs ...error) *unauthInjectingMuxListener {
	return &unauthInjectingMuxListener{
		Listener:    base,
		rejectErrs:  rejectErrs,
		allRejected: make(chan struct{}),
	}
}

func (l *unauthInjectingMuxListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if len(l.rejectErrs) > 0 {
		err := l.rejectErrs[0]
		l.rejectErrs = l.rejectErrs[1:]
		done := len(l.rejectErrs) == 0
		l.mu.Unlock()
		if done {
			l.rejOnce.Do(func() { close(l.allRejected) })
		}
		return nil, err
	}
	l.mu.Unlock()
	return l.Listener.Accept()
}

// TestMuxSocket_UnauthorizedPeerIsolatedWithoutKillingMaster 验证防 1 包本地 DoS：
// ControlMaster 监听器的 Accept 返回 osfs.ErrUnauthorizedPeer（含包装错误）时仅隔离丢弃该单连接，
// 主进程持续存活并正常服务后续合法客户端的 PROTOCOL.mux v4 探活与优雅退出请求。
func TestMuxSocket_UnauthorizedPeerIsolatedWithoutKillingMaster(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	m := mux.NewMuxSocket(mux.Config{})

	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	up, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = up.Close() }()

	var lc net.ListenConfig
	rawLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen loopback: %v", err)
	}
	defer func() { _ = rawLn.Close() }()
	ln := newUnauthInjectingMuxListener(
		rawLn,
		osfs.ErrUnauthorizedPeer,
		errors.Join(osfs.ErrUnauthorizedPeer, errors.New("foreign uid")),
	)
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error { return m.Serve(c, ln, up, nil) }); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error { return runValidClientAfterUnauthRejections(c, ln) })
	})
	if err != nil {
		t.Fatalf("Mux ErrUnauthorizedPeer 隔离回归验证失败: %v", err)
	}
}

func runValidClientAfterUnauthRejections(ctx context.Context, ln *unauthInjectingMuxListener) error {
	if err := waitSignalOrCancel(ctx, ln.allRejected); err != nil {
		return err
	}
	cliConn, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		return err
	}
	defer func() { _ = cliConn.Close() }()
	if _, err := muxstream.ExchangeClientHello(cliConn); err != nil {
		return err
	}
	if _, err := muxstream.SendAliveCheck(cliConn, 1); err != nil {
		return err
	}
	if err := muxstream.WritePacket(cliConn, muxstream.CTerminate, muxstream.AppendU32(nil, 2)); err != nil {
		return err
	}
	respType, _, err := muxstream.ReadPacket(cliConn)
	if err != nil {
		return err
	}
	if respType != muxstream.SOK {
		return errors.New("CTerminate 期望返回 SOK")
	}
	return nil
}

// TestMux_TerminateCleanEOFAndFailClosed 验证 Control(-O exit) 对原生 OpenSSH ControlMaster 语义：
//  1. 完成前置 AliveCheck 后发送 MUX_C_TERMINATE，对端在零字节帧边界优雅关闭（io.EOF）视为终止成功；
//  2. 对端发送半帧截断（io.ErrUnexpectedEOF）或显式 MUX_S_PERMISSION_DENIED 时仍严格失败关闭。
func TestMux_TerminateCleanEOFAndFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	for _, tc := range []struct {
		name    string
		mode    string
		wantErr error
	}{
		{name: "clean_eof_after_terminate_ok", mode: "eof"},
		{name: "truncated_reply_fails_closed", mode: "trunc", wantErr: io.ErrUnexpectedEOF},
		{name: "truncated_4byte_header_fails_closed", mode: "trunc4", wantErr: io.ErrUnexpectedEOF},
		{name: "permission_denied_fails_closed", mode: "deny", wantErr: ports.ErrPermissionDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runTerminateCase(t, ctx, tc.mode, tc.wantErr)
		})
	}
}

func runTerminateCase(t *testing.T, ctx context.Context, mode string, wantErr error) {
	t.Helper()
	sockSrc := mustLocalSource(t, filepath.Join(shortMuxTempDir(t), "term-"+mode+".sock"))
	m := mux.NewMuxSocket(mux.Config{})
	req, err := ports.NewMuxControlRequest(ports.MuxActionExit, sockSrc, algebraic.None[ports.ForwardSpec]())
	if err != nil {
		t.Fatalf("NewMuxControlRequest: %v", err)
	}
	ready := make(chan struct{})
	var ctrlErr error
	if err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			return m.WithListener(c, sockSrc, func(ln net.Listener) error {
				close(ready)
				return serveOneTerminatePeer(ln, mode)
			})
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error {
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			_, ctrlErr = m.Control(c, req)
			return nil
		})
	}); err != nil {
		t.Fatalf("RunWait: %v", err)
	}
	if wantErr == nil {
		if ctrlErr != nil {
			t.Fatalf("CTerminate 零字节 EOF 应成功，实际=%v", ctrlErr)
		}
		return
	}
	if !errors.Is(ctrlErr, wantErr) {
		t.Fatalf("mode=%s 期望错误 %v，实际=%v", mode, wantErr, ctrlErr)
	}
}

func serveOneTerminatePeer(ln net.Listener, mode string) error {
	conn, err := ln.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err := muxstream.ReadHello(conn); err != nil {
		return err
	}
	if err := muxstream.WriteHello(conn, false); err != nil {
		return err
	}
	msgType, body, err := muxstream.ReadPacket(conn)
	if err != nil || msgType != muxstream.CAliveCheck {
		return errors.New("期望收到 CAliveCheck")
	}
	rd := muxstream.NewReader(body)
	aliveID, _ := rd.ReadUint32()
	if err := muxstream.WritePacket(conn, muxstream.SAlive, muxstream.AppendU32(muxstream.AppendU32(nil, aliveID), 4242)); err != nil {
		return err
	}
	msgType, body, err = muxstream.ReadPacket(conn)
	if err != nil || msgType != muxstream.CTerminate {
		return errors.New("期望收到 CTerminate")
	}
	rd = muxstream.NewReader(body)
	termID, _ := rd.ReadUint32()
	switch mode { // mode=="eof" 直接返回关闭连接以模拟零字节帧边界 EOF
	case "trunc":
		_, _ = conn.Write([]byte{0x00, 0x00})
	case "trunc4":
		_, _ = conn.Write([]byte{0x00, 0x00, 0x00, 0x08})
	case "deny":
		return muxstream.WritePacket(conn, muxstream.SPermissionDenied, muxstream.AppendStr(muxstream.AppendU32(nil, termID), "refused"))
	}
	return nil
}
