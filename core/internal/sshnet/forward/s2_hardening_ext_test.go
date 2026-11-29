package forward_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/forward"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

type activeConnCounter interface {
	ActiveConns() uint32
}

// midFrameBlockingRemoteTUN 先交付半包字节，再在第二次 Read 通知 midFrameBlocked 并阻塞直至 Close()，
// 用于确定性复现并验证 Neon P2-6 正常关停不误报 ErrCorruptData / RX desync 诊断。
type midFrameBlockingRemoteTUN struct {
	mu              sync.Mutex
	partial         []byte
	sentPartial     bool
	midFrameBlocked chan struct{}
	closed          chan struct{}
	once            sync.Once
}

func newMidFrameBlockingRemoteTUN(partial []byte) *midFrameBlockingRemoteTUN {
	return &midFrameBlockingRemoteTUN{
		partial:         append([]byte(nil), partial...),
		midFrameBlocked: make(chan struct{}, 1),
		closed:          make(chan struct{}),
	}
}

func (r *midFrameBlockingRemoteTUN) Read(p []byte) (int, error) {
	r.mu.Lock()
	if !r.sentPartial && len(r.partial) > 0 {
		n := copy(p, r.partial)
		r.partial = r.partial[n:]
		if len(r.partial) == 0 {
			r.sentPartial = true
		}
		r.mu.Unlock()
		return n, nil
	}
	r.mu.Unlock()
	select {
	case r.midFrameBlocked <- struct{}{}:
	default:
	}
	<-r.closed
	return 0, io.EOF
}

func (r *midFrameBlockingRemoteTUN) Write(p []byte) (int, error) {
	select {
	case <-r.closed:
		return 0, io.ErrClosedPipe
	default:
		return len(p), nil
	}
}

func (r *midFrameBlockingRemoteTUN) Close() error {
	r.once.Do(func() { close(r.closed) })
	return nil
}

// TestForwarder_TUNCleanShutdownMidFrameNoFalseDesync 回归验证 Neon P2-6：
// 当远端 RX 协程阻塞在半帧读取中时，无论是 Handle.Close()、上游 WaitDone 断开还是本机 TUN 设备正常 EOF，
// 均必先取消内部上下文再关闭设备，绝不记录虚假 ports.ErrCorruptData 或发射 RX frame desync 诊断。
func TestForwarder_TUNCleanShutdownMidFrameNoFalseDesync(t *testing.T) {
	defer goleak.VerifyNone(t)
	partial := wrapOpenSSHTUNFrame(testOpenSSHAFInet, makeTestIPv4(5, []byte("mid-frame-close")))[:14]

	modes := []struct {
		name    string
		trigger func(h ports.ForwardHandle, tr *watchableTunnelTransport, localDev *packetQueueDev)
	}{
		{"HandleClose", func(h ports.ForwardHandle, _ *watchableTunnelTransport, _ *packetQueueDev) {
			_ = h.Close()
		}},
		{"UpstreamDisconnect", func(_ ports.ForwardHandle, tr *watchableTunnelTransport, _ *packetQueueDev) {
			tr.disconnect()
		}},
		{"LocalDevCleanEOF", func(_ ports.ForwardHandle, _ *watchableTunnelTransport, localDev *packetQueueDev) {
			_ = localDev.Close()
		}},
	}
	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			verifyTUNCleanShutdownMode(t, tc.name, partial, tc.trigger)
		})
	}
}

func verifyTUNCleanShutdownMode(
	t *testing.T,
	name string,
	partial []byte,
	trigger func(h ports.ForwardHandle, tr *watchableTunnelTransport, localDev *packetQueueDev),
) {
	t.Helper()
	diag := sim.NewSimDiagnosticSink()
	localDev := newPacketQueueDev(4)
	remote := newMidFrameBlockingRemoteTUN(partial)
	tr := newWatchableTransport()
	tr.remoteTUN = remote
	fwd := forward.NewForwarder(forward.Config{
		TUNDevice:      &stubQueueTUNPort{dev: localDev, iface: "tun-clean-close"},
		DiagnosticSink: diag,
	})
	tunSpec, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, 0)
	fwdSpec, _ := ports.NewForwardTUNSpec(tunSpec)
	h, err := fwd.StartForward(context.Background(), tr, fwdSpec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(TUN): %v", err)
	}
	select {
	case <-remote.midFrameBlocked:
	case <-time.After(2 * time.Second):
		_ = h.Close()
		t.Fatalf("%s: 等待 RX 进入帧中阻塞超时", name)
	}

	trigger(h, tr, localDev)
	select {
	case <-h.Done():
	case <-time.After(2 * time.Second):
		_ = h.Close()
		t.Fatalf("%s: 等待 Handle.Done 超时", name)
	}
	_ = h.Close()
	if h.Err() != nil {
		t.Fatalf("%s: 正常关停绝不可记录虚假错误，实际 %v", name, h.Err())
	}
	for _, rec := range diag.Records() {
		if strings.Contains(rec.Message(), "desync") {
			t.Fatalf("%s: 正常关停绝不可发射 RX desync 诊断，实际收到 %q", name, rec.Message())
		}
	}
}

func waitForActiveConns(t *testing.T, cnt activeConnCounter, want uint32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cnt.ActiveConns() == want {
			return
		}
		runtime.Gosched()
	}
	t.Fatalf("等待 ActiveConns()=%d 超时，实际=%d", want, cnt.ActiveConns())
}

// TestHandle_ActiveConnsTracking 验证 Neon P2-9：*forward.Handle 对全部转发形态
// （本地 TCP、本地 Unix、远端 TCP、动态 TCP、动态 Unix、反向动态 SOCKS5 及 TUN=1）准确原子追踪活跃连接数。
func TestHandle_ActiveConnsTracking(t *testing.T) {
	defer goleak.VerifyNone(t)
	var nilHandle *forward.Handle
	var zeroHandle forward.Handle
	if nilHandle.ActiveConns() != 0 || zeroHandle.ActiveConns() != 0 {
		t.Fatal("nil 或零值 *forward.Handle 的 ActiveConns() 必须为 0")
	}

	ctx := context.Background()
	verifyLocalAndDynamicTCPActiveConns(t, ctx)
	verifyUnixActiveConns(t, ctx)
	verifyRemoteAndReverseDynamicActiveConns(t, ctx)
	verifyTUNActiveConns(t, ctx)
}

func verifyLocalAndDynamicTCPActiveConns(t *testing.T, ctx context.Context) {
	t.Helper()
	tr := newMemTunnelTransport()
	fwd := forward.NewForwarder(forward.Config{})

	// 1. Local TCP (-L)
	lSpec, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:0", "10.0.0.1:80")
	lh, err := fwd.StartForward(ctx, tr, lSpec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(-L TCP): %v", err)
	}
	lCnt := lh.(activeConnCounter)
	if lCnt.ActiveConns() != 0 {
		t.Fatalf("-L TCP 初始 ActiveConns 期望 0，实际 %d", lCnt.ActiveConns())
	}
	var dialer net.Dialer
	c1, err := dialer.DialContext(ctx, "tcp", lh.BoundAddr())
	if err != nil {
		_ = lh.Close()
		t.Fatalf("Dial -L TCP: %v", err)
	}
	waitForActiveConns(t, lCnt, 1)
	_ = c1.Close()
	waitForActiveConns(t, lCnt, 0)
	_ = lh.Close()

	// 2. Dynamic TCP (-D)
	dSpec, _ := ports.NewForwardSpec(ports.ForwardDynamic, "127.0.0.1:0", "")
	dh, err := fwd.StartForward(ctx, tr, dSpec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(-D TCP): %v", err)
	}
	dCnt := dh.(activeConnCounter)
	dc, err := dialer.DialContext(ctx, "tcp", dh.BoundAddr())
	if err != nil {
		_ = dh.Close()
		t.Fatalf("Dial -D TCP: %v", err)
	}
	waitForActiveConns(t, dCnt, 1)
	_ = dc.Close()
	waitForActiveConns(t, dCnt, 0)
	_ = dh.Close()
}

func verifyUnixActiveConns(t *testing.T, ctx context.Context) {
	t.Helper()
	tr := newMemTunnelTransport()
	fwd := forward.NewForwarder(forward.Config{})
	sockDir := shortTempSocketDir(t)

	// 1. Local Unix (-L unix -> remote TCP)
	lSock := filepath.Join(sockDir, "act-l.sock")
	lSpec, _ := ports.NewTypedForwardSpec(ports.ForwardLocal, ports.ForwardEndpointUnix, lSock, ports.ForwardEndpointTCP, "10.0.0.2:80")
	lh, err := fwd.StartForward(ctx, tr, lSpec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(-L Unix): %v", err)
	}
	lCnt := lh.(activeConnCounter)
	cpL, _ := osfs.ValidateControlSocketPath(lh.BoundAddr())
	ucL, _, err := osfs.DialUnixVerified(ctx, cpL)
	if err != nil {
		_ = lh.Close()
		t.Fatalf("Dial -L Unix: %v", err)
	}
	waitForActiveConns(t, lCnt, 1)
	_ = ucL.Close()
	waitForActiveConns(t, lCnt, 0)
	_ = lh.Close()

	// 2. Dynamic Unix (-D unix)
	dSock := filepath.Join(sockDir, "act-d.sock")
	dSpec, _ := ports.NewTypedForwardSpec(ports.ForwardDynamic, ports.ForwardEndpointUnix, dSock, ports.ForwardEndpointInvalid, "")
	dh, err := fwd.StartForward(ctx, tr, dSpec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(-D Unix): %v", err)
	}
	dCnt := dh.(activeConnCounter)
	cpD, _ := osfs.ValidateControlSocketPath(dh.BoundAddr())
	ucD, _, err := osfs.DialUnixVerified(ctx, cpD)
	if err != nil {
		_ = dh.Close()
		t.Fatalf("Dial -D Unix: %v", err)
	}
	waitForActiveConns(t, dCnt, 1)
	_ = ucD.Close()
	waitForActiveConns(t, dCnt, 0)
	_ = dh.Close()
}

func verifyRemoteAndReverseDynamicActiveConns(t *testing.T, ctx context.Context) {
	t.Helper()
	// 1. Remote TCP (-R fixed)
	trR := newMemTunnelTransport()
	fwdR := forward.NewForwarder(forward.Config{
		LocalDialer: func(_ context.Context, _, addr string) (net.Conn, error) {
			return newEchoPipeConn("local:"+addr, "OK|"), nil
		},
	})
	rSpec, _ := ports.NewForwardSpec(ports.ForwardRemote, "127.0.0.1:0", "127.0.0.1:8080")
	rh, err := fwdR.StartForward(ctx, trR, rSpec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(-R TCP): %v", err)
	}
	rCnt := rh.(activeConnCounter)
	cliR, srvR := net.Pipe()
	trR.remoteLn.push(srvR)
	waitForActiveConns(t, rCnt, 1)
	_ = cliR.Close()
	waitForActiveConns(t, rCnt, 0)
	_ = rh.Close()

	// 2. Reverse Dynamic SOCKS5 (-R without target)
	trRD := newMemTunnelTransport()
	fwdRD := forward.NewForwarder(forward.Config{
		LocalResolver: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
		},
		LocalDialer: func(_ context.Context, _, addr string) (net.Conn, error) {
			return newEchoPipeConn("rev:"+addr, "OK|"), nil
		},
	})
	rdSpec, _ := ports.NewForwardSpec(ports.ForwardRemote, "127.0.0.1:0", "")
	rdh, err := fwdRD.StartForward(ctx, trRD, rdSpec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(-R reverse dynamic): %v", err)
	}
	rdCnt := rdh.(activeConnCounter)
	cRD := openReverseSOCKS5Session(t, trRD.remoteLn, "svc.example", 443)
	waitForActiveConns(t, rdCnt, 1)
	_ = cRD.Close()
	waitForActiveConns(t, rdCnt, 0)
	_ = rdh.Close()
}

func verifyTUNActiveConns(t *testing.T, ctx context.Context) {
	t.Helper()
	localDev := newPacketQueueDev(4)
	remote := newChunkedRemoteStream(0)
	tr := newWatchableTransport()
	tr.remoteTUN = remote
	fwd := forward.NewForwarder(forward.Config{
		TUNDevice: &stubQueueTUNPort{dev: localDev, iface: "tun-active"},
	})
	tunSpec, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, 0)
	fwdSpec, _ := ports.NewForwardTUNSpec(tunSpec)
	h, err := fwd.StartForward(ctx, tr, fwdSpec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(TUN): %v", err)
	}
	cnt := h.(activeConnCounter)
	if cnt.ActiveConns() != 1 {
		_ = h.Close()
		t.Fatalf("活跃 TUN Handle ActiveConns() 期望 1，实际 %d", cnt.ActiveConns())
	}
	_ = h.Close()
	if cnt.ActiveConns() != 0 {
		t.Fatalf("关闭后 TUN Handle ActiveConns() 期望 0，实际 %d", cnt.ActiveConns())
	}
}

type deadlineObservingConn struct {
	net.Conn
	mu          sync.Mutex
	curDeadline time.Time
	curWriteDL  time.Time
}

func (c *deadlineObservingConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.curDeadline = t
	c.curWriteDL = t
	c.mu.Unlock()
	return c.Conn.SetDeadline(t)
}

func (c *deadlineObservingConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.curWriteDL = t
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func (c *deadlineObservingConn) isDeadlineCleared() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.curDeadline.IsZero() && c.curWriteDL.IsZero()
}

type slowDialTunnelTransport struct {
	*memTunnelTransport
	dialDelay time.Duration
}

func (s *slowDialTunnelTransport) DialTCP(ctx context.Context, target netaddr.HostPort) (net.Conn, error) {
	select {
	case <-time.After(s.dialDelay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return s.memTunnelTransport.DialTCP(ctx, target)
}

// TestForwarder_SOCKS5DeadlineLifecycleAndErrorWatchdog 验证 Carbon P2-2 与 Neon NIT-12：
//  1. 读完 SOCKS5 请求后立即清零旧握手截止时间，使「握手耗时 + 拨号耗时 > SOCKSHandshakeTimeout（且各自 < 超时）」
//     时仍能通过独立新鲜写截止时间成功回写应答并中继（覆盖 -D 与 -R）；
//  2. 目标拨号失败回写错误应答时受取消看门狗监管，客户端停滞不读时 Handle.Close 仍可在 O(1) 时间解阻。
func TestForwarder_SOCKS5DeadlineLifecycleAndErrorWatchdog(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	t.Run("DynamicSOCKS5_ClearBeforeDial", func(t *testing.T) { verifyDynamicSOCKS5ClearBeforeDial(t, ctx) })
	t.Run("ReverseSOCKS5_ClearBeforeDial", func(t *testing.T) { verifyReverseSOCKS5ClearBeforeDial(t, ctx) })
	t.Run("ReverseSOCKS5_ErrorReplyAbortsOnClose", func(t *testing.T) { verifyReverseSOCKS5ErrorReplyAbortsOnClose(t, ctx) })
}

func verifyDynamicSOCKS5ClearBeforeDial(t *testing.T, ctx context.Context) {
	tr := &slowDialTunnelTransport{memTunnelTransport: newMemTunnelTransport(), dialDelay: 80 * time.Millisecond}
	fwd := forward.NewForwarder(forward.Config{SOCKSHandshakeTimeout: 130 * time.Millisecond})
	spec, _ := ports.NewForwardSpec(ports.ForwardDynamic, "127.0.0.1:0", "")
	h, err := fwd.StartForward(ctx, tr, spec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(-D): %v", err)
	}
	defer func() { _ = h.Close() }()

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", h.BoundAddr())
	if err != nil {
		t.Fatalf("Dial -D: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	var mRep [2]byte
	if _, err := io.ReadFull(conn, mRep[:]); err != nil || mRep != [2]byte{0x05, 0x00} {
		t.Fatalf("method handshake failed: %x %v", mRep, err)
	}
	// 握手阶段消耗 75ms (< 130ms)，加上 DialTCP 80ms (< 130ms) 共 155ms > 130ms。
	<-time.After(75 * time.Millisecond)
	_, _ = conn.Write(buildSOCKS5DomainReq("slow-dial.invalid", 443))
	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("-D 慢速拨号后应答写入不应触发旧握手截止时间假超时: rep=%x err=%v", rep, err)
	}
	if err := verifyPipeEcho(conn, "after-slow-dial", "TCP:slow-dial.invalid:443|after-slow-dial"); err != nil {
		t.Fatalf("-D 中继验证失败: %v", err)
	}
}

func verifyReverseSOCKS5ClearBeforeDial(t *testing.T, ctx context.Context) {
	tr := newMemTunnelTransport()
	var obsConn *deadlineObservingConn
	var dialSawCleared atomic.Bool
	fwd := forward.NewForwarder(forward.Config{
		SOCKSHandshakeTimeout: 130 * time.Millisecond,
		LocalResolver: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.88")}, nil
		},
		LocalDialer: func(dCtx context.Context, network, addr string) (net.Conn, error) {
			dialSawCleared.Store(obsConn != nil && obsConn.isDeadlineCleared())
			select {
			case <-time.After(80 * time.Millisecond):
			case <-dCtx.Done():
				return nil, dCtx.Err()
			}
			return newEchoPipeConn(network+":"+addr, "REV-OK|"), nil
		},
	})
	spec, _ := ports.NewForwardSpec(ports.ForwardRemote, "127.0.0.1:0", "")
	h, err := fwd.StartForward(ctx, tr, spec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(-R): %v", err)
	}
	defer func() { _ = h.Close() }()

	cli, srv := net.Pipe()
	obsConn = &deadlineObservingConn{Conn: srv}
	tr.remoteLn.push(obsConn)
	defer func() { _ = cli.Close() }()
	_ = cli.SetDeadline(time.Now().Add(3 * time.Second))

	_, _ = cli.Write([]byte{0x05, 0x01, 0x00})
	var mRep [2]byte
	if _, err := io.ReadFull(cli, mRep[:]); err != nil || mRep != [2]byte{0x05, 0x00} {
		t.Fatalf("method handshake failed: %x %v", mRep, err)
	}
	<-time.After(75 * time.Millisecond)
	_, _ = cli.Write(buildSOCKS5DomainReq("slow-rev.example", 8443))
	var rep [10]byte
	if _, err := io.ReadFull(cli, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("-R 慢速拨号后应答写入不应触发旧握手截止时间假超时: rep=%x err=%v", rep, err)
	}
	if !dialSawCleared.Load() {
		t.Fatal("拨号目标前必须已清零客户端握手截止时间")
	}
	if err := verifyPipeEcho(cli, "rev-after-slow", "REV-OK|rev-after-slow"); err != nil {
		t.Fatalf("-R 中继验证失败: %v", err)
	}
	if !obsConn.isDeadlineCleared() {
		t.Fatal("回写 SOCKS5 应答后进入中继前必须已清零写截止时间")
	}
}

func verifyReverseSOCKS5ErrorReplyAbortsOnClose(t *testing.T, ctx context.Context) {
	tr := newMemTunnelTransport()
	dialReturned := make(chan struct{}, 1)
	fwd := forward.NewForwarder(forward.Config{
		SOCKSHandshakeTimeout: 10 * time.Second,
		LocalResolver: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.77")}, nil
		},
		LocalDialer: func(_ context.Context, _, _ string) (net.Conn, error) {
			dialReturned <- struct{}{}
			return nil, errors.New("refused")
		},
	})
	spec, _ := ports.NewForwardSpec(ports.ForwardRemote, "127.0.0.1:0", "")
	h, err := fwd.StartForward(ctx, tr, spec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(-R): %v", err)
	}

	cli, srv := net.Pipe()
	tr.remoteLn.push(srv)
	defer func() { _ = cli.Close() }()
	_ = cli.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = cli.Write([]byte{0x05, 0x01, 0x00})
	var mRep [2]byte
	if _, err := io.ReadFull(cli, mRep[:]); err != nil {
		t.Fatalf("method handshake: %v", err)
	}
	// 发送 CONNECT 后故意不读 10B 错误应答，使无缓冲 net.Pipe 的错误应答写阻塞。
	_, _ = cli.Write(buildSOCKS5DomainReq("stall-err.example", 80))
	<-dialReturned

	start := time.Now()
	_ = h.Close()
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("客户端停滞不读错误应答时 Handle.Close 须 O(1) 解阻，实际耗时 %v", elapsed)
	}
}
