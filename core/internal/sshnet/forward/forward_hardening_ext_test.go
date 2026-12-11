package forward_test

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/internal/sshnet/forward"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

type watchableTunnelTransport struct {
	*memTunnelTransport
	waitDone  chan struct{}
	alive     atomic.Bool
	closeOnce sync.Once
	remoteTUN io.ReadWriteCloser
}

func newWatchableTransport() *watchableTunnelTransport {
	w := &watchableTunnelTransport{
		memTunnelTransport: newMemTunnelTransport(),
		waitDone:           make(chan struct{}),
	}
	w.alive.Store(true)
	return w
}

func (w *watchableTunnelTransport) WaitDone() <-chan struct{} { return w.waitDone }
func (w *watchableTunnelTransport) IsAlive() bool             { return w.alive.Load() }

func (w *watchableTunnelTransport) disconnect() {
	w.closeOnce.Do(func() {
		w.alive.Store(false)
		close(w.waitDone)
	})
}

func (w *watchableTunnelTransport) OpenTUN(_ context.Context, _ ports.TUNSpec) (io.ReadWriteCloser, error) {
	return w.remoteTUN, nil
}

type blockingTUNDev struct {
	closed chan struct{}
	once   sync.Once
}

func newBlockingTUNDev() *blockingTUNDev { return &blockingTUNDev{closed: make(chan struct{})} }

func (d *blockingTUNDev) Read([]byte) (int, error) {
	<-d.closed
	return 0, io.EOF
}

func (d *blockingTUNDev) Write(p []byte) (int, error) {
	select {
	case <-d.closed:
		return 0, io.ErrClosedPipe
	default:
		return len(p), nil
	}
}

func (d *blockingTUNDev) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

type stubBlockingTUNPort struct{ dev *blockingTUNDev }

func (p stubBlockingTUNPort) OpenLocalTUN(_ context.Context, _ ports.TUNSpec) (io.ReadWriteCloser, string, error) {
	return p.dev, "tun-test0", nil
}

func TestForwarder_StartupCtxDecoupledUpstreamAutoCloseAndNoZombieTUN(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	tr := newWatchableTransport()
	fwd := forward.NewForwarder(forward.Config{})
	defOpts := ports.DefaultForwardBindOptions()
	startCtx, cancelStart := context.WithTimeout(ctx, 5*time.Second)
	lSpec, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:0", "10.0.0.2:80")
	h, err := fwd.StartForward(startCtx, tr, lSpec, defOpts)
	if err != nil {
		cancelStart()
		t.Fatalf("StartForward(-L): %v", err)
	}
	cancelStart()
	if !h.IsValid() {
		_ = h.Close()
		t.Fatal("启动 ctx 取消后长生命周期 ForwardHandle 不应被误杀")
	}
	if err := roundTripTCPForward(ctx, h.BoundAddr(), "survive-cancel"); err != nil {
		_ = h.Close()
		t.Fatalf("启动 ctx 取消后数据面仍须正常工作: %v", err)
	}

	tr.disconnect()
	select {
	case <-h.Done():
	case <-time.After(500 * time.Millisecond):
		_ = h.Close()
		t.Fatal("上游断开后空闲 ForwardHandle 未在 500ms 内自动关闭")
	}
	if h.IsValid() {
		t.Fatal("上游断开后 Handle.IsValid() 必须为 false")
	}
	if err := h.Close(); err != nil {
		t.Fatalf("重复 Close: %v", err)
	}

	if _, err := fwd.StartForward(ctx, tr, lSpec, defOpts); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("已断开 transport StartForward = %v, 期望 ErrClosed", err)
	}

	verifyNoZombieTUNBridge(t, ctx)
}

func verifyNoZombieTUNBridge(t *testing.T, ctx context.Context) {
	t.Helper()
	localDev := newBlockingTUNDev()
	remoteR, remoteW := io.Pipe()
	tr := newWatchableTransport()
	tr.remoteTUN = &pipeRWC{r: remoteR, w: remoteW}
	fwd := forward.NewForwarder(forward.Config{TUNDevice: stubBlockingTUNPort{dev: localDev}})

	tunSpec, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, 0)
	fwdSpec, _ := ports.NewForwardTUNSpec(tunSpec)
	h, err := fwd.StartForward(ctx, tr, fwdSpec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(TUN): %v", err)
	}
	_ = remoteW.Close()
	select {
	case <-h.Done():
	case <-time.After(500 * time.Millisecond):
		_ = h.Close()
		t.Fatal("remoteTUN EOF 后 TUN 桥接僵死，未关闭 localDev")
	}
	_ = h.Close()
}

type pipeRWC struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipeRWC) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeRWC) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeRWC) Close() error                { _ = p.r.Close(); return p.w.Close() }

type unauthFirstListener struct {
	*pushListener
	mu          sync.Mutex
	rejectErrs  []error
	allRejected chan struct{}
	rejOnce     sync.Once
}

func (l *unauthFirstListener) Accept() (net.Conn, error) {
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
	return l.pushListener.Accept()
}

type unauthTransport struct {
	*memTunnelTransport
	ln *unauthFirstListener
}

func (u *unauthTransport) ListenTCP(_ context.Context, _ string) (net.Listener, error) {
	return u.ln, nil
}

func TestForwarder_UnauthorizedPeerIsolatedWithoutKillingListener(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pushLn := newPushListener("tcp", ":19100")
	wrappedLn := &unauthFirstListener{
		pushListener: pushLn,
		rejectErrs: []error{
			osfs.ErrUnauthorizedPeer,
			errors.Join(osfs.ErrUnauthorizedPeer, errors.New("peer uid mismatch")),
		},
		allRejected: make(chan struct{}),
	}
	baseTr := newMemTunnelTransport()
	baseTr.remoteLn = pushLn
	tr := &unauthTransport{memTunnelTransport: baseTr, ln: wrappedLn}
	fwd := forward.NewForwarder(forward.Config{
		LocalDialer: func(_ context.Context, network, addr string) (net.Conn, error) {
			return newEchoPipeConn(network+":"+addr, "LOCAL:"+addr+"|"), nil
		},
	})
	spec, err := ports.NewForwardSpec(ports.ForwardRemote, ":19100", "127.0.0.1:8080")
	if err != nil {
		t.Fatalf("NewForwardSpec: %v", err)
	}
	h, err := fwd.StartForward(ctx, tr, spec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward: %v", err)
	}
	defer func() { _ = h.Close() }()

	select {
	case <-wrappedLn.allRejected:
	case <-time.After(2 * time.Second):
		t.Fatal("等待 Accept 消费 ErrUnauthorizedPeer 超时")
	}
	if !h.IsValid() || h.Err() != nil {
		t.Fatalf("单连接 ErrUnauthorizedPeer 绝不可终止监听器: valid=%v err=%v", h.IsValid(), h.Err())
	}
	if err := exerciseRemoteReverse(baseTr); err != nil {
		t.Fatalf("经历 ErrUnauthorizedPeer 后后续合法连接中继失败: %v", err)
	}
}
