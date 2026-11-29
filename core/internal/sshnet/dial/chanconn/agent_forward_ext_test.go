package chanconn_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubAgentPort struct {
	mu      sync.Mutex
	dialed  []string
	onDial  func(ctx context.Context, spec algebraic.Option[inventory.AgentSpec]) (net.Conn, error)
	dialCnt atomic.Int32
}

func (a *stubAgentPort) ListAgentKeys(context.Context, algebraic.Option[inventory.AgentSpec]) ([]ports.PublicKeyInfo, error) {
	return nil, nil
}

func (a *stubAgentPort) SignWithAgent(context.Context, algebraic.Option[inventory.AgentSpec], inventory.KeyFingerprint, string, []byte) (ports.Signature, error) {
	var zero ports.Signature
	return zero, ports.ErrUnsupported
}

func (a *stubAgentPort) DialAgent(ctx context.Context, spec algebraic.Option[inventory.AgentSpec]) (net.Conn, error) {
	label := "<default>"
	if sp, ok := spec.Get(); ok {
		label = sp.String()
	}
	a.mu.Lock()
	a.dialed = append(a.dialed, label)
	a.mu.Unlock()
	a.dialCnt.Add(1)
	if a.onDial != nil {
		return a.onDial(ctx, spec)
	}
	return nil, ports.ErrUnsupported
}

func (a *stubAgentPort) lastDialed() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.dialed) == 0 {
		return ""
	}
	return a.dialed[len(a.dialed)-1]
}

// rfc4254NewChannel 模拟 RFC 4254 §5.3 对端：reqs 通道仅在客户端调用 ch.Close() 发送 SSH_MSG_CHANNEL_CLOSE 后才关闭。
type rfc4254NewChannel struct {
	chType   string
	ch       *rfc4254Channel
	accepted chan struct{}
	rejected chan ssh.RejectionReason
	rejOnce  sync.Once
}

func newRFC4254NewChannel() *rfc4254NewChannel {
	return &rfc4254NewChannel{
		chType:   chanconn.AgentForwardChannelType,
		ch:       newRFC4254Channel(),
		accepted: make(chan struct{}),
		rejected: make(chan ssh.RejectionReason, 1),
	}
}

func (n *rfc4254NewChannel) ChannelType() string { return n.chType }
func (n *rfc4254NewChannel) ExtraData() []byte   { return nil }
func (n *rfc4254NewChannel) Accept() (ssh.Channel, <-chan *ssh.Request, error) {
	close(n.accepted)
	return n.ch, n.ch.reqs, nil
}
func (n *rfc4254NewChannel) Reject(reason ssh.RejectionReason, _ string) error {
	n.rejOnce.Do(func() { n.rejected <- reason })
	return nil
}

type rfc4254Channel struct {
	r         *io.PipeReader
	w         *io.PipeWriter
	peerR     *io.PipeReader
	peerW     *io.PipeWriter
	reqs      chan *ssh.Request
	closedCh  chan struct{}
	closeOnce sync.Once
}

func newRFC4254Channel() *rfc4254Channel {
	c2pR, c2pW := io.Pipe()
	p2cR, p2cW := io.Pipe()
	return &rfc4254Channel{
		r:        p2cR,
		w:        c2pW,
		peerR:    c2pR,
		peerW:    p2cW,
		reqs:     make(chan *ssh.Request),
		closedCh: make(chan struct{}),
	}
}

func (c *rfc4254Channel) Read(b []byte) (int, error)  { return c.r.Read(b) }
func (c *rfc4254Channel) Write(b []byte) (int, error) { return c.w.Write(b) }
func (c *rfc4254Channel) CloseWrite() error           { return c.w.Close() }
func (c *rfc4254Channel) Close() error {
	c.closeOnce.Do(func() {
		_ = c.r.Close()
		_ = c.w.Close()
		_ = c.peerR.Close()
		_ = c.peerW.Close()
		close(c.reqs)
		close(c.closedCh)
	})
	return nil
}
func (*rfc4254Channel) SendRequest(string, bool, []byte) (bool, error) { return true, nil }
func (*rfc4254Channel) Stderr() io.ReadWriter                          { return bytes.NewBuffer(nil) }

func mustAgentSpec(t *testing.T, raw string) inventory.AgentSpec {
	t.Helper()
	sp, err := inventory.ParseAgentSpec(raw)
	if err != nil {
		t.Fatalf("ParseAgentSpec(%q): %v", raw, err)
	}
	return sp
}

// TestAgentForwardRouter_EpochIsolationKeywordsAndCancel 覆盖 ADR-019 Q2 裁决与 P0-3/P1-2 回归：
//   - 取消/nil ctx 绝不插入 epoch；
//   - "none" 大小写不敏感失败关闭返回 ErrInvalidArgument；
//   - "default" / "SSH_AUTH_SOCK" / "$SSH_AUTH_SOCK" 统一继承跳板默认（并遵守 IdentityAgent=none）；
//   - 并发不同有效目标失败关闭返回 ErrPermissionDenied 且不篡改现有路由；
//   - 全部 epoch 撤销后串行切换不同套接字成功复用。
func TestAgentForwardRouter_EpochIsolationKeywordsAndCancel(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Close() }()

	ag := &stubAgentPort{
		onDial: func(_ context.Context, _ algebraic.Option[inventory.AgentSpec]) (net.Conn, error) {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}
	router := chanconn.NewAgentForwardRouter(chanconn.AgentForwardRouterConfig{
		LifeNursery: n,
		Agent:       ag,
	})
	incoming := make(chan ssh.NewChannel, 8)
	if err := router.StartDrain(incoming); err != nil {
		t.Fatalf("StartDrain: %v", err)
	}
	defer close(incoming)

	// 1. nil / 已取消上下文提前拒绝，且绝不残留活跃 epoch。
	var nilCtx context.Context
	if _, _, err := router.ActivateSession(nilCtx, mustAgentSpec(t, "default")); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx 期望 ErrNilContext，实际 %v", err)
	}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := router.ActivateSession(canceledCtx, mustAgentSpec(t, "default")); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx 期望 context.Canceled，实际 %v", err)
	}
	assertIncomingAgentRejected(t, incoming)

	// 2. "none"（大小写不敏感）失败关闭返回 ErrInvalidArgument，绝不拨号字面 "./none"。
	assertNoneKeywordsRejected(t, ctx, router)

	// 3. "default" 与 "$SSH_AUTH_SOCK" 统一映射为默认目标，允许并发共享；冲突路径遭 ErrPermissionDenied 拒绝。
	rev1, ok1, err := router.ActivateSession(ctx, mustAgentSpec(t, "default"))
	if err != nil || !ok1 || rev1 == nil {
		t.Fatalf("ActivateSession(default) 失败: ok=%v err=%v", ok1, err)
	}
	rev2, ok2, err := router.ActivateSession(ctx, mustAgentSpec(t, "$SSH_AUTH_SOCK"))
	if err != nil || !ok2 || rev2 == nil {
		t.Fatalf("ActivateSession($SSH_AUTH_SOCK) 应与 default 共享同一有效目标: ok=%v err=%v", ok2, err)
	}
	if _, _, err := router.ActivateSession(ctx, mustAgentSpec(t, "/tmp/other.sock")); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("并发冲突路径须返回 ErrPermissionDenied，实际 %v", err)
	}
	assertIncomingAgentRoute(t, incoming, ag, "<default>")

	// 4. 全部活跃 epoch 撤销后，清空绑定目标，串行切换到 /tmp/other.sock 正常放行。
	rev1()
	rev2()
	rev3, ok3, err := router.ActivateSession(ctx, mustAgentSpec(t, "/tmp/other.sock"))
	if err != nil || !ok3 || rev3 == nil {
		t.Fatalf("串行切换自定义套接字失败: ok=%v err=%v", ok3, err)
	}
	defer rev3()
	assertIncomingAgentRoute(t, incoming, ag, "/tmp/other.sock")

	// 5. IdentityAgent=none 时 "$SSH_AUTH_SOCK" / "SSH_AUTH_SOCK" / "default" 均非致命跳过（不绕过 IdentityAgent=none）。
	assertIdentityNoneSkipsDefaultKeywords(t, ctx, n, ag)
}

func assertIncomingAgentRejected(t *testing.T, incoming chan<- ssh.NewChannel) {
	t.Helper()
	nc := newRFC4254NewChannel()
	incoming <- nc
	if reason := <-nc.rejected; reason != ssh.Prohibited {
		t.Fatalf("取消后绝不应存在活跃 epoch，实际拒绝原因 %v", reason)
	}
}

func assertNoneKeywordsRejected(t *testing.T, ctx context.Context, router *chanconn.AgentForwardRouter) {
	t.Helper()
	for _, bad := range []string{"none", "NONE", "None"} {
		if _, _, err := router.ActivateSession(ctx, mustAgentSpec(t, bad)); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("ForwardAgent=%q 期望 ErrInvalidArgument，实际 %v", bad, err)
		}
	}
}

func assertIncomingAgentRoute(t *testing.T, incoming chan<- ssh.NewChannel, ag *stubAgentPort, want string) {
	t.Helper()
	nc := newRFC4254NewChannel()
	incoming <- nc
	<-nc.accepted
	_ = nc.ch.peerW.Close()
	<-nc.ch.closedCh
	if got := ag.lastDialed(); got != want {
		t.Fatalf("入站代理路由不符: got=%q want=%q", got, want)
	}
}

func assertIdentityNoneSkipsDefaultKeywords(t *testing.T, ctx context.Context, n *conc.Nursery, ag ports.SSHAgentPort) {
	t.Helper()
	noneRouter := chanconn.NewAgentForwardRouter(chanconn.AgentForwardRouterConfig{
		LifeNursery:  n,
		Agent:        ag,
		IdentityNone: true,
	})
	for _, kw := range []string{"default", "SSH_AUTH_SOCK", "$SSH_AUTH_SOCK"} {
		rev, ok, aErr := noneRouter.ActivateSession(ctx, mustAgentSpec(t, kw))
		if aErr != nil || ok || rev != nil {
			t.Fatalf("IdentityAgent=none 下 %q 应非致命跳过: rev=%v ok=%v err=%v", kw, rev != nil, ok, aErr)
		}
	}
}

type halfClosePipeConn struct {
	r    *io.PipeReader
	w    *io.PipeWriter
	once sync.Once
}

func newHalfClosePipePair() (*halfClosePipeConn, *halfClosePipeConn) {
	a2bR, a2bW := io.Pipe()
	b2aR, b2aW := io.Pipe()
	return &halfClosePipeConn{r: b2aR, w: a2bW}, &halfClosePipeConn{r: a2bR, w: b2aW}
}

func (c *halfClosePipeConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *halfClosePipeConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *halfClosePipeConn) CloseWrite() error           { return c.w.Close() }
func (c *halfClosePipeConn) Close() error {
	c.once.Do(func() {
		_ = c.r.Close()
		_ = c.w.Close()
	})
	return nil
}
func (*halfClosePipeConn) LocalAddr() net.Addr              { return chanconn.NewAddr("unix", "local") }
func (*halfClosePipeConn) RemoteAddr() net.Addr             { return chanconn.NewAddr("unix", "remote") }
func (*halfClosePipeConn) SetDeadline(time.Time) error      { return nil }
func (*halfClosePipeConn) SetReadDeadline(time.Time) error  { return nil }
func (*halfClosePipeConn) SetWriteDeadline(time.Time) error { return nil }

// TestAgentForwardRouter_RFC4254PeerWaitsForClientChannelClose 覆盖评审 #52 [P1-4]：
// 模拟严格遵循 RFC 4254 §5.3 的对端（仅在客户端调用 ch.Close 发送 SSH_MSG_CHANNEL_CLOSE 后才关闭 reqs），
// 连续完成 35 次（大于 32 并发槽位上限）全双工代理桥接，证明零循环等待死锁、零槽位泄漏、零协程泄漏。
func TestAgentForwardRouter_RFC4254PeerWaitsForClientChannelClose(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Close() }()

	ag := &stubAgentPort{
		onDial: func(_ context.Context, _ algebraic.Option[inventory.AgentSpec]) (net.Conn, error) {
			c1, c2 := newHalfClosePipePair()
			_ = n.Go(func(context.Context) error {
				defer func() { _ = c2.Close() }()
				_, _ = io.Copy(c2, c2)
				return nil
			})
			return c1, nil
		},
	}
	router := chanconn.NewAgentForwardRouter(chanconn.AgentForwardRouterConfig{
		LifeNursery: n,
		Agent:       ag,
	})
	incoming := make(chan ssh.NewChannel, 4)
	if err := router.StartDrain(incoming); err != nil {
		t.Fatalf("StartDrain: %v", err)
	}
	defer close(incoming)

	rev, ok, err := router.ActivateSession(ctx, mustAgentSpec(t, "default"))
	if err != nil || !ok {
		t.Fatalf("ActivateSession: ok=%v err=%v", ok, err)
	}
	defer rev()

	// 连续跑 35 轮（超过 32 槽位上限），若 bridgeAgentChannel 发生循环等待，将在首轮超时或在 32 轮后耗尽槽位。
	for round := range 35 {
		runRFC4254EchoRound(t, n, incoming, round)
	}
}

func runRFC4254EchoRound(t *testing.T, n *conc.Nursery, incoming chan<- ssh.NewChannel, round int) {
	t.Helper()
	nc := newRFC4254NewChannel()
	incoming <- nc
	select {
	case <-nc.accepted:
	case reason := <-nc.rejected:
		t.Fatalf("第 %d 轮被错误拒绝（槽位泄漏）: reason=%v", round, reason)
	case <-time.After(3 * time.Second):
		t.Fatalf("第 %d 轮等待 Accept 超时", round)
	}
	payload := []byte("agent-rfc4254-ping")
	readDone := make(chan []byte, 1)
	_ = n.Go(func(context.Context) error {
		got, _ := io.ReadAll(nc.ch.peerR)
		readDone <- got
		return nil
	})
	if _, err := nc.ch.peerW.Write(payload); err != nil {
		t.Fatalf("round %d peerW.Write: %v", round, err)
	}
	_ = nc.ch.peerW.Close()
	select {
	case got := <-readDone:
		if !bytes.Equal(got, payload) {
			t.Fatalf("round %d 回显不符: got=%q want=%q", round, got, payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("round %d 等待回显超时", round)
	}
	select {
	case <-nc.ch.closedCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("round %d 客户端未调用 ch.Close()（疑似 bridgeAgentChannel 在 reqs 上发生循环等待死锁）", round)
	}
}
