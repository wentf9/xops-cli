package agent_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/agent"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"go.uber.org/goleak"
)

type detClock struct {
	mu       sync.Mutex
	now      time.Time
	timers   []*detTimer
	resets   int
	signalCh chan struct{}
}

func newDetClock(start time.Time) *detClock {
	return &detClock{now: start, signalCh: make(chan struct{}, 1)}
}

func (c *detClock) notifyLocked() {
	select {
	case c.signalCh <- struct{}{}:
	default:
	}
}

func (c *detClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *detClock) Since(t time.Time) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now.Sub(t)
}

func (c *detClock) NewTimer(d time.Duration) ports.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &detTimer{
		clk:      c,
		ch:       make(chan time.Time, 1),
		deadline: c.now.Add(d),
		active:   true,
	}
	if d <= 0 {
		t.active = false
		t.ch <- c.now
	}
	c.timers = append(c.timers, t)
	c.notifyLocked()
	return t
}

func (c *detClock) Sleep(ctx context.Context, d time.Duration) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	t := c.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C():
		return nil
	}
}

func (c *detClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now
	for _, t := range c.timers {
		if t.active && !now.Before(t.deadline) {
			t.active = false
			select {
			case t.ch <- now:
			default:
			}
		}
	}
	c.mu.Unlock()
}

type detTimer struct {
	clk      *detClock
	ch       chan time.Time
	deadline time.Time
	active   bool
}

func (t *detTimer) C() <-chan time.Time { return t.ch }

func (t *detTimer) Stop() bool {
	t.clk.mu.Lock()
	defer t.clk.mu.Unlock()
	was := t.active
	t.active = false
	return was
}

func (t *detTimer) Reset(d time.Duration) bool {
	t.clk.mu.Lock()
	defer t.clk.mu.Unlock()
	was := t.active
	t.deadline = t.clk.now.Add(d)
	t.active = true
	if d <= 0 {
		t.active = false
		select {
		case t.ch <- t.clk.now:
		default:
		}
	}
	t.clk.resets++
	t.clk.notifyLocked()
	return was
}

type pipeEnd struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipeEnd) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeEnd) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeEnd) Close() error {
	e1 := p.w.Close()
	e2 := p.r.Close()
	return errors.Join(e1, e2)
}

func newPipePair() (io.ReadWriteCloser, io.ReadWriteCloser) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return &pipeEnd{r: r1, w: w2}, &pipeEnd{r: r2, w: w1}
}

type pipeDialer struct {
	srv           *agent.Server
	started       atomic.Bool
	ensureCalls   atomic.Int32
	failNextDials atomic.Int32
	nursery       *conc.Nursery
}

func newPipeDialer(t *testing.T, srv *agent.Server, started bool) *pipeDialer {
	t.Helper()
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	d := &pipeDialer{srv: srv, nursery: n}
	d.started.Store(started)
	return d
}

func (d *pipeDialer) EnsureStarted(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	d.ensureCalls.Add(1)
	d.started.Store(true)
	return nil
}

func (d *pipeDialer) Dial(ctx context.Context) (io.ReadWriteCloser, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if d.failNextDials.Add(-1) >= 0 {
		return nil, ports.ErrNotFound
	}
	if !d.started.Load() {
		return nil, ports.ErrNotFound
	}
	clientEnd, serverEnd := newPipePair()
	if err := d.nursery.Go(func(context.Context) error {
		d.srv.HandleConn(ctx, serverEnd)
		return nil
	}); err != nil {
		_ = clientEnd.Close()
		_ = serverEnd.Close()
		return nil, err
	}
	return clientEnd, nil
}

func (d *pipeDialer) Wait() { _ = d.nursery.Wait() }

func testVaultID(label string) [32]byte {
	return sha256.Sum256([]byte(label))
}

func testDEK(fill byte) []byte {
	return bytes.Repeat([]byte{fill}, 32)
}

func TestAgent_StoreFetchStatusEvictEvictAllPingAndZeroValues(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newDetClock(time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC))

	assertInvalidCtorsAndZeroValues(t, ctx, clk)

	var emptyCalls atomic.Int32
	srv, err := agent.NewServer(agent.ServerSpec{
		Clock:         clk,
		SweepInterval: time.Second,
		StartupGrace:  5 * time.Second,
		OnEmpty:       func() { emptyCalls.Add(1) },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	dialer := newPipeDialer(t, srv, false)
	defer dialer.Wait()
	cli, err := agent.NewClient(dialer, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	key1 := offline.SessionKey{VaultID: testVaultID("vault-1"), Generation: 1, DEKKeyID: "dek-aaa"}
	key2 := offline.SessionKey{VaultID: testVaultID("vault-2"), Generation: 0, DEKKeyID: "dek-bbb"}

	assertUnstartedBehavior(t, ctx, cli, dialer, key1)

	dek1 := testDEK(0xA1)
	dek2 := testDEK(0xB2)
	ttl := 5 * time.Minute
	if err := cli.Store(ctx, key1, dek1, []string{"offline", "extra"}, ttl); err != nil {
		t.Fatalf("Store(key1): %v", err)
	}
	if dialer.ensureCalls.Load() != 1 || srv.EntryCount() != 1 {
		t.Fatalf("Store 后状态异常: ensure=%d entries=%d", dialer.ensureCalls.Load(), srv.EntryCount())
	}
	if err := cli.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	assertStatusNoRefreshAndFetchRefresh(t, ctx, clk, key1, dek1, ttl)
	assertKeyMismatchReturnsMiss(t, ctx, cli, key1)
	assertMultiVaultEvictAndEvictAll(t, ctx, srv, dialer, cli, key1, key2, dek2, ttl, &emptyCalls)
}

func assertMultiVaultEvictAndEvictAll(
	t *testing.T,
	ctx context.Context,
	srv *agent.Server,
	dialer *pipeDialer,
	cli *agent.Client,
	key1, key2 offline.SessionKey,
	dek2 []byte,
	ttl time.Duration,
	emptyCalls *atomic.Int32,
) {
	t.Helper()
	if err := cli.Store(ctx, key2, dek2, []string{"secondary"}, ttl); err != nil {
		t.Fatalf("Store(key2): %v", err)
	}
	if srv.EntryCount() != 2 {
		t.Fatalf("期望 2 条目，实际=%d", srv.EntryCount())
	}
	if err := cli.Evict(ctx, key1.VaultID); err != nil {
		t.Fatalf("Evict(key1): %v", err)
	}
	if srv.EntryCount() != 1 || emptyCalls.Load() != 0 {
		t.Fatalf("单条驱逐不应触发空退出: entries=%d empty=%d", srv.EntryCount(), emptyCalls.Load())
	}
	if unlocked, sErr := cli.Status(ctx, key1); sErr != nil || unlocked {
		t.Fatalf("Evict 后 key1 Status = (%v, %v), 期望 (false, nil)", unlocked, sErr)
	}
	if unlocked, sErr := cli.Status(ctx, key2); sErr != nil || !unlocked {
		t.Fatalf("Evict(key1) 后 key2 Status = (%v, %v), 期望 (true, nil)", unlocked, sErr)
	}
	if err := cli.EvictAll(ctx); err != nil {
		t.Fatalf("EvictAll: %v", err)
	}
	dialer.Wait()
	if srv.EntryCount() != 0 || emptyCalls.Load() != 1 {
		t.Fatalf("EvictAll 后应清空并触发一次 OnEmpty: entries=%d empty=%d", srv.EntryCount(), emptyCalls.Load())
	}
}

func assertInvalidCtorsAndZeroValues(t *testing.T, ctx context.Context, clk ports.Clock) {
	t.Helper()
	assertInvalidServerAndClientCtors(t, clk)
	assertZeroServerAndClientFailClosed(t, ctx)
}

func assertInvalidServerAndClientCtors(t *testing.T, clk ports.Clock) {
	t.Helper()
	if _, err := agent.NewServer(agent.ServerSpec{}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("缺 Clock NewServer = %v, 期望 ErrInvalidArgument", err)
	}
	for _, sp := range []agent.ServerSpec{
		{Clock: clk, SweepInterval: -time.Second},
		{Clock: clk, StartupGrace: -time.Second},
		{Clock: clk, IOTimeout: -time.Second},
	} {
		if _, err := agent.NewServer(sp); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("负时长 NewServer = %v, 期望 ErrInvalidArgument", err)
		}
	}
	if _, err := agent.NewClient(nil, 0); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("nil Dialer NewClient = %v, 期望 ErrInvalidArgument", err)
	}
	srv, _ := agent.NewServer(agent.ServerSpec{Clock: clk})
	defer func() { _ = srv.Close() }()
	negDialer := newPipeDialer(t, srv, true)
	defer negDialer.Wait()
	if _, err := agent.NewClient(negDialer, -time.Second); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("负超时 NewClient = %v, 期望 ErrInvalidArgument", err)
	}
}

func assertZeroServerAndClientFailClosed(t *testing.T, ctx context.Context) {
	t.Helper()
	var zeroSrv agent.Server
	if err := zeroSrv.RunSweeper(ctx); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 Server.RunSweeper = %v, 期望 ErrInvalidArgument", err)
	}
	if zeroSrv.EntryCount() != 0 || zeroSrv.SweepExpired() != 0 || zeroSrv.Close() != nil {
		t.Fatal("零值 Server 方法未安全失败关闭")
	}

	var zeroCli agent.Client
	key := offline.SessionKey{VaultID: testVaultID("z")}
	if err := zeroCli.Store(ctx, key, testDEK(1), nil, time.Minute); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 Client.Store = %v, 期望 ErrInvalidArgument", err)
	}
	if _, _, _, err := zeroCli.Fetch(ctx, key); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 Client.Fetch = %v, 期望 ErrInvalidArgument", err)
	}
	if _, err := zeroCli.Status(ctx, key); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 Client.Status = %v, 期望 ErrInvalidArgument", err)
	}
	if err := zeroCli.Evict(ctx, key.VaultID); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 Client.Evict = %v, 期望 ErrInvalidArgument", err)
	}
	if err := zeroCli.EvictAll(ctx); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 Client.EvictAll = %v, 期望 ErrInvalidArgument", err)
	}
	if err := zeroCli.Ping(ctx); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 Client.Ping = %v, 期望 ErrInvalidArgument", err)
	}
	var nilCtx context.Context
	if err := zeroCli.Ping(nilCtx); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx Client.Ping = %v, 期望 ErrNilContext", err)
	}
}

func assertUnstartedBehavior(t *testing.T, ctx context.Context, cli *agent.Client, dialer *pipeDialer, key offline.SessionKey) {
	t.Helper()
	if err := cli.Ping(ctx); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("未启动时 Ping = %v, 期望 ErrNotFound", err)
	}
	if dek, stores, ok, err := cli.Fetch(ctx, key); err != nil || ok || dek != nil || stores != nil {
		t.Fatalf("未启动时 Fetch = (%v, %v, %v, %v), 期望 miss", dek, stores, ok, err)
	}
	if unlocked, err := cli.Status(ctx, key); err != nil || unlocked {
		t.Fatalf("未启动时 Status = (%v, %v), 期望 (false, nil)", unlocked, err)
	}
	if err := cli.Evict(ctx, key.VaultID); err != nil {
		t.Fatalf("未启动时 Evict = %v, 期望 nil", err)
	}
	if err := cli.EvictAll(ctx); err != nil {
		t.Fatalf("未启动时 EvictAll = %v, 期望 nil", err)
	}
	if dialer.ensureCalls.Load() != 0 {
		t.Fatalf("只读/驱逐操作严禁拉起代理: ensureCalls=%d", dialer.ensureCalls.Load())
	}
}

func assertStatusNoRefreshAndFetchRefresh(
	t *testing.T,
	ctx context.Context,
	parentClk *detClock,
	key offline.SessionKey,
	wantDEK []byte,
	ttl time.Duration,
) {
	t.Helper()
	clk := newDetClock(parentClk.Now())
	var expiredEmpty atomic.Int32
	srv, err := agent.NewServer(agent.ServerSpec{
		Clock:   clk,
		OnEmpty: func() { expiredEmpty.Add(1) },
	})
	if err != nil {
		t.Fatalf("NewServer(ttl check): %v", err)
	}
	defer func() { _ = srv.Close() }()
	dialer := newPipeDialer(t, srv, true)
	defer dialer.Wait()
	cli, err := agent.NewClient(dialer, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient(ttl check): %v", err)
	}
	if err := cli.Store(ctx, key, wantDEK, []string{"offline", "extra"}, ttl); err != nil {
		t.Fatalf("Store(ttl check): %v", err)
	}

	clk.Advance(ttl - time.Second)
	unlocked, err := cli.Status(ctx, key)
	if err != nil || !unlocked {
		t.Fatalf("TTL 前 Status = (%v, %v), 期望 (true, nil)", unlocked, err)
	}
	gotDEK, gotStores, ok, err := cli.Fetch(ctx, key)
	defer clear(gotDEK)
	if err != nil || !ok || !bytes.Equal(gotDEK, wantDEK) || !slices.Equal(gotStores, []string{"offline", "extra"}) {
		t.Fatalf("Fetch 命中内容异常: ok=%v stores=%v err=%v", ok, gotStores, err)
	}
	// Fetch 续期后再推进 ttl-1s 仍应命中；此时调用 Status 不应续期。
	clk.Advance(ttl - time.Second)
	if unlocked, err := cli.Status(ctx, key); err != nil || !unlocked {
		t.Fatalf("Fetch 续期后 Status = (%v, %v), 期望 (true, nil)", unlocked, err)
	}
	clk.Advance(time.Second)
	if unlocked, err := cli.Status(ctx, key); err != nil || unlocked {
		t.Fatalf("Status 不应续期 TTL，超期后 Status = (%v, %v), 期望 (false, nil)", unlocked, err)
	}
	dialer.Wait()
	if expiredEmpty.Load() != 1 || srv.EntryCount() != 0 {
		t.Fatalf("超期清零后应触发 OnEmpty: empty=%d entries=%d", expiredEmpty.Load(), srv.EntryCount())
	}
}

func assertKeyMismatchReturnsMiss(t *testing.T, ctx context.Context, cli *agent.Client, key offline.SessionKey) {
	t.Helper()
	wrongGen := key
	wrongGen.Generation++
	if _, _, ok, err := cli.Fetch(ctx, wrongGen); err != nil || ok {
		t.Fatalf("generation 不匹配 Fetch = (ok=%v, err=%v), 期望 miss", ok, err)
	}
	if unlocked, err := cli.Status(ctx, wrongGen); err != nil || unlocked {
		t.Fatalf("generation 不匹配 Status = (unlocked=%v, err=%v), 期望 false", unlocked, err)
	}
	wrongID := key
	wrongID.DEKKeyID = "dek-other"
	if _, _, ok, err := cli.Fetch(ctx, wrongID); err != nil || ok {
		t.Fatalf("DEKKeyID 不匹配 Fetch = (ok=%v, err=%v), 期望 miss", ok, err)
	}
	if unlocked, err := cli.Status(ctx, wrongID); err != nil || unlocked {
		t.Fatalf("DEKKeyID 不匹配 Status = (unlocked=%v, err=%v), 期望 false", unlocked, err)
	}
}

func TestAgent_ProtocolBoundsCorruptFramesAndClosedServer(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newDetClock(time.Date(2026, 12, 9, 11, 0, 0, 0, time.UTC))

	srv, err := agent.NewServer(agent.ServerSpec{Clock: clk})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	dialer := newPipeDialer(t, srv, true)
	cli, err := agent.NewClient(dialer, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	key := offline.SessionKey{VaultID: testVaultID("bounds"), Generation: 0, DEKKeyID: "dek-1"}
	if err := cli.Store(ctx, key, []byte("short"), []string{"s"}, time.Minute); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("短 DEK Store = %v, 期望 ErrInvalidArgument", err)
	}
	if err := cli.Store(ctx, key, testDEK(1), []string{""}, time.Minute); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("空 store 名 Store = %v, 期望 ErrInvalidArgument", err)
	}
	if err := cli.Store(ctx, key, testDEK(1), []string{"s"}, -time.Second); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("负 TTL Store = %v, 期望 ErrInvalidArgument", err)
	}

	assertRawCorruptFramesRejected(t, ctx, srv)
	assertMalformedServerResponseRejected(t, ctx)

	if err := cli.Store(ctx, key, testDEK(0xCC), []string{"s"}, time.Minute); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("Server.Close: %v", err)
	}
	if srv.EntryCount() != 0 {
		t.Fatalf("Close 后必须清零所有条目，实际=%d", srv.EntryCount())
	}
	if err := cli.Ping(ctx); !errors.Is(err, agent.ErrProtocol) {
		t.Fatalf("Close 后 Ping = %v, 期望 ErrProtocol", err)
	}
	if err := cli.Store(ctx, key, testDEK(0xCC), []string{"s"}, time.Minute); !errors.Is(err, agent.ErrProtocol) {
		t.Fatalf("Close 后 Store = %v, 期望 ErrProtocol", err)
	}
	dialer.Wait()
}

func assertRawCorruptFramesRejected(t *testing.T, ctx context.Context, srv *agent.Server) {
	t.Helper()
	badFrames := []struct {
		name  string
		bytes []byte
	}{
		{"wrong_magic", buildRawFrame("BADMAGIC", agent.ProtocolVersion, 6, nil)},
		{"wrong_version", buildRawFrame(agent.ProtocolMagic, 99, 6, nil)},
		{"oversized_payload", buildRawHeaderOnly(agent.ProtocolMagic, agent.ProtocolVersion, 6, agent.MaxFrameBytes)},
		{"unknown_op", buildRawFrame(agent.ProtocolMagic, agent.ProtocolVersion, 99, nil)},
		{"ping_with_payload", buildRawFrame(agent.ProtocolMagic, agent.ProtocolVersion, 6, []byte{1})},
		{"evict_all_with_payload", buildRawFrame(agent.ProtocolMagic, agent.ProtocolVersion, 5, []byte{1})},
		{"evict_short", buildRawFrame(agent.ProtocolMagic, agent.ProtocolVersion, 4, []byte{1, 2, 3})},
		{"fetch_truncated", buildRawFrame(agent.ProtocolMagic, agent.ProtocolVersion, 2, []byte{1, 2, 3})},
		{"store_truncated", buildRawFrame(agent.ProtocolMagic, agent.ProtocolVersion, 1, bytes.Repeat([]byte{1}, 40))},
	}
	for _, tc := range badFrames {
		clientEnd, serverEnd := newPipePair()
		var resp []byte
		if err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
			if err := n.Go(func(context.Context) error {
				srv.HandleConn(ctx, serverEnd)
				return nil
			}); err != nil {
				return err
			}
			_, _ = clientEnd.Write(tc.bytes)
			resp, _ = io.ReadAll(clientEnd)
			_ = clientEnd.Close()
			return nil
		}); err != nil {
			t.Fatalf("RunWait(%s): %v", tc.name, err)
		}
		if len(resp) < 15 || resp[10] != 3 {
			t.Fatalf("损坏帧 %s 应返回 statusError(3)，实际=%x", tc.name, resp)
		}
	}
}

type cannedRespDialer struct {
	resp    []byte
	nursery *conc.Nursery
}

func newCannedRespDialer(t *testing.T, resp []byte) *cannedRespDialer {
	t.Helper()
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	return &cannedRespDialer{resp: resp, nursery: n}
}

func (d *cannedRespDialer) EnsureStarted(context.Context) error { return nil }

func (d *cannedRespDialer) Dial(context.Context) (io.ReadWriteCloser, error) {
	cEnd, sEnd := newPipePair()
	if err := d.nursery.Go(func(context.Context) error {
		defer func() { _ = sEnd.Close() }()
		var buf [512]byte
		_, _ = sEnd.Read(buf[:])
		_, _ = sEnd.Write(d.resp)
		return nil
	}); err != nil {
		_ = cEnd.Close()
		_ = sEnd.Close()
		return nil, err
	}
	return cEnd, nil
}

func assertMalformedServerResponseRejected(t *testing.T, ctx context.Context) {
	t.Helper()
	key := offline.SessionKey{VaultID: testVaultID("bad-srv"), Generation: 0, DEKKeyID: "dek-1"}
	badStatusResp := buildRawFrame(agent.ProtocolMagic, agent.ProtocolVersion, 1, []byte{0xFF})
	d1 := newCannedRespDialer(t, badStatusResp)
	c1, _ := agent.NewClient(d1, time.Second)
	if _, err := c1.Status(ctx, key); !errors.Is(err, agent.ErrProtocol) {
		t.Fatalf("非空 Status 响应 = %v, 期望 ErrProtocol", err)
	}
	_ = d1.nursery.Wait()

	badFetchResp := buildRawFrame(agent.ProtocolMagic, agent.ProtocolVersion, 1, []byte{1, 2, 3})
	d2 := newCannedRespDialer(t, badFetchResp)
	c2, _ := agent.NewClient(d2, time.Second)
	if _, _, _, err := c2.Fetch(ctx, key); !errors.Is(err, agent.ErrProtocol) {
		t.Fatalf("截断 Fetch 响应 = %v, 期望 ErrProtocol", err)
	}
	_ = d2.nursery.Wait()
}

func buildRawFrame(magic string, ver uint16, code byte, payload []byte) []byte {
	b := make([]byte, 15+len(payload))
	copy(b[0:8], magic)
	binary.BigEndian.PutUint16(b[8:10], ver)
	b[10] = code
	binary.BigEndian.PutUint32(b[11:15], uint32(len(payload)))
	copy(b[15:], payload)
	return b
}

func buildRawHeaderOnly(magic string, ver uint16, code byte, payloadLen uint32) []byte {
	b := make([]byte, 15)
	copy(b[0:8], magic)
	binary.BigEndian.PutUint16(b[8:10], ver)
	b[10] = code
	binary.BigEndian.PutUint32(b[11:15], payloadLen)
	return b
}

func TestAgent_DeterministicClockTTLExpiryRunSweeperAndStartupGrace(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("StartupGraceAutoShutdown", testStartupGraceAutoShutdown)
	t.Run("SweeperEvictsExpiredEntryAndTriggersOnEmpty", testSweeperEvictsExpiredEntry)
}

func startSweeperInNursery(t *testing.T, ctx context.Context, srv *agent.Server) (*conc.Nursery, <-chan error) {
	t.Helper()
	doneCh := make(chan error, 1)
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	if err := n.Go(func(context.Context) error {
		doneCh <- srv.RunSweeper(ctx)
		return nil
	}); err != nil {
		t.Fatalf("Nursery.Go: %v", err)
	}
	return n, doneCh
}

func testStartupGraceAutoShutdown(t *testing.T) {
	clk := newDetClock(time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC))
	emptyCh := make(chan struct{}, 1)
	srv, err := agent.NewServer(agent.ServerSpec{
		Clock:         clk,
		SweepInterval: time.Second,
		StartupGrace:  5 * time.Second,
		OnEmpty:       func() { emptyCh <- struct{}{} },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	sweepCtx, cancel := context.WithCancel(context.Background())
	n, doneCh := startSweeperInNursery(t, sweepCtx, srv)

	waitUntilTimerRegistered(t, clk, 1)
	clk.Advance(4 * time.Second)
	waitUntilTimerResets(t, clk, 1)
	select {
	case <-emptyCh:
		t.Fatal("启动宽限期内不应触发 OnEmpty")
	default:
	}
	clk.Advance(time.Second)
	graceTimer := time.NewTimer(5 * time.Second)
	defer graceTimer.Stop()
	select {
	case <-emptyCh:
	case <-graceTimer.C:
		t.Fatal("超过启动宽限期无条目时应触发 OnEmpty")
	}
	if err := n.Wait(); err != nil {
		t.Fatalf("Nursery.Wait: %v", err)
	}
	if err := <-doneCh; err != nil {
		t.Fatalf("OnEmpty 原子关闭后 RunSweeper 期望返回 nil，实际=%v", err)
	}
	cancel()

	// 宽限期内外部取消 RunSweeper 仍应返回 context.Canceled。
	srv2, err := agent.NewServer(agent.ServerSpec{Clock: clk, SweepInterval: time.Second, StartupGrace: 5 * time.Second})
	if err != nil {
		t.Fatalf("NewServer(cancel): %v", err)
	}
	defer func() { _ = srv2.Close() }()
	cancelCtx, cancelNow := context.WithCancel(context.Background())
	n2, doneCh2 := startSweeperInNursery(t, cancelCtx, srv2)
	cancelNow()
	if err := n2.Wait(); err != nil {
		t.Fatalf("Nursery.Wait(cancel): %v", err)
	}
	if err := <-doneCh2; !errors.Is(err, context.Canceled) {
		t.Fatalf("RunSweeper 外部取消返回值 = %v, 期望 context.Canceled", err)
	}
}

func testSweeperEvictsExpiredEntry(t *testing.T) {
	clk := newDetClock(time.Date(2026, 12, 9, 13, 0, 0, 0, time.UTC))
	emptyCh := make(chan struct{}, 1)
	srv, err := agent.NewServer(agent.ServerSpec{
		Clock:         clk,
		SweepInterval: 10 * time.Second,
		StartupGrace:  5 * time.Second,
		OnEmpty:       func() { emptyCh <- struct{}{} },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	dialer := newPipeDialer(t, srv, true)
	defer dialer.Wait()
	cli, _ := agent.NewClient(dialer, 2*time.Second)
	key := offline.SessionKey{VaultID: testVaultID("ttl-sweep"), Generation: 0, DEKKeyID: "dek-s"}
	if err := cli.Store(context.Background(), key, testDEK(0x77), []string{"offline"}, 30*time.Second); err != nil {
		t.Fatalf("Store: %v", err)
	}

	n, doneCh := startSweeperInNursery(t, context.Background(), srv)
	waitUntilTimerRegistered(t, clk, 1)

	clk.Advance(20 * time.Second)
	waitUntilTimerResets(t, clk, 1)
	if srv.EntryCount() != 1 {
		t.Fatalf("未超期前不应清扫条目，实际=%d", srv.EntryCount())
	}
	clk.Advance(10 * time.Second)
	expireTimer := time.NewTimer(5 * time.Second)
	defer expireTimer.Stop()
	select {
	case <-emptyCh:
	case <-expireTimer.C:
		t.Fatal("TTL 到期清扫后应触发 OnEmpty")
	}
	if srv.EntryCount() != 0 {
		t.Fatalf("清扫后条目数应为 0，实际=%d", srv.EntryCount())
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := n.Wait(); err != nil {
		t.Fatalf("Nursery.Wait: %v", err)
	}
	if err := <-doneCh; err != nil {
		t.Fatalf("Close 后 RunSweeper 应返回 nil，实际=%v", err)
	}
}

func waitUntilTimerRegistered(t *testing.T, clk *detClock, want int) {
	t.Helper()
	waitUntilClockState(t, clk, 5*time.Second, func() bool {
		return len(clk.timers) >= want
	}, "等待 sweeper 注册定时器超时")
}

func waitUntilTimerResets(t *testing.T, clk *detClock, want int) {
	t.Helper()
	waitUntilClockState(t, clk, 5*time.Second, func() bool {
		return clk.resets >= want
	}, "等待 sweeper 完成首轮清扫并重置定时器超时")
}

func waitUntilClockState(t *testing.T, clk *detClock, timeout time.Duration, pred func() bool, msg string) {
	t.Helper()
	tm := time.NewTimer(timeout)
	defer tm.Stop()
	for {
		clk.mu.Lock()
		ok := pred()
		clk.mu.Unlock()
		if ok {
			return
		}
		select {
		case <-clk.signalCh:
		case <-tm.C:
			t.Fatal(msg)
		}
	}
}

func TestAgent_StoreRetryOnTransientNotFoundAndConcurrentAccess(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newDetClock(time.Date(2026, 12, 9, 14, 0, 0, 0, time.UTC))
	srv, err := agent.NewServer(agent.ServerSpec{Clock: clk})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	dialer := newPipeDialer(t, srv, false)
	defer dialer.Wait()
	dialer.failNextDials.Store(1)
	cli, err := agent.NewClient(dialer, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	key := offline.SessionKey{VaultID: testVaultID("retry"), Generation: 2, DEKKeyID: "dek-r"}
	if err := cli.Store(ctx, key, testDEK(0x55), []string{"offline"}, time.Minute); err != nil {
		t.Fatalf("瞬时 ErrNotFound 重试后 Store 应成功，实际=%v", err)
	}
	if dialer.ensureCalls.Load() != 2 {
		t.Fatalf("期望重试触发 2 次 EnsureStarted，实际=%d", dialer.ensureCalls.Load())
	}

	assertConcurrentAgentReads(t, ctx, cli, key, testDEK(0x55))
}

func assertConcurrentAgentReads(t *testing.T, ctx context.Context, cli *agent.Client, key offline.SessionKey, wantDEK []byte) {
	t.Helper()
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for range 8 {
			if err := n.Go(func(context.Context) error {
				return verifySingleAgentRead(ctx, cli, key, wantDEK)
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("并发访问失败: %v", err)
	}
}

func verifySingleAgentRead(ctx context.Context, cli *agent.Client, key offline.SessionKey, wantDEK []byte) error {
	if unlocked, err := cli.Status(ctx, key); err != nil || !unlocked {
		return errors.New("status mismatch")
	}
	dek, _, ok, err := cli.Fetch(ctx, key)
	defer clear(dek)
	if err != nil || !ok || !bytes.Equal(dek, wantDEK) {
		return errors.New("fetch mismatch")
	}
	return nil
}

type swappingRetryDialer struct {
	mu           sync.Mutex
	curSrv       *agent.Server
	nextSrv      *agent.Server
	eofFirstDial bool
	dialCount    int
	ensureCount  int
	nursery      *conc.Nursery
}

func (d *swappingRetryDialer) EnsureStarted(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.mu.Lock()
	d.ensureCount++
	if d.ensureCount > 1 && d.nextSrv != nil {
		d.curSrv = d.nextSrv
	}
	d.mu.Unlock()
	return nil
}

func (d *swappingRetryDialer) Dial(ctx context.Context) (io.ReadWriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.dialCount++
	callNo := d.dialCount
	eofFirst := d.eofFirstDial
	srv := d.curSrv
	d.mu.Unlock()

	cEnd, sEnd := newPipePair()
	if callNo == 1 && eofFirst {
		_ = sEnd.Close()
		return cEnd, nil
	}
	if err := d.nursery.Go(func(context.Context) error {
		srv.HandleConn(ctx, sEnd)
		return nil
	}); err != nil {
		_ = cEnd.Close()
		_ = sEnd.Close()
		return nil, err
	}
	return cEnd, nil
}

func TestAgent_OnEmptyRaceWithConcurrentStore(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("StoreDuringEvictWindowCancelsEmptyShutdown", testStoreDuringEvictWindowCancelsEmpty)
	t.Run("ClientStoreRetriesAfterSweepClosedOrEOF", testClientStoreRetriesAfterShutdownRace)
}

func testStoreDuringEvictWindowCancelsEmpty(t *testing.T) {
	ctx := context.Background()
	clk := newDetClock(time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC))
	var emptyCalls atomic.Int32
	srv, err := agent.NewServer(agent.ServerSpec{
		Clock:   clk,
		OnEmpty: func() { emptyCalls.Add(1) },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	dialer := newPipeDialer(t, srv, true)
	defer dialer.Wait()
	cli, err := agent.NewClient(dialer, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	key1 := offline.SessionKey{VaultID: testVaultID("race-v1"), Generation: 0, DEKKeyID: "dek-1"}
	key2 := offline.SessionKey{VaultID: testVaultID("race-v2"), Generation: 0, DEKKeyID: "dek-2"}
	dek2 := testDEK(0x9E)
	if err := cli.Store(ctx, key1, testDEK(0x11), []string{"v1"}, time.Minute); err != nil {
		t.Fatalf("Store(key1): %v", err)
	}

	// 利用无缓冲 io.Pipe 在 Evict 写回响应、尚未执行 tryNotifyEmpty 的窗口内确定性插入 Store(key2)。
	cEnd, sEnd := newPipePair()
	evictDone := make(chan struct{})
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	if err := n.Go(func(context.Context) error {
		defer close(evictDone)
		srv.HandleConn(ctx, sEnd)
		return nil
	}); err != nil {
		t.Fatalf("Nursery.Go: %v", err)
	}

	evictFrame := buildRawFrame(agent.ProtocolMagic, agent.ProtocolVersion, 4, key1.VaultID[:])
	if _, err := cEnd.Write(evictFrame); err != nil {
		t.Fatalf("Write(evict): %v", err)
	}
	waitUntilEntryCount(t, srv, 0)

	// 此时 Evict 已删除 key1 且释放 s.mu，正阻塞在无缓冲管道响应写操作（早于 tryNotifyEmpty）。
	if err := cli.Store(ctx, key2, dek2, []string{"v2"}, time.Minute); err != nil {
		t.Fatalf("并发 Store(key2) 失败: %v", err)
	}
	resp, err := io.ReadAll(cEnd)
	_ = cEnd.Close()
	if err != nil || len(resp) < 15 || resp[10] != 1 {
		t.Fatalf("Evict 响应异常: len=%d err=%v", len(resp), err)
	}
	<-evictDone
	if err := n.Wait(); err != nil {
		t.Fatalf("Nursery.Wait: %v", err)
	}

	if emptyCalls.Load() != 0 {
		t.Fatalf("新 Store 已写入时滞后 Evict 不得触发 OnEmpty，实际=%d", emptyCalls.Load())
	}
	if srv.EntryCount() != 1 {
		t.Fatalf("并发 Store 后条目数应为 1，实际=%d", srv.EntryCount())
	}
	gotDEK, stores, hit, err := cli.Fetch(ctx, key2)
	defer clear(gotDEK)
	if err != nil || !hit || !bytes.Equal(gotDEK, dek2) || !slices.Equal(stores, []string{"v2"}) {
		t.Fatalf("并发 Store 后的 DEK 不得丢失: hit=%v stores=%v err=%v", hit, stores, err)
	}
}

func waitUntilEntryCount(t *testing.T, srv *agent.Server, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.EntryCount() == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("等待 EntryCount=%d 超时，当前=%d", want, srv.EntryCount())
}

func testClientStoreRetriesAfterShutdownRace(t *testing.T) {
	ctx := context.Background()
	clk := newDetClock(time.Date(2026, 12, 9, 19, 0, 0, 0, time.UTC))
	key := offline.SessionKey{VaultID: testVaultID("retry-race"), Generation: 1, DEKKeyID: "dek-rr"}
	wantDEK := testDEK(0xD4)

	for _, eofFirst := range []bool{false, true} {
		var emptyHits atomic.Int32
		srv1, _ := agent.NewServer(agent.ServerSpec{
			Clock:        clk,
			StartupGrace: time.Second,
			OnEmpty:      func() { emptyHits.Add(1) },
		})
		defer func() { _ = srv1.Close() }()
		srv2, _ := agent.NewServer(agent.ServerSpec{Clock: clk})
		defer func() { _ = srv2.Close() }()

		// 推进时钟触发 SweepExpired 原子关闭 srv1。
		clk.Advance(2 * time.Second)
		srv1.SweepExpired()
		if emptyHits.Load() != 1 {
			t.Fatalf("SweepExpired 应原子关闭 srv1 并触发 OnEmpty，实际=%d", emptyHits.Load())
		}

		n, err := conc.NewNursery(context.Background())
		if err != nil {
			t.Fatalf("NewNursery: %v", err)
		}
		d := &swappingRetryDialer{curSrv: srv1, nextSrv: srv2, eofFirstDial: eofFirst, nursery: n}
		cli, _ := agent.NewClient(d, 2*time.Second)

		if err := cli.Store(ctx, key, wantDEK, []string{"offline"}, time.Minute); err != nil {
			t.Fatalf("eofFirst=%v: Store 命中关闭中代理后重试应成功，实际=%v", eofFirst, err)
		}
		if srv1.EntryCount() != 0 || srv2.EntryCount() != 1 {
			t.Fatalf("eofFirst=%v: DEK 应落在新代理 srv2，实际 srv1=%d srv2=%d", eofFirst, srv1.EntryCount(), srv2.EntryCount())
		}
		gotDEK, _, hit, err := cli.Fetch(ctx, key)
		clear(gotDEK)
		if err != nil || !hit {
			t.Fatalf("eofFirst=%v: Fetch(srv2) 失败: hit=%v err=%v", eofFirst, hit, err)
		}
		_ = n.Wait()
	}
}

type scriptedShutdownDialer struct {
	mu          sync.Mutex
	ensureCalls int
	dialCalls   int
	ensureFn    func(call int) error
	dialFn      func(call int, ctx context.Context, n *conc.Nursery) (io.ReadWriteCloser, error)
	nursery     *conc.Nursery
}

func (d *scriptedShutdownDialer) EnsureStarted(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.mu.Lock()
	d.ensureCalls++
	call := d.ensureCalls
	fn := d.ensureFn
	d.mu.Unlock()
	if fn != nil {
		return fn(call)
	}
	return nil
}

func (d *scriptedShutdownDialer) Dial(ctx context.Context) (io.ReadWriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.dialCalls++
	call := d.dialCalls
	fn := d.dialFn
	d.mu.Unlock()
	return fn(call, ctx, d.nursery)
}

func serveOnePipeConn(ctx context.Context, n *conc.Nursery, srv *agent.Server) (io.ReadWriteCloser, error) {
	cEnd, sEnd := newPipePair()
	if err := n.Go(func(context.Context) error {
		srv.HandleConn(ctx, sEnd)
		return nil
	}); err != nil {
		_ = cEnd.Close()
		_ = sEnd.Close()
		return nil, err
	}
	return cEnd, nil
}

func closedPipeConn() io.ReadWriteCloser {
	cEnd, sEnd := newPipePair()
	_ = sEnd.Close()
	return cEnd
}

func TestAgent_ShutdownWindowGracefulReadEvictAndMultiAttemptStore(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("ClosedServerReadAndEvictDegradeCleanly", testClosedServerReadAndEvictClean)
	t.Run("StoreRetriesAcrossMultiStepShutdownWindow", testStoreRetriesMultiStepShutdownWindow)
	t.Run("ReadAndEvictRecoverFromDyingEOFAndRespawn", testReadAndEvictRecoverFromDyingEOF)
}

func testClosedServerReadAndEvictClean(t *testing.T) {
	ctx := context.Background()
	clk := newDetClock(time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC))
	srv, err := agent.NewServer(agent.ServerSpec{Clock: clk})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	dialer := newPipeDialer(t, srv, true)
	defer dialer.Wait()
	cli, err := agent.NewClient(dialer, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	key := offline.SessionKey{VaultID: testVaultID("closed-read"), Generation: 0, DEKKeyID: "dek-c"}
	if dek, stores, hit, err := cli.Fetch(ctx, key); err != nil || hit || dek != nil || stores != nil {
		t.Fatalf("closed Fetch = (%v, %v, %v, %v), want clean miss", dek, stores, hit, err)
	}
	if unlocked, err := cli.Status(ctx, key); err != nil || unlocked {
		t.Fatalf("closed Status = (%v, %v), want (false, nil)", unlocked, err)
	}
	if err := cli.Evict(ctx, key.VaultID); err != nil {
		t.Fatalf("closed Evict = %v, want nil", err)
	}
	if err := cli.EvictAll(ctx); err != nil {
		t.Fatalf("closed EvictAll = %v, want nil", err)
	}
}

func testStoreRetriesMultiStepShutdownWindow(t *testing.T) {
	ctx := context.Background()
	clk := newDetClock(time.Date(2026, 12, 15, 14, 10, 0, 0, time.UTC))
	srvDead, _ := agent.NewServer(agent.ServerSpec{Clock: clk})
	_ = srvDead.Close()
	srvLive, _ := agent.NewServer(agent.ServerSpec{Clock: clk})
	defer func() { _ = srvLive.Close() }()

	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Wait() }()

	// Attempt 1: hits dying srvDead (statusError)
	// Attempt 2: hits dying socket EOF
	// Attempt 3: EnsureStarted transiently hits osfs.ErrSlotOccupied while old daemon exits
	// Attempt 4: reaches live respawned srvLive and succeeds!
	d := &scriptedShutdownDialer{
		nursery: n,
		ensureFn: func(call int) error {
			if call == 3 {
				return osfs.ErrSlotOccupied
			}
			return nil
		},
		dialFn: func(call int, c context.Context, nu *conc.Nursery) (io.ReadWriteCloser, error) {
			switch call {
			case 1:
				return serveOnePipeConn(c, nu, srvDead)
			case 2:
				return closedPipeConn(), nil
			default:
				return serveOnePipeConn(c, nu, srvLive)
			}
		},
	}
	cli, _ := agent.NewClient(d, 2*time.Second)
	key := offline.SessionKey{VaultID: testVaultID("multi-retry"), Generation: 1, DEKKeyID: "dek-m"}
	wantDEK := testDEK(0xE1)
	if err := cli.Store(ctx, key, wantDEK, []string{"offline"}, time.Minute); err != nil {
		t.Fatalf("Store across multi-step shutdown window failed: %v", err)
	}
	if srvLive.EntryCount() != 1 {
		t.Fatalf("expected DEK in srvLive, got count=%d", srvLive.EntryCount())
	}
}

func testReadAndEvictRecoverFromDyingEOF(t *testing.T) {
	ctx := context.Background()
	clk := newDetClock(time.Date(2026, 12, 15, 14, 20, 0, 0, time.UTC))
	key := offline.SessionKey{VaultID: testVaultID("eof-read-evict"), Generation: 0, DEKKeyID: "dek-e"}
	wantDEK := testDEK(0x7C)

	// Subcase 1: dying server drops conn with EOF and then disappears (ErrNotFound) -> clean miss / no-op.
	n1, _ := conc.NewNursery(context.Background())
	dGone := &scriptedShutdownDialer{
		nursery: n1,
		dialFn: func(call int, _ context.Context, _ *conc.Nursery) (io.ReadWriteCloser, error) {
			if call%2 == 1 {
				return closedPipeConn(), nil
			}
			return nil, ports.ErrNotFound
		},
	}
	cliGone, _ := agent.NewClient(dGone, 2*time.Second)
	if _, _, hit, err := cliGone.Fetch(ctx, key); err != nil || hit {
		t.Fatalf("Fetch(EOF->NotFound) = (hit=%v, err=%v), want miss", hit, err)
	}
	if unlocked, err := cliGone.Status(ctx, key); err != nil || unlocked {
		t.Fatalf("Status(EOF->NotFound) = (%v, %v), want (false, nil)", unlocked, err)
	}
	if err := cliGone.Evict(ctx, key.VaultID); err != nil {
		t.Fatalf("Evict(EOF->NotFound) = %v, want nil", err)
	}
	if err := cliGone.EvictAll(ctx); err != nil {
		t.Fatalf("EvictAll(EOF->NotFound) = %v, want nil", err)
	}
	if dGone.ensureCalls != 0 {
		t.Fatalf("read/evict must never call EnsureStarted, got %d", dGone.ensureCalls)
	}
	_ = n1.Wait()

	// Subcase 2: first dial hits dying server EOF, second dial reaches newly respawned srv2 -> Evict actually evicts srv2!
	srv2, _ := agent.NewServer(agent.ServerSpec{Clock: clk})
	defer func() { _ = srv2.Close() }()
	dSeed := newPipeDialer(t, srv2, true)
	cliSeed, _ := agent.NewClient(dSeed, 2*time.Second)
	if err := cliSeed.Store(ctx, key, wantDEK, []string{"offline"}, time.Minute); err != nil {
		t.Fatalf("seed srv2 Store: %v", err)
	}
	dSeed.Wait()

	n2, _ := conc.NewNursery(context.Background())
	var dialSeq atomic.Int32
	dSwap := &scriptedShutdownDialer{
		nursery: n2,
		dialFn: func(_ int, c context.Context, nu *conc.Nursery) (io.ReadWriteCloser, error) {
			if dialSeq.Add(1)%2 == 1 {
				return closedPipeConn(), nil
			}
			return serveOnePipeConn(c, nu, srv2)
		},
	}
	cliSwap, _ := agent.NewClient(dSwap, 2*time.Second)
	gotDEK, _, hit, err := cliSwap.Fetch(ctx, key)
	defer clear(gotDEK)
	if err != nil || !hit || !bytes.Equal(gotDEK, wantDEK) {
		t.Fatalf("Fetch(EOF->srv2) = (hit=%v, err=%v), want hit from respawned srv2", hit, err)
	}
	if err := cliSwap.Evict(ctx, key.VaultID); err != nil {
		t.Fatalf("Evict(EOF->srv2) = %v, want nil", err)
	}
	_ = n2.Wait()
	if srv2.EntryCount() != 0 {
		t.Fatalf("Evict(EOF->srv2) must evict respawned srv2, remaining=%d", srv2.EntryCount())
	}
}

type failingReadConn struct {
	readErr error
}

func (c *failingReadConn) Read([]byte) (int, error)    { return 0, c.readErr }
func (c *failingReadConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *failingReadConn) Close() error                { return nil }

func truncatedHeaderPipeConn(n *conc.Nursery) (io.ReadWriteCloser, error) {
	cEnd, sEnd := newPipePair()
	if err := n.Go(func(context.Context) error {
		defer func() { _ = sEnd.Close() }()
		var buf [256]byte
		_, _ = sEnd.Read(buf[:])
		// Write partial 4-byte header and abruptly close so readFrame returns io.ErrUnexpectedEOF.
		_, _ = sEnd.Write([]byte("XOPS"))
		return nil
	}); err != nil {
		_ = cEnd.Close()
		_ = sEnd.Close()
		return nil, err
	}
	return cEnd, nil
}

func TestAgent_EvictNonSilentFailureUnexpectedEOFAndStoreECONNRESET(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("EvictFailsOnPersistentNonTimeoutNetOpErrorWhileReadDegrades", testEvictFailsOnPersistentNetOpErr)
	t.Run("UnexpectedEOFRetriesToNotFoundAndFailsWhenPersistentOnEvict", testUnexpectedEOFRetryAndEvictFail)
	t.Run("StoreRetriesECONNRESETFromPruneStaleUnixSocket", testStoreRetriesECONNRESET)
	t.Run("EvictFailsOnWrappedErrNotFoundECONNRESET", testEvictFailsOnWrappedErrNotFoundECONNRESET)
	t.Run("EvictMasksErrNotFoundWhenCtxCancelsOnDialReset", testEvictMasksErrNotFoundWhenCtxCancelsOnDialReset)
}

func testEvictFailsOnWrappedErrNotFoundECONNRESET(t *testing.T) {
	ctx := context.Background()
	key := offline.SessionKey{VaultID: testVaultID("evict-wrapped-rst"), Generation: 0, DEKKeyID: "dek-wr"}
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Wait() }()
	// Mirror vaultagent.Transport.mapDialErr wrapping ECONNRESET/WSAECONNRESET in ports.ErrNotFound.
	wrapped := errors.Join(ports.ErrNotFound, &net.OpError{Op: "dial", Net: "unix", Err: sys.ConnResetErr()})
	var dials atomic.Int32
	d := &scriptedShutdownDialer{
		nursery: n,
		dialFn: func(int, context.Context, *conc.Nursery) (io.ReadWriteCloser, error) {
			dials.Add(1)
			return nil, wrapped
		},
	}
	cli, _ := agent.NewClient(d, 2*time.Second)
	if err := cli.EvictAtEpoch(ctx, key.VaultID, 2); err == nil {
		t.Fatal("EvictAtEpoch on wrapped ErrNotFound+ECONNRESET returned nil, want fail-closed error")
	} else if errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("EvictAtEpoch retry-exhausted error must not match ports.ErrNotFound: %v", err)
	} else if !sys.IsConnResetErr(err) {
		t.Fatalf("EvictAtEpoch retry-exhausted error must preserve conn-reset cause: %v", err)
	}
	if dials.Load() < 2 {
		t.Fatalf("expected EvictAtEpoch to retry wrapped reset error, got dials=%d", dials.Load())
	}
}

func testEvictMasksErrNotFoundWhenCtxCancelsOnDialReset(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	key := offline.SessionKey{VaultID: testVaultID("evict-cancel-dial-rst"), Generation: 0, DEKKeyID: "dek-cdr"}
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Wait() }()
	// Cancel ctx right before returning wrapped ErrNotFound+ECONNRESET so tryExchangeOnce returns retry=false.
	wrapped := errors.Join(ports.ErrNotFound, &net.OpError{Op: "dial", Net: "unix", Err: sys.ConnResetErr()})
	var dials atomic.Int32
	d := &scriptedShutdownDialer{
		nursery: n,
		dialFn: func(int, context.Context, *conc.Nursery) (io.ReadWriteCloser, error) {
			dials.Add(1)
			cancel()
			return nil, wrapped
		},
	}
	cli, err := agent.NewClient(d, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	err = cli.EvictAtEpoch(ctx, key.VaultID, 2)
	if dials.Load() != 1 {
		t.Fatalf("expected exactly 1 Dial when ctx cancels during Dial, got %d", dials.Load())
	}
	if err == nil {
		t.Fatal("EvictAtEpoch returned nil when ctx canceled on wrapped ErrNotFound+ECONNRESET, want fail-closed error")
	}
	if errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("EvictAtEpoch error must not match ports.ErrNotFound: %v", err)
	}
	if !sys.IsConnResetErr(err) {
		t.Fatalf("EvictAtEpoch error must preserve conn-reset cause: %v", err)
	}
}

func testEvictFailsOnPersistentNetOpErr(t *testing.T) {
	ctx := context.Background()
	key := offline.SessionKey{VaultID: testVaultID("evict-non-silent"), Generation: 0, DEKKeyID: "dek-ns"}

	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n.Wait() }()
	netErr := &net.OpError{Op: "read", Net: "unix", Err: errors.New("persistent peer break")}
	var dials atomic.Int32
	d := &scriptedShutdownDialer{
		nursery: n,
		dialFn: func(int, context.Context, *conc.Nursery) (io.ReadWriteCloser, error) {
			dials.Add(1)
			return &failingReadConn{readErr: netErr}, nil
		},
	}
	cli, _ := agent.NewClient(d, 2*time.Second)

	if err := cli.Evict(ctx, key.VaultID); !errors.Is(err, netErr) {
		t.Fatalf("Evict on persistent non-timeout net.OpError = %v, want %v (must NEVER silently return nil)", err, netErr)
	}
	if dials.Load() < 2 {
		t.Fatalf("expected Evict to retry with backoff before failing, got dials=%d", dials.Load())
	}
	if err := cli.EvictAll(ctx); !errors.Is(err, netErr) {
		t.Fatalf("EvictAll on persistent non-timeout net.OpError = %v, want %v", err, netErr)
	}
	// Fetch and Status MUST still degrade fail-closed to miss / false!
	if dek, stores, hit, err := cli.Fetch(ctx, key); err != nil || hit || dek != nil || stores != nil {
		t.Fatalf("Fetch on closing net.OpError = (%v, %v, %v, %v), want fail-closed miss", dek, stores, hit, err)
	}
	if unlocked, err := cli.Status(ctx, key); err != nil || unlocked {
		t.Fatalf("Status on closing net.OpError = (%v, %v), want (false, nil)", unlocked, err)
	}
}

func testUnexpectedEOFRetryAndEvictFail(t *testing.T) {
	ctx := context.Background()
	key := offline.SessionKey{VaultID: testVaultID("evict-unexpected-eof"), Generation: 0, DEKKeyID: "dek-ueof"}

	n1, _ := conc.NewNursery(context.Background())
	dRecover := &scriptedShutdownDialer{
		nursery: n1,
		dialFn: func(call int, _ context.Context, nu *conc.Nursery) (io.ReadWriteCloser, error) {
			if call%3 != 0 {
				return truncatedHeaderPipeConn(nu)
			}
			return nil, ports.ErrNotFound
		},
	}
	cliRec, _ := agent.NewClient(dRecover, 2*time.Second)
	if err := cliRec.Evict(ctx, key.VaultID); err != nil {
		t.Fatalf("Evict(ErrUnexpectedEOF x2 -> ErrNotFound) = %v, want nil", err)
	}
	if err := cliRec.EvictAll(ctx); err != nil {
		t.Fatalf("EvictAll(ErrUnexpectedEOF x2 -> ErrNotFound) = %v, want nil", err)
	}
	_ = n1.Wait()

	n2, _ := conc.NewNursery(context.Background())
	dPersist := &scriptedShutdownDialer{
		nursery: n2,
		dialFn: func(_ int, _ context.Context, nu *conc.Nursery) (io.ReadWriteCloser, error) {
			return truncatedHeaderPipeConn(nu)
		},
	}
	cliPersist, _ := agent.NewClient(dPersist, 2*time.Second)
	if err := cliPersist.Evict(ctx, key.VaultID); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("Evict(persistent ErrUnexpectedEOF) = %v, want io.ErrUnexpectedEOF", err)
	}
	if _, _, hit, err := cliPersist.Fetch(ctx, key); err != nil || hit {
		t.Fatalf("Fetch(persistent ErrUnexpectedEOF) = (hit=%v, err=%v), want fail-closed miss", hit, err)
	}
	_ = n2.Wait()
}

func testStoreRetriesECONNRESET(t *testing.T) {
	ctx := context.Background()
	clk := newDetClock(time.Date(2026, 12, 15, 16, 0, 0, 0, time.UTC))
	key := offline.SessionKey{VaultID: testVaultID("store-econnreset"), Generation: 0, DEKKeyID: "dek-rst"}
	wantDEK := testDEK(0xAB)

	srvLive, _ := agent.NewServer(agent.ServerSpec{Clock: clk})
	defer func() { _ = srvLive.Close() }()
	n, _ := conc.NewNursery(context.Background())
	defer func() { _ = n.Wait() }()

	resetErr := &net.OpError{Op: "dial", Net: "unix", Err: sys.ConnResetErr()}
	d := &scriptedShutdownDialer{
		nursery: n,
		ensureFn: func(call int) error {
			if call == 1 {
				return resetErr
			}
			return nil
		},
		dialFn: func(call int, c context.Context, nu *conc.Nursery) (io.ReadWriteCloser, error) {
			if call == 1 {
				return nil, resetErr
			}
			return serveOnePipeConn(c, nu, srvLive)
		},
	}
	cli, _ := agent.NewClient(d, 2*time.Second)
	if err := cli.Store(ctx, key, wantDEK, []string{"offline"}, time.Minute); err != nil {
		t.Fatalf("Store retrying across ECONNRESET failed: %v", err)
	}
	if srvLive.EntryCount() != 1 {
		t.Fatalf("expected DEK in srvLive after ECONNRESET retry, got count=%d", srvLive.EntryCount())
	}
}

func TestAgent_EpochBarrierRejectsDelayedStaleStoreAfterEvictAndNewerStore(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newDetClock(time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC))

	srv, err := agent.NewServer(agent.ServerSpec{Clock: clk})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()
	dialer := newPipeDialer(t, srv, true)
	defer dialer.Wait()
	cli, err := agent.NewClient(dialer, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// Keep a second vault cached so EvictAtEpoch on vaultA does not auto-exit the daemon.
	keepKey := offline.SessionKey{VaultID: testVaultID("keep-alive"), Generation: 0, DEKKeyID: "dek-keep", Epoch: 1}
	if err := cli.Store(ctx, keepKey, testDEK(0x55), []string{"keep"}, time.Minute); err != nil {
		t.Fatalf("Store(keep): %v", err)
	}

	vaultA := testVaultID("epoch-vault-a")
	keyE1 := offline.SessionKey{VaultID: vaultA, Generation: 0, DEKKeyID: "dek-a-e1", Epoch: 1}
	keyE2 := offline.SessionKey{VaultID: vaultA, Generation: 0, DEKKeyID: "dek-a-e2", Epoch: 2}
	dek1 := testDEK(0xA1)
	dek2 := testDEK(0xA2)

	// 1. Seed epoch 1 and verify Fetch matches epoch 1 only.
	if err := cli.Store(ctx, keyE1, dek1, []string{"offline"}, time.Minute); err != nil {
		t.Fatalf("Store(keyE1): %v", err)
	}
	if _, _, hit, err := cli.Fetch(ctx, keyE2); err != nil || hit {
		t.Fatalf("Fetch(keyE2) before bump = (hit=%v, err=%v), want miss", hit, err)
	}

	// 2. Simulate an in-flight buffered opStore(epoch=1) frame written BEFORE EvictAtEpoch(2),
	//    but delivered to Server.HandleConn AFTER EvictAtEpoch(2) completes!
	delayedFrame := buildRawStoreFrameV2(keyE1, dek1, []string{"offline"}, time.Minute)
	if err := cli.EvictAtEpoch(ctx, vaultA, 2); err != nil {
		t.Fatalf("EvictAtEpoch(2): %v", err)
	}
	if srv.EntryCount() != 1 {
		t.Fatalf("after EvictAtEpoch(vaultA, 2), expected only keep-alive entry (1), got %d", srv.EntryCount())
	}

	cEnd, sEnd := newPipePair()
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	if err := n.Go(func(context.Context) error {
		srv.HandleConn(ctx, sEnd)
		return nil
	}); err != nil {
		t.Fatalf("Nursery.Go: %v", err)
	}
	if _, err := cEnd.Write(delayedFrame); err != nil {
		t.Fatalf("Write(delayed opStore): %v", err)
	}
	resp, err := io.ReadAll(cEnd)
	_ = cEnd.Close()
	if err := n.Wait(); err != nil {
		t.Fatalf("Nursery.Wait: %v", err)
	}
	if err != nil || len(resp) != 15 || resp[10] != 4 {
		t.Fatalf("delayed stale opStore response = (len=%d code=%v err=%v), want statusStale(4)", len(resp), resp, err)
	}
	if srv.EntryCount() != 1 {
		t.Fatalf("delayed stale opStore must NOT resurrect vaultA in RAM, entries=%d", srv.EntryCount())
	}

	// 3. Direct Client.Store at stale epoch=1 must fail fast (no retries) with ErrVaultLocked+ErrRevisionConflict.
	var staleDials atomic.Int32
	nStale, _ := conc.NewNursery(context.Background())
	dStale := &scriptedShutdownDialer{
		nursery: nStale,
		dialFn: func(_ int, c context.Context, nu *conc.Nursery) (io.ReadWriteCloser, error) {
			staleDials.Add(1)
			return serveOnePipeConn(c, nu, srv)
		},
	}
	cliStale, _ := agent.NewClient(dStale, 2*time.Second)
	staleErr := cliStale.Store(ctx, keyE1, dek1, []string{"offline"}, time.Minute)
	_ = nStale.Wait()
	if !errors.Is(staleErr, ports.ErrVaultLocked) || !errors.Is(staleErr, ports.ErrRevisionConflict) {
		t.Fatalf("Client.Store(stale epoch=1) = %v, want ErrVaultLocked+ErrRevisionConflict", staleErr)
	}
	if staleDials.Load() != 1 {
		t.Fatalf("stale epoch rejection must NOT retry, got dials=%d", staleDials.Load())
	}

	// 4. Storing at epoch=2 succeeds, and a subsequent stale epoch=1 store must NOT overwrite it.
	if err := cli.Store(ctx, keyE2, dek2, []string{"offline"}, time.Minute); err != nil {
		t.Fatalf("Store(keyE2): %v", err)
	}
	if err := cli.Store(ctx, keyE1, dek1, []string{"offline"}, time.Minute); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("stale Store(epoch=1) over epoch=2 = %v, want ErrRevisionConflict", err)
	}
	gotDEK, _, hit, err := cli.Fetch(ctx, keyE2)
	defer clear(gotDEK)
	if err != nil || !hit || !bytes.Equal(gotDEK, dek2) {
		t.Fatalf("Fetch(keyE2) after stale attempt = (hit=%v, err=%v), want dek2 preserved", hit, err)
	}
}

func TestAgent_MinEpochBarrierRetentionTTLAndEviction(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newDetClock(time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC))
	ioTimeout := 5 * time.Second
	srv, err := agent.NewServer(agent.ServerSpec{Clock: clk, IOTimeout: ioTimeout})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()
	dialer := newPipeDialer(t, srv, true)
	defer dialer.Wait()
	cli, err := agent.NewClient(dialer, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// Keep one active vault so EvictAtEpoch does not trigger auto-exit.
	keepID := testVaultID("barrier-keep")
	if err := cli.Store(ctx, offline.SessionKey{VaultID: keepID, DEKKeyID: "k", Epoch: 1}, testDEK(0x11), []string{"s"}, time.Hour); err != nil {
		t.Fatalf("Store(keep): %v", err)
	}
	// Fill all remaining 255 minEpochs barrier slots with fresh inactive barriers.
	firstID := testVaultID("barrier-first")
	if err := cli.EvictAtEpoch(ctx, firstID, 3); err != nil {
		t.Fatalf("EvictAtEpoch(first): %v", err)
	}
	for i := range 254 {
		var id [32]byte
		id[0] = 0xEE
		binary.BigEndian.PutUint32(id[1:5], uint32(i+1))
		if err := cli.EvictAtEpoch(ctx, id, 2); err != nil {
			t.Fatalf("EvictAtEpoch(%d): %v", i, err)
		}
	}
	// While all 256 barriers are younger than ioTimeout, adding a 257th barrier must fail closed
	// rather than evicting firstID's recent barrier.
	overflowID := testVaultID("barrier-overflow")
	if err := cli.EvictAtEpoch(ctx, overflowID, 2); err == nil {
		t.Fatal("257th fresh EvictAtEpoch succeeded, want fail-closed error")
	}
	// Every active entry (including epoch=0) must reserve a minEpochs barrier slot so
	// subsequent Evict/EvictAll cannot partially wipe entries without installing barriers;
	// storing an epoch=0 vault when 256 fresh barriers exist must fail closed.
	zeroEpID := testVaultID("barrier-zero-epoch")
	if err := cli.Store(ctx, offline.SessionKey{VaultID: zeroEpID, DEKKeyID: "z", Epoch: 0}, testDEK(0x33), []string{"s"}, time.Hour); err == nil {
		t.Fatal("Store(zeroEp, epoch=0) with 256 fresh barriers succeeded, want fail-closed error")
	}
	// EvictAll updates keepID's reserved slot in-place and succeeds cleanly.
	if err := cli.EvictAll(ctx); err != nil {
		t.Fatalf("EvictAll with reserved active entry failed: %v", err)
	}
	// Restore keepID at epoch=2 (subsuming EvictAll's epoch=1 transient barrier immediately).
	if err := cli.Store(ctx, offline.SessionKey{VaultID: keepID, DEKKeyID: "k", Epoch: 2}, testDEK(0x11), []string{"s"}, time.Hour); err != nil {
		t.Fatalf("Store(keep epoch=2): %v", err)
	}
	// firstID's barrier must still block a stale epoch=1 Store.
	if err := cli.Store(ctx, offline.SessionKey{VaultID: firstID, DEKKeyID: "f", Epoch: 1}, testDEK(0x22), []string{"s"}, time.Minute); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("stale Store(firstID, epoch=1) = %v, want ErrRevisionConflict", err)
	}
	// Once clock advances past ioTimeout, the oldest expired inactive barrier is evicted cleanly.
	clk.Advance(ioTimeout + time.Millisecond)
	if err := cli.EvictAtEpoch(ctx, overflowID, 2); err != nil {
		t.Fatalf("EvictAtEpoch(overflow) after ioTimeout = %v, want nil", err)
	}
}

func buildRawStoreFrameV2(key offline.SessionKey, dek []byte, stores []string, idleTTL time.Duration) []byte {
	size := 32 + 8 + 8 + 2 + len(key.DEKKeyID) + 32 + 8 + 2
	for _, s := range stores {
		size += 2 + len(s)
	}
	buf := make([]byte, size)
	pos := 0
	pos += copy(buf[pos:], key.VaultID[:])
	binary.BigEndian.PutUint64(buf[pos:pos+8], key.Generation)
	pos += 8
	binary.BigEndian.PutUint64(buf[pos:pos+8], key.Epoch)
	pos += 8
	binary.BigEndian.PutUint16(buf[pos:pos+2], uint16(len(key.DEKKeyID)))
	pos += 2
	pos += copy(buf[pos:], key.DEKKeyID)
	pos += copy(buf[pos:], dek)
	binary.BigEndian.PutUint64(buf[pos:pos+8], uint64(idleTTL/time.Millisecond))
	pos += 8
	binary.BigEndian.PutUint16(buf[pos:pos+2], uint16(len(stores)))
	pos += 2
	for _, s := range stores {
		binary.BigEndian.PutUint16(buf[pos:pos+2], uint16(len(s)))
		pos += 2
		pos += copy(buf[pos:], s)
	}
	return buildRawFrame(agent.ProtocolMagic, agent.ProtocolVersion, 1, buf)
}
