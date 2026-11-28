package mcpruntime_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime"
	"github.com/wentf9/xops-cli/core/internal/sim"
)

// TestMCPRuntime_ServeHTTPListener_ForcedCloseDrainsHangingConnsAndSSE 验证极短 HTTPShutdownTimeout 下：
// 挂起的半包 HTTP POST 请求与开启的 SSE 长连接在 Shutdown 超时后经 Close() 强制断开并完全排空，
// 返回后立刻调用 secret.Verifier.Wipe() 无数据竞争且 goleak.VerifyNone 零残留协程。
func TestMCPRuntime_ServeHTTPListener_ForcedCloseDrainsHangingConnsAndSSE(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	const tok = "shutdown-drain-secret-token-42"
	verifier := newSecretVerifier(t, tok)

	srv, cleanupBase := newShortShutdownHTTPServer(t, 25*time.Millisecond, func(_ context.Context, presented []byte) (bool, error) {
		return verifier.VerifyBytes(presented), nil
	})
	defer cleanupBase()

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	requireNoErr(t, err, "Listen")
	addr := ln.Addr().String()

	n, err := conc.NewNursery(ctx)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("NewNursery: %v", err)
	}
	if err := n.Go(func(runCtx context.Context) error {
		return srv.ServeHTTPListener(runCtx, ln)
	}); err != nil {
		_ = ln.Close()
		_ = n.Close()
		t.Fatalf("Nursery.Go: %v", err)
	}

	// 1. 建立正常会话并开启长驻 SSE 连接。
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	sid := mustInitHTTPSession(t, ctx, client, "http://"+addr+"/mcp", tok)
	sseResp := mustOpenSSEStream(t, ctx, client, "http://"+addr+"/mcp", tok, sid)
	defer func() {
		_, _ = io.Copy(io.Discard, sseResp.Body)
		_ = sseResp.Body.Close()
	}()

	// 2. 通过裸 TCP 发送未完成 POST Body，使服务端 handler 阻塞于 readBoundedHTTPBody，强制触发 Shutdown 超时回退 Close()。
	var d net.Dialer
	rawConn, err := d.DialContext(ctx, "tcp", addr)
	requireNoErr(t, err, "Dial hanging client")
	defer func() { _ = rawConn.Close() }()
	partial := "POST /mcp HTTP/1.1\r\nHost: " + addr + "\r\nContent-Type: application/json\r\n" +
		"Authorization: Bearer " + tok + "\r\nContent-Length: 4096\r\n\r\n{\"jsonrpc\":\"2.0\""
	_, err = io.WriteString(rawConn, partial)
	requireNoErr(t, err, "Write partial request")

	// 给服务端短暂窗口受理连接进入 Handler 后立刻停机。
	closeDone := make(chan error, 1)
	if err := n.Go(func(c context.Context) error {
		closeDone <- srv.Close(c)
		return nil
	}); err != nil {
		t.Fatalf("Nursery.Go(Close): %v", err)
	}
	select {
	case cErr := <-closeDone:
		requireNoErr(t, cErr, "Server.Close")
	case <-time.After(3 * time.Second):
		t.Fatal("Server.Close 在挂起连接场景下未在有界时间内返回")
	}
	requireNoErr(t, n.Close(), "Nursery.Close")

	// LIFO 安全断言：Close() 返回后立即 Wipe() 绝不得与任何残留 handler/conn 发生数据竞争。
	verifier.Wipe()
}

// TestMCPRuntime_ServeHTTPListener_ConcurrentHandlerEnterAndForcedDrainRace 在 -race 下反复并发冲击
// 正常请求、慢请求与强制超时 Close()/Drain()，验证无 WaitGroup panic、无 DATA RACE，
// 且 ServeHTTPListener 排空返回后绝不再调用 TokenVerifier（保障 LIFO Wipe 内存安全与 0 goleak）。
func TestMCPRuntime_ServeHTTPListener_ConcurrentHandlerEnterAndForcedDrainRace(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	for range 6 {
		runForcedDrainStressRound(t, ctx)
	}
}

func runForcedDrainStressRound(t *testing.T, ctx context.Context) {
	t.Helper()
	const tok = "drain-race-stress-token-99"
	verifier := newSecretVerifier(t, tok)
	var (
		wiped          atomic.Bool
		verifyAfterEnd atomic.Bool
	)
	srv, cleanupBase := newShortShutdownHTTPServer(t, 5*time.Millisecond, func(_ context.Context, presented []byte) (bool, error) {
		if wiped.Load() {
			verifyAfterEnd.Store(true)
		}
		return verifier.VerifyBytes(presented), nil
	})
	defer cleanupBase()

	addr, serveDone, closeNursery := startStressHTTPServer(t, ctx, srv)
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	_ = mustInitHTTPSession(t, ctx, client, "http://"+addr+"/mcp", tok)

	rawConn := dialPartialHangingPost(ctx, addr, tok)
	runConcurrentTrafficAndClose(t, ctx, client, "http://"+addr+"/mcp", tok, srv)
	if rawConn != nil {
		_ = rawConn.Close()
	}
	<-serveDone
	closeNursery()

	// 停机排空完成后立即置位 wiped 并清零 Verifier，严禁任何迟到处理器继续进入 baseHandler/TokenVerifier。
	wiped.Store(true)
	verifier.Wipe()
	if verifyAfterEnd.Load() {
		t.Fatal("ServeHTTPListener 排空返回后仍发生 TokenVerifier 调用")
	}
}

func startStressHTTPServer(t *testing.T, ctx context.Context, srv *mcpruntime.Server) (string, <-chan struct{}, func()) {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	requireNoErr(t, err, "Listen")
	addr := ln.Addr().String()

	serveDone := make(chan struct{})
	n, err := conc.NewNursery(ctx)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("NewNursery: %v", err)
	}
	if gErr := n.Go(func(runCtx context.Context) error {
		defer close(serveDone)
		_ = srv.ServeHTTPListener(runCtx, ln)
		return nil
	}); gErr != nil {
		_ = ln.Close()
		_ = n.Close()
		t.Fatalf("Nursery.Go(Serve): %v", gErr)
	}
	return addr, serveDone, func() { requireNoErr(t, n.Close(), "Nursery.Close") }
}

func dialPartialHangingPost(ctx context.Context, addr, tok string) net.Conn {
	var d net.Dialer
	rawConn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil
	}
	_, _ = io.WriteString(rawConn, "POST /mcp HTTP/1.1\r\nHost: "+addr+"\r\nContent-Type: application/json\r\nAuthorization: Bearer "+tok+"\r\nContent-Length: 4096\r\n\r\n{\"jsonrpc\":\"2.0\"")
	return rawConn
}

func runConcurrentTrafficAndClose(t *testing.T, ctx context.Context, client *http.Client, url, tok string, srv *mcpruntime.Server) {
	t.Helper()
	reqCtx, cancelReqs := context.WithCancel(ctx)
	defer cancelReqs()
	err := conc.RunWait(ctx, func(_ context.Context, storm *conc.Nursery) error {
		for range 8 {
			if gErr := storm.Go(func(context.Context) error {
				blastInitRequests(reqCtx, client, url, tok)
				return nil
			}); gErr != nil {
				return gErr
			}
		}
		return storm.Go(func(c context.Context) error {
			_ = srv.Close(c)
			cancelReqs()
			return nil
		})
	})
	requireNoErr(t, err, "concurrent traffic and close")
}

func blastInitRequests(ctx context.Context, client *http.Client, url, tok string) {
	const body = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`
	for range 12 {
		if ctx.Err() != nil {
			return
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}
}

func newShortShutdownHTTPServer(
	t *testing.T,
	shutdownTimeout time.Duration,
	verify func(ctx context.Context, token []byte) (bool, error),
) (*mcpruntime.Server, func()) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261129)
	bus, err := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 64})
	requireNoErr(t, err, "NewSystemBus")
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	requireNoErr(t, err, "NewSinkFromEntropy")
	scopedFS := sim.NewSimScopedRootFS(clk)
	transferRoot, err := pathalg.ParseLocalDir("/sandbox/transfers")
	requireNoErr(t, err, "ParseLocalDir")
	requireNoErr(t, scopedFS.EnsureRoot(transferRoot, 0o700), "EnsureRoot")
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackDeny,
	})
	requireNoErr(t, err, "NewGuardrailPolicy")
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink,
		Reconciler: cluster, Clock: clk, Entropy: rng.Fork(), SystemBus: bus,
	})
	requireNoErr(t, err, "NewGate")
	srv, err := mcpruntime.NewServer(mcpruntime.ServerConfig{
		Gate: g, ReconcileAudits: g.ReconcileCrashedAudits, ScopedFS: scopedFS,
		TransferRoot: algebraic.Some(transferRoot), Clock: clk, Entropy: rng.Fork(), SystemBus: bus,
		TokenVerifier:       verify,
		HTTPShutdownTimeout: algebraic.Some(algebraic.FromStdDuration(shutdownTimeout)),
	})
	requireNoErr(t, err, "NewServer")
	return srv, func() {
		_ = sink.Close()
		bus.Close()
	}
}

func mustInitHTTPSession(t *testing.T, ctx context.Context, client *http.Client, url, tok string) string {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	requireNoErr(t, err, "NewRequest(init)")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := client.Do(req)
	requireNoErr(t, err, "POST /mcp initialize")
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	sid := resp.Header.Get("Mcp-Session-Id")
	if resp.StatusCode != http.StatusOK || sid == "" {
		t.Fatalf("initialize 失败: status=%d sid=%q", resp.StatusCode, sid)
	}
	return sid
}

func mustOpenSSEStream(t *testing.T, ctx context.Context, client *http.Client, url, tok, sid string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	requireNoErr(t, err, "NewRequest(SSE)")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Mcp-Session-Id", sid)
	resp, err := client.Do(req)
	requireNoErr(t, err, "GET /mcp SSE")
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		t.Fatalf("GET /mcp SSE 期望 200，实际=%d", resp.StatusCode)
	}
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	requireNoErr(t, err, "Read SSE connected line")
	if !strings.Contains(line, "connected") {
		_ = resp.Body.Close()
		t.Fatalf("SSE 首行异常: %q", line)
	}
	return resp
}
