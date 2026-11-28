package mcpruntime_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime"
)

func TestMCPRuntime_HTTPAuthSlotsPreventSSEStarvationAndBoundConcurrency(t *testing.T) {
	defer goleak.VerifyNone(t)
	const validToken = "sse-concurrency-bearer-token-12345"
	verifier := newSecretVerifier(t, validToken)

	var gateSlow atomic.Bool
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	enteredCh := make(chan struct{}, 8)
	releaseCh := make(chan struct{})

	srv, cleanup := newAuthTestServer(t, authRigOpts{
		maxAuthConcurrency: 2,
		maxHTTPSessions:    16,
		tokenVerifier: func(ctx context.Context, tok []byte) (bool, error) {
			cur := inFlight.Add(1)
			updateAtomicMax(&maxInFlight, cur)
			defer inFlight.Add(-1)
			if gateSlow.Load() {
				enteredCh <- struct{}{}
				select {
				case <-releaseCh:
				case <-ctx.Done():
					return false, ctx.Err()
				}
			}
			return verifier.VerifyBytes(tok), nil
		},
	})
	defer cleanup()

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	requireNoErr(t, err, "Listen")
	baseURL := "http://" + ln.Addr().String()
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}

	srvCtx, stopSrv := context.WithCancel(context.Background())
	defer stopSrv()

	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(_ context.Context) error { return srv.ServeHTTPListener(srvCtx, ln) }); err != nil {
			return err
		}
		return n.Go(func(_ context.Context) error {
			defer func() { _ = srv.Close(context.Background()) }()
			sid := mustInitBearerSession(t, client, baseURL, validToken)
			assertSSEStreamsDoNotStarveAuth(t, client, baseURL, validToken, sid)
			assertAuthSlotsBoundConcurrencyAndCancel(t, srv, client, baseURL, validToken, sid, &gateSlow, &maxInFlight, enteredCh, releaseCh)
			return nil
		})
	})
	requireNoErr(t, runErr, "ServeHTTPListener concurrency test")
}

func updateAtomicMax(dst *atomic.Int32, candidate int32) {
	for {
		old := dst.Load()
		if candidate <= old || dst.CompareAndSwap(old, candidate) {
			return
		}
	}
}

func mustInitBearerSession(t *testing.T, client *http.Client, baseURL, token string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`))
	requireNoErr(t, err, "NewRequest init")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	requireNoErr(t, err, "Do init")
	defer func() { _ = resp.Body.Close() }()
	sid := resp.Header.Get("Mcp-Session-Id")
	if resp.StatusCode != http.StatusOK || sid == "" {
		t.Fatalf("Bearer initialize 失败: status=%d sid=%q", resp.StatusCode, sid)
	}
	return sid
}

func assertSSEStreamsDoNotStarveAuth(t *testing.T, client *http.Client, baseURL, token, sid string) {
	t.Helper()
	// 同时建立 6 条长驻 SSE 流（3 倍于 MaxAuthConcurrency=2），校验鉴权槽立即归还且不饿死常规请求。
	sseCtx, cancelSSE := context.WithCancel(context.Background())
	defer cancelSSE()
	streams := make([]io.ReadCloser, 0, 6)
	defer func() {
		cancelSSE()
		for _, body := range streams {
			_ = body.Close()
		}
	}()
	for i := range 6 {
		req, err := http.NewRequestWithContext(sseCtx, http.MethodGet, baseURL+"/mcp", nil)
		requireNoErr(t, err, "NewRequest SSE")
		req.Header.Set("Mcp-Session-Id", sid)
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		requireNoErr(t, err, fmt.Sprintf("Do SSE #%d", i))
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			t.Fatalf("SSE #%d 期望 200，实际=%d", i, resp.StatusCode)
		}
		line, rErr := bufio.NewReader(resp.Body).ReadString('\n')
		requireNoErr(t, rErr, "ReadString SSE connected")
		if !strings.HasPrefix(line, ": connected") {
			_ = resp.Body.Close()
			t.Fatalf("SSE #%d 首帧失配: %q", i, line)
		}
		streams = append(streams, resp.Body)
	}
	// 6 条 SSE 全部保持打开期间，认证 POST /mcp 与免鉴权 /healthz 均必须畅通返回 200。
	for i := range 4 {
		pingReq, err := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
		requireNoErr(t, err, "NewRequest ping")
		pingReq.Header.Set("Content-Type", "application/json")
		pingReq.Header.Set("Mcp-Session-Id", sid)
		pingReq.Header.Set("Authorization", "Bearer "+token)
		pingResp, err := client.Do(pingReq)
		requireNoErr(t, err, fmt.Sprintf("Do ping #%d under SSE", i))
		_ = pingResp.Body.Close()
		if pingResp.StatusCode != http.StatusOK {
			t.Fatalf("SSE 并发下 POST /mcp ping #%d 期望 200，实际=%d", i, pingResp.StatusCode)
		}
	}
	hResp, err := client.Get(baseURL + "/healthz")
	requireNoErr(t, err, "GET /healthz under SSE")
	_ = hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK {
		t.Fatalf("SSE 并发下 /healthz 期望 200，实际=%d", hResp.StatusCode)
	}
}

func assertAuthSlotsBoundConcurrencyAndCancel(
	t *testing.T,
	srv *mcpruntime.Server,
	client *http.Client,
	baseURL, token, sid string,
	gateSlow *atomic.Bool,
	maxInFlight *atomic.Int32,
	enteredCh <-chan struct{},
	releaseCh chan struct{},
) {
	t.Helper()
	maxInFlight.Store(0)
	gateSlow.Store(true)
	defer gateSlow.Store(false)

	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		// 发起 3 个并发认证请求：前 2 个占满全部 2 个鉴权槽，第 3 个排队等待释放后成功且绝不突破上限。
		for range 3 {
			if gErr := n.Go(func(_ context.Context) error {
				return doBearerPingStatus(client, baseURL, token, sid, http.StatusOK)
			}); gErr != nil {
				return gErr
			}
		}
		return n.Go(func(_ context.Context) error {
			defer close(releaseCh)
			<-enteredCh
			<-enteredCh

			// 鉴权槽满载期间，/healthz 不受阻塞立即返回 200。
			hResp, hErr := client.Get(baseURL + "/healthz")
			if hErr != nil {
				return hErr
			}
			_ = hResp.Body.Close()
			if hResp.StatusCode != http.StatusOK {
				return fmt.Errorf("/healthz status=%d", hResp.StatusCode)
			}
			// 服务端侧 acquireAuthSlot 遇到已取消 ctx 立即返回 503 且绝不阻塞或泄露槽位。
			canceledCtx, cancel := context.WithCancel(context.Background())
			cancel()
			req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"ping"}`)).WithContext(canceledCtx)
			req.Host = "127.0.0.1:8080"
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Mcp-Session-Id", sid)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusServiceUnavailable {
				return fmt.Errorf("已取消请求等待鉴权槽期望 503，实际=%d body=%s", rec.Code, rec.Body.String())
			}
			return nil
		})
	})
	requireNoErr(t, err, "bounded auth slot test")
	if got := maxInFlight.Load(); got > 2 {
		t.Fatalf("TokenVerifier 并发数突破 MaxAuthConcurrency=2: max=%d", got)
	}
}

func doBearerPingStatus(client *http.Client, baseURL, token, sid string, want int) error {
	req, err := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":5,"method":"ping"}`))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", sid)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != want {
		return fmt.Errorf("POST /mcp ping status=%d want=%d", resp.StatusCode, want)
	}
	return nil
}
