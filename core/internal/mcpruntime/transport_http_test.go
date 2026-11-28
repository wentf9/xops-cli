package mcpruntime

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

func TestCheckLoopbackHostName_PreservesPolicyMessage(t *testing.T) {
	err := checkLoopbackHostName("8.8.8.8")
	if !errors.Is(err, ErrNonLoopbackAddress) {
		t.Fatalf("非回环主机期望 ErrNonLoopbackAddress，实际=%v", err)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != domi18n.KeyMCPNonLoopbackHost {
		t.Fatalf("ErrorID 期望 %q，实际 ok=%v id=%q", domi18n.KeyMCPNonLoopbackHost, ok, id)
	}
	if !strings.Contains(err.Error(), "127.0.0.1 / ::1 / localhost") || !strings.Contains(err.Error(), "8.8.8.8") {
		t.Fatalf("错误文本必须保留回环策略说明与主机地址，实际=%q", err.Error())
	}
}

func TestValidateHTTPBindPolicy_FailClosedNonLoopbackRequiresTokenVerifier(t *testing.T) {
	if err := validateHTTPBindPolicy("127.0.0.1:8080", false, false); err != nil {
		t.Fatalf("回环地址默认应放行，实际=%v", err)
	}
	if err := validateHTTPBindPolicy("localhost:8080", false, false); err != nil {
		t.Fatalf("localhost 默认应放行，实际=%v", err)
	}
	if err := validateHTTPBindPolicy("[::1]:8080", false, false); err != nil {
		t.Fatalf("IPv6 回环默认应放行，实际=%v", err)
	}
	for _, addr := range []string{"0.0.0.0:8080", "[::]:8080", ":8080", "10.0.0.5:8080"} {
		if err := validateHTTPBindPolicy(addr, false, false); !errors.Is(err, ErrNonLoopbackAddress) {
			t.Fatalf("未放行非回环 %q 期望 ErrNonLoopbackAddress，实际=%v", addr, err)
		}
		if err := validateHTTPBindPolicy(addr, false, true); !errors.Is(err, ErrNonLoopbackAddress) {
			t.Fatalf("未设 AllowNonLoopbackHTTP 时 %q 即使有 TokenVerifier 仍应返回 ErrNonLoopbackAddress，实际=%v", addr, err)
		}
		if err := validateHTTPBindPolicy(addr, true, false); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("非回环 %q 且缺 TokenVerifier 必须 fail-closed 返回 ErrInvalidConfig，实际=%v", addr, err)
		}
		if err := validateHTTPBindPolicy(addr, true, true); err != nil {
			t.Fatalf("非回环 %q 且已配 TokenVerifier 应放行，实际=%v", addr, err)
		}
	}
	if err := validateHTTPBindPolicy("127.0.0.1:8080", true, false); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("AllowNonLoopbackHTTP=true 且缺 TokenVerifier 即使监听回环也须 fail-closed，实际=%v", err)
	}
}

// TestHTTPConnTracker_ConcurrentEnterHandlerAndDrain 验证互斥门控的 EnterHandler 与幂等 Drain 并发竞争下：
// 永不触发 WaitGroup Add/Wait panic 或 DATA RACE，且 Drain 置位后新请求一律返回 503 且绝不进入 baseHandler。
func TestHTTPConnTracker_ConcurrentEnterHandlerAndDrain(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	for range 25 {
		runHTTPConnTrackerDrainRound(t, ctx)
	}
}

func runHTTPConnTrackerDrainRound(t *testing.T, ctx context.Context) {
	t.Helper()
	tracker := newHTTPConnTracker()
	var (
		drained    atomic.Bool
		lateInvoke atomic.Bool
		baseCalls  atomic.Int64
	)
	wrapped := wrapDrainingHTTPHandler(tracker, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if drained.Load() {
			lateInvoke.Store(true)
		}
		baseCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))

	start := make(chan struct{})
	if err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if err := spawnTrackerHandlerStorm(n, start, wrapped); err != nil {
			return err
		}
		if err := spawnConcurrentDrainers(n, start, tracker); err != nil {
			return err
		}
		close(start)
		return nil
	}); err != nil {
		t.Fatalf("并发 EnterHandler/Drain 压测失败: %v", err)
	}

	// Drain 返回后设置已排空标志，校验滞后请求必须返回 503 且绝不可触碰 baseHandler。
	drained.Store(true)
	assertPostDrainRejected(t, tracker, wrapped, &baseCalls, &lateInvoke)
}

func spawnTrackerHandlerStorm(n *conc.Nursery, start <-chan struct{}, h http.Handler) error {
	for range 12 {
		if err := n.Go(func(context.Context) error {
			<-start
			for range 40 {
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", nil)
				h.ServeHTTP(rec, req)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func spawnConcurrentDrainers(n *conc.Nursery, start <-chan struct{}, tracker *httpConnTracker) error {
	for range 3 {
		if err := n.Go(func(context.Context) error {
			<-start
			tracker.Drain()
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func assertPostDrainRejected(
	t *testing.T,
	tracker *httpConnTracker,
	wrapped http.Handler,
	baseCalls *atomic.Int64,
	lateInvoke *atomic.Bool,
) {
	t.Helper()
	before := baseCalls.Load()
	if tracker.EnterHandler() {
		t.Fatal("Drain 返回后 EnterHandler 必须返回 false")
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", nil)
	wrapped.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "server_closed") {
		t.Fatalf("draining 后请求期望 503 server_closed，实际 code=%d body=%q", rec.Code, rec.Body.String())
	}
	if baseCalls.Load() != before || lateInvoke.Load() {
		t.Fatalf("draining 完成后严禁再进入 baseHandler: before=%d after=%d late=%v", before, baseCalls.Load(), lateInvoke.Load())
	}
	tracker.Drain()
}
