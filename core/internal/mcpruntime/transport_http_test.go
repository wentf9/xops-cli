package mcpruntime

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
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

func TestRejectUnsupportedApprovalHeader_ADR023(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name   string
		method string
		header string
		val    string
	}{
		{"put_json_approval", http.MethodPut, "X-Xops-Approval", `{"verdict":"allow"}`},
		{"post_token_approval", http.MethodPost, "X-Xops-Approval", "allow-token"},
		{"get_lowercase_header", http.MethodGet, "x-xops-approval", "secret-should-not-echo\x1b[31m"},
	} {
		assertUnsupportedApprovalHeaderRejected(t, tc.name, tc.method, tc.header, tc.val)
	}

	for _, val := range []string{"", "   \t  "} {
		req := httptest.NewRequest(http.MethodPut, "http://127.0.0.1/transfers/op-1/stream", nil)
		if val != "" {
			req.Header.Set("X-Xops-Approval", val)
		}
		rec := httptest.NewRecorder()
		if rejectUnsupportedApprovalHeader(rec, req) || rec.Body.Len() != 0 {
			t.Fatalf("空或纯空白 X-Xops-Approval(%q) 不得拦截: body=%s", val, rec.Body.String())
		}
	}

	var zeroBinding tools.TransferBinding
	base := mcpTransferCallBase(zeroBinding)
	if base.Approver == nil || base.Approver.CanApprove() || base.Privilege.PromptMode != ports.PrivilegePromptDeny {
		t.Fatalf("mcpTransferCallBase 必须恒配 DeniedApprovalPort 且 PromptMode=Deny: %+v", base)
	}
}

func assertUnsupportedApprovalHeaderRejected(t *testing.T, name, method, header, val string) {
	t.Helper()
	req := httptest.NewRequest(method, "http://127.0.0.1/transfers/op-1/stream", nil)
	req.Header.Set(header, val)
	rec := httptest.NewRecorder()
	if !rejectUnsupportedApprovalHeader(rec, req) || rec.Code != http.StatusBadRequest {
		t.Fatalf("%s 期望拦截返回 400 Bad Request，实际=%d body=%s", name, rec.Code, rec.Body.String())
	}
	var payload protocol.ToolErrorPayload
	if err := jsonv2.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("%s 解析响应 JSON 失败: %v body=%s", name, err, rec.Body.String())
	}
	if payload.Code != "invalid_header" || payload.Retryable || !strings.Contains(payload.Message, "X-Xops-Approval") {
		t.Fatalf("%s 错误载荷失配: %+v", name, payload)
	}
	if strings.Contains(rec.Body.String(), "secret-should-not-echo") || strings.Contains(rec.Body.String(), "verdict") {
		t.Fatalf("%s 不得回显原始请求头内容: %s", name, rec.Body.String())
	}
}

func TestWriteClassifiedHTTPError_ADR023ApprovalMappings(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"channel_unavailable", ports.ErrApprovalChannelUnavailable, http.StatusPreconditionRequired, "elicitation_unsupported"},
		{"approval_required", gate.ErrApprovalRequired, http.StatusPreconditionRequired, "elicitation_unsupported"},
		{"approval_canceled", gate.ErrApprovalCanceled, http.StatusForbidden, "approval_canceled"},
		{"approval_expired", gate.ErrApprovalExpired, http.StatusForbidden, "approval_expired"},
		{"approval_rejected", gate.ErrApprovalRejected, http.StatusForbidden, "approval_rejected"},
		{"scope_escalated", gate.ErrScopeEscalated, http.StatusForbidden, "scope_escalated"},
		{"escalation_scope_changed", ucsess.ErrEscalationScopeChanged, http.StatusForbidden, "scope_escalated"},
		{"approval_queue_full", gate.ErrPendingLimitExceeded, http.StatusForbidden, "approval_queue_full"},
	} {
		rec := httptest.NewRecorder()
		writeClassifiedHTTPError(rec, tc.err)
		if rec.Code != tc.wantStatus {
			t.Fatalf("%s 状态码失配: got=%d want=%d body=%s", tc.name, rec.Code, tc.wantStatus, rec.Body.String())
		}
		var payload protocol.ToolErrorPayload
		if err := jsonv2.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("%s 解析 JSON 失败: %v", tc.name, err)
		}
		if payload.Code != tc.wantCode {
			t.Fatalf("%s 子码失配: got=%q want=%q", tc.name, payload.Code, tc.wantCode)
		}
		if strings.Contains(rec.Body.String(), "approval_challenge") {
			t.Fatalf("%s 载荷不得包含已删除的 approval_challenge: %s", tc.name, rec.Body.String())
		}
	}
}

func TestServerOnGateHalted_DefensiveNilRegistry(t *testing.T) {
	defer goleak.VerifyNone(t)
	s := &Server{valid: true}
	s.OnGateHalted(gate.ErrGateHalted)
}
