package mcpruntime_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type fakeAddrListener struct {
	addr   net.Addr
	closed atomic.Bool
}

func (l *fakeAddrListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (l *fakeAddrListener) Close() error              { l.closed.Store(true); return nil }
func (l *fakeAddrListener) Addr() net.Addr            { return l.addr }

type staticAddr string

func (a staticAddr) Network() string { return "tcp" }
func (a staticAddr) String() string  { return string(a) }

func newSecretVerifier(t *testing.T, token string) *secret.Verifier {
	t.Helper()
	var key [sha256.Size]byte
	for i := range key {
		key[i] = byte(i + 17)
	}
	var v *secret.Verifier
	err := secret.WithBytes([]byte(token), func(box *secret.SecretBox) error {
		var vErr error
		v, vErr = secret.NewVerifier(key, box)
		return vErr
	})
	requireNoErr(t, err, "secret.NewVerifier")
	t.Cleanup(v.Wipe)
	return v
}

type authRigOpts struct {
	allowNonLoopback   bool
	tokenVerifier      func(ctx context.Context, token []byte) (bool, error)
	publicURL          string
	maxAuthConcurrency int
	maxHTTPSessions    int
}

func newAuthTestServer(t *testing.T, opts authRigOpts) (*mcpruntime.Server, func()) {
	t.Helper()
	srv, cleanup, err := tryNewAuthTestServer(t, opts)
	requireNoErr(t, err, "mcpruntime.NewServer")
	return srv, cleanup
}

func tryNewAuthTestServer(t *testing.T, opts authRigOpts) (*mcpruntime.Server, func(), error) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261128)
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
	})
	requireNoErr(t, err, "NewGuardrailPolicy")
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink,
		Reconciler: cluster, Clock: clk, Entropy: rng.Fork(), SystemBus: bus,
	})
	requireNoErr(t, err, "NewGate")

	cleanupBase := func() {
		_ = sink.Close()
		bus.Close()
	}
	srv, srvErr := mcpruntime.NewServer(mcpruntime.ServerConfig{
		Gate:                 g,
		ReconcileAudits:      g.ReconcileCrashedAudits,
		ScopedFS:             scopedFS,
		TransferRoot:         algebraic.Some(transferRoot),
		Clock:                clk,
		Entropy:              rng.Fork(),
		SystemBus:            bus,
		AllowNonLoopbackHTTP: opts.allowNonLoopback,
		TokenVerifier:        opts.tokenVerifier,
		PublicURL:            opts.publicURL,
		MaxAuthConcurrency:   opts.maxAuthConcurrency,
		MaxHTTPSessions:      opts.maxHTTPSessions,
	})
	if srvErr != nil {
		cleanupBase()
		return nil, func() {}, srvErr
	}
	return srv, func() {
		_ = srv.Close(context.Background())
		cleanupBase()
	}, nil
}

func TestMCPRuntime_NonLoopbackAndConfigFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	if _, _, err := tryNewAuthTestServer(t, authRigOpts{allowNonLoopback: true}); !errors.Is(err, mcpruntime.ErrInvalidConfig) {
		t.Fatalf("非回环无 TokenVerifier 期望 ErrInvalidConfig，实际=%v", err)
	}
	for _, badCap := range []int{-1, 4097} {
		if _, _, err := tryNewAuthTestServer(t, authRigOpts{maxAuthConcurrency: badCap}); !errors.Is(err, mcpruntime.ErrInvalidConfig) {
			t.Fatalf("非法 MaxAuthConcurrency=%d 期望 ErrInvalidConfig，实际=%v", badCap, err)
		}
	}
	for _, badURL := range []string{
		"ftp://mcp.example.com", "https://user:pass@mcp.example.com", "https://mcp.example.com/subpath",
		"https://mcp.example.com?token=1", "https://mcp.example.com#frag", "https://*.example.com",
		"https://mcp.example.com:99999", "https://mcp.example.com:", "https://mcp.example.com\n",
	} {
		if _, _, err := tryNewAuthTestServer(t, authRigOpts{publicURL: badURL}); !errors.Is(err, mcpruntime.ErrInvalidConfig) {
			t.Fatalf("非法 PublicURL=%q 期望 ErrInvalidConfig，实际=%v", badURL, err)
		}
	}
	assertPublicURLAllowlistAndNonLoopbackListener(t, ctx)
}

func assertPublicURLAllowlistAndNonLoopbackListener(t *testing.T, ctx context.Context) {
	t.Helper()
	verifier := newSecretVerifier(t, "pub-url-valid-token-0123456789")
	srv, cleanup := newAuthTestServer(t, authRigOpts{
		allowNonLoopback: true,
		publicURL:        "https://MCP.Example.COM:443/",
		tokenVerifier: func(_ context.Context, tok []byte) (bool, error) {
			return verifier.VerifyBytes(tok), nil
		},
	})
	defer cleanup()
	if got := srv.PublicURL(); got != "https://mcp.example.com" {
		t.Fatalf("PublicURL 规范化失配: got=%q", got)
	}
	_, err := srv.Prepare(ctx)
	requireNoErr(t, err, "Prepare")

	req := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/healthz", nil)
	req.Host = "mcp.example.com"
	req.Header.Set("Origin", "https://mcp.example.com")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PublicURL 派生 Host/Origin 应放行 /healthz，实际=%d body=%s", rec.Code, rec.Body.String())
	}

	loopSrv, loopCleanup := newAuthTestServer(t, authRigOpts{})
	defer loopCleanup()
	for _, addr := range []string{"0.0.0.0:18080", "[::]:18080", "10.20.30.40:18080"} {
		ln := &fakeAddrListener{addr: staticAddr(addr)}
		if err := loopSrv.ServeHTTPListener(ctx, ln); !errors.Is(err, mcpruntime.ErrNonLoopbackAddress) || !ln.closed.Load() {
			t.Fatalf("ServeHTTPListener(%s) 期望 ErrNonLoopbackAddress 并关闭监听器: err=%v closed=%v", addr, err, ln.closed.Load())
		}
	}
	for _, addr := range []string{"0.0.0.0:0", "[::]:0", ":0"} {
		if err := loopSrv.ListenAndServeHTTP(ctx, addr); !errors.Is(err, mcpruntime.ErrNonLoopbackAddress) {
			t.Fatalf("ListenAndServeHTTP(%s) 无 TokenVerifier 期望 ErrNonLoopbackAddress，实际=%v", addr, err)
		}
		if ln, err := loopSrv.ListenHTTP(ctx, addr); !errors.Is(err, mcpruntime.ErrNonLoopbackAddress) || ln != nil {
			if ln != nil {
				_ = ln.Close()
			}
			t.Fatalf("ListenHTTP(%s) 无 TokenVerifier 期望 ErrNonLoopbackAddress，实际 ln=%v err=%v", addr, ln, err)
		}
	}
	boundLn, err := loopSrv.ListenHTTP(ctx, "127.0.0.1:0")
	requireNoErr(t, err, "ListenHTTP loopback")
	if boundLn == nil || strings.HasSuffix(boundLn.Addr().String(), ":0") {
		if boundLn != nil {
			_ = boundLn.Close()
		}
		t.Fatalf("ListenHTTP(127.0.0.1:0) 应返回已分配端口的监听器，实际=%v", boundLn)
	}
	_ = boundLn.Close()
	var nilSrv *mcpruntime.Server
	if _, err := nilSrv.ListenHTTP(ctx, "127.0.0.1:0"); !errors.Is(err, mcpruntime.ErrServerNotInitialized) {
		t.Fatalf("nil Server.ListenHTTP 期望 ErrServerNotInitialized，实际=%v", err)
	}
}

func TestMCPRuntime_HTTPBearerAuthAdversarialAndZeroClear(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	const validToken = "xops-secret-bearer-token-9f8e7d6c5b4a"
	verifier := newSecretVerifier(t, validToken)

	var lastSliceMu sync.Mutex
	var lastTokenSlice []byte
	srv, cleanup := newAuthTestServer(t, authRigOpts{
		tokenVerifier: func(_ context.Context, tok []byte) (bool, error) {
			lastSliceMu.Lock()
			lastTokenSlice = tok
			lastSliceMu.Unlock()
			return verifier.VerifyBytes(tok), nil
		},
	})
	defer cleanup()
	_, err := srv.Prepare(ctx)
	requireNoErr(t, err, "Prepare")
	h := srv.Handler()

	healthRec := doLocalHTTP(h, http.MethodGet, "/healthz", "", "", nil)
	if healthRec.Code != http.StatusOK || strings.Contains(healthRec.Body.String(), validToken) {
		t.Fatalf("/healthz 应免鉴权返回 200 且不泄密: code=%d body=%s", healthRec.Code, healthRec.Body.String())
	}

	sid := assertAuthorizedMCPAndTransferFlow(t, h, validToken)
	lastSliceMu.Lock()
	for i, b := range lastTokenSlice {
		if b != 0 {
			lastSliceMu.Unlock()
			t.Fatalf("TokenVerifier 临时 token 切片第 %d 字节未清零: %x", i, b)
		}
	}
	lastSliceMu.Unlock()

	assertRejectedBearerCases(t, h, validToken, sid)
}

func assertAuthorizedMCPAndTransferFlow(t *testing.T, h http.Handler, validToken string) string {
	t.Helper()
	initReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`))
	initReq.Host = "127.0.0.1:8080"
	initReq.Header.Set("Content-Type", "application/json")
	initReq.Header.Set("Authorization", "Bearer "+validToken)
	initRec := httptest.NewRecorder()
	h.ServeHTTP(initRec, initReq)
	sid := initRec.Header().Get("Mcp-Session-Id")
	if initRec.Code != http.StatusOK || sid == "" {
		t.Fatalf("合法 Bearer POST /mcp initialize 失败: code=%d sid=%q body=%s", initRec.Code, sid, initRec.Body.String())
	}

	trReq := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:8080/transfers/op-1234/stream?commit=true", strings.NewReader("payload"))
	trReq.Host = "127.0.0.1:8080"
	trReq.Header.Set("Mcp-Session-Id", sid)
	trReq.Header.Set("Authorization", "Bearer "+validToken)
	trRec := httptest.NewRecorder()
	h.ServeHTTP(trRec, trReq)
	if trRec.Code != http.StatusNotFound || !strings.Contains(trRec.Body.String(), "transfer_not_found") {
		t.Fatalf("合法 Bearer PUT /transfers/* 应穿透鉴权到业务层 404，实际 code=%d body=%s", trRec.Code, trRec.Body.String())
	}

	delReq := httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:8080/mcp", nil)
	delReq.Host = "127.0.0.1:8080"
	delReq.Header.Set("Mcp-Session-Id", sid)
	delReq.Header.Set("Authorization", "Bearer "+validToken)
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("合法 Bearer DELETE /mcp 期望 204，实际=%d body=%s", delRec.Code, delRec.Body.String())
	}
	return sid
}

func assertRejectedBearerCases(t *testing.T, h http.Handler, validToken, sid string) {
	t.Helper()
	const wrongToken = "wrong-token-sentinel-never-echo-777"
	cases := []struct {
		name      string
		method    string
		path      string
		authVals  []string
		forbidden string
	}{
		{"missing_mcp_post", http.MethodPost, "/mcp", nil, ""},
		{"missing_mcp_get", http.MethodGet, "/mcp", nil, ""},
		{"missing_mcp_delete", http.MethodDelete, "/mcp", nil, ""},
		{"missing_transfer_put", http.MethodPut, "/transfers/op-1/stream", nil, ""},
		{"missing_transfer_post", http.MethodPost, "/transfers/op-1/stream", nil, ""},
		{"missing_transfer_get", http.MethodGet, "/transfers/op-1/stream", nil, ""},
		{"wrong_token_mcp", http.MethodPost, "/mcp", []string{"Bearer " + wrongToken}, wrongToken},
		{"wrong_token_transfer", http.MethodGet, "/transfers/op-1/stream", []string{"Bearer " + wrongToken}, wrongToken},
		{"empty_token", http.MethodPost, "/mcp", []string{"Bearer "}, ""},
		{"no_space", http.MethodPost, "/mcp", []string{"Bearer"}, ""},
		{"double_space", http.MethodPost, "/mcp", []string{"Bearer  " + validToken}, validToken},
		{"tab_separator", http.MethodPost, "/mcp", []string{"Bearer\t" + validToken}, validToken},
		{"leading_space", http.MethodPost, "/mcp", []string{" Bearer " + validToken}, validToken},
		{"trailing_space", http.MethodPost, "/mcp", []string{"Bearer " + validToken + " "}, validToken},
		{"lowercase_scheme", http.MethodPost, "/mcp", []string{"bearer " + validToken}, validToken},
		{"basic_scheme", http.MethodPost, "/mcp", []string{"Basic dXNlcjpwYXNz"}, "dXNlcjpwYXNz"},
		{"internal_space", http.MethodPost, "/mcp", []string{"Bearer bad token"}, "bad token"},
		{"oversized_token", http.MethodPost, "/mcp", []string{"Bearer " + strings.Repeat("a", 4097)}, ""},
		{"duplicate_auth_headers", http.MethodPost, "/mcp", []string{"Bearer " + validToken, "Bearer " + validToken}, validToken},
		{"query_token_only", http.MethodPost, "/mcp?token=" + validToken, nil, validToken},
		{"query_access_token_with_header", http.MethodPost, "/mcp?access_token=" + validToken, []string{"Bearer " + validToken}, validToken},
		{"query_token_transfer_with_header", http.MethodGet, "/transfers/op-1/stream?commit=true&token=" + validToken, []string{"Bearer " + validToken}, validToken},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, "http://127.0.0.1:8080"+tc.path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Mcp-Session-Id", sid)
		for _, v := range tc.authVals {
			req.Header.Add("Authorization", v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("用例 %s 期望 401 + WWW-Authenticate: Bearer，实际 code=%d www=%q body=%s",
				tc.name, rec.Code, rec.Header().Get("WWW-Authenticate"), rec.Body.String())
		}
		if tc.forbidden != "" && strings.Contains(rec.Body.String(), tc.forbidden) {
			t.Fatalf("用例 %s 错误体绝不可回显敏感令牌 %q: body=%s", tc.name, tc.forbidden, rec.Body.String())
		}
	}
}

func TestMCPRuntime_HTTPBearerVerifierErrorsFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	cases := []struct {
		name       string
		okVal      bool
		retErr     error
		wantStatus int
		wantWWW    string
	}{
		{"auth_failed_false", false, ports.ErrAuthFailed, http.StatusUnauthorized, "Bearer"},
		{"auth_failed_true_buggy", true, ports.ErrAuthFailed, http.StatusUnauthorized, "Bearer"},
		{"vault_locked_503", false, ports.ErrVaultLocked, http.StatusServiceUnavailable, ""},
		{"backend_err_true_buggy_503", true, errors.New("leaky-secret-value-999 backend io error"), http.StatusServiceUnavailable, ""},
	}
	for _, tc := range cases {
		srv, cleanup := newAuthTestServer(t, authRigOpts{
			tokenVerifier: func(context.Context, []byte) (bool, error) {
				return tc.okVal, tc.retErr
			},
		})
		_, err := srv.Prepare(ctx)
		requireNoErr(t, err, "Prepare")
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer valid-syntax-token")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		cleanup()

		if rec.Code != tc.wantStatus || rec.Header().Get("WWW-Authenticate") != tc.wantWWW {
			t.Fatalf("用例 %s 期望 status=%d www=%q，实际 status=%d www=%q body=%s",
				tc.name, tc.wantStatus, tc.wantWWW, rec.Code, rec.Header().Get("WWW-Authenticate"), rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "leaky-secret-value-999") {
			t.Fatalf("用例 %s 不得将后端错误原文回显至 HTTP 响应体: %s", tc.name, rec.Body.String())
		}
	}
}
