package engine

import (
	"context"
	"io"
	"net"
	"net/http"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
)

func registerChild[T comparable](e *Engine, m map[T]struct{}, item T, rollback func()) error {
	if err := e.lifecycle.WithLock(func(closing bool) error {
		if closing {
			return ErrEngineClosed
		}
		m[item] = struct{}{}
		return nil
	}); err != nil {
		rollback()
		return err
	}
	return nil
}

func unregisterChild[T comparable](e *Engine, m map[T]struct{}, item T) {
	if e != nil && e.lifecycle != nil {
		_ = e.lifecycle.WithLock(func(bool) error {
			delete(m, item)
			return nil
		})
	}
}

func (e *Engine) checkReadyForChild() error {
	if e == nil || !e.initialized {
		return ErrEngineNotInitialized
	}
	if e.IsClosed() {
		return ErrEngineClosed
	}
	return nil
}

//xops:opaque
//xops:failclosed
type Projection struct {
	eng   *Engine
	inner *ucobs.Projection
	valid bool
}

// NewProjection 自动登记至 Engine.Close 逆序停机列表，确保早于 SystemBus.Close 排空。
func (e *Engine) NewProjection(ctx context.Context, cfg ProjectionConfig) (*Projection, error) {
	if err := e.checkReadyForChild(); err != nil {
		return nil, err
	}
	if ctx == nil {
		return nil, ErrNilContext
	}
	if cfg.SystemBus == nil {
		cfg.SystemBus = e.bus
	}
	p, err := ucobs.NewProjection(ctx, cfg)
	if err != nil {
		return nil, mapEngineError(err)
	}
	proj := &Projection{eng: e, inner: p, valid: true}
	if err = registerChild(e, e.projections, proj, func() { _ = p.Close() }); err != nil {
		return nil, err
	}
	return proj, nil
}

func (p *Projection) AttachOperationStream(s *events.OperationStream) error {
	return runChildErr(p != nil && p.valid, ErrProjectionNotInitialized, func() error { return p.inner.AttachOperationStream(s) })
}

func (p *Projection) Snapshot() ProjectionSnapshot {
	if p == nil || !p.valid {
		return algebraic.Zero[ProjectionSnapshot]()
	}
	return p.inner.Snapshot()
}

func (p *Projection) WaitUpdate(ctx context.Context, sinceVersion uint64) (ProjectionSnapshot, error) {
	return runChildVal(p != nil && p.valid, ErrProjectionNotInitialized, func() (ProjectionSnapshot, error) { return p.inner.WaitUpdate(ctx, sinceVersion) })
}

func (p *Projection) Close() error {
	return runChildErr(p != nil && p.valid, ErrProjectionNotInitialized, func() error {
		unregisterChild(p.eng, p.eng.projections, p)
		return p.inner.Close()
	})
}

//xops:opaque
//xops:failclosed
type MCPServer struct {
	eng   *Engine
	inner *mcpruntime.Server
	valid bool
}

func (e *Engine) NewMCPServer(cfg MCPConfig) (*MCPServer, error) {
	if err := e.checkReadyForChild(); err != nil {
		return nil, err
	}
	inner, err := mcpruntime.NewServer(mcpruntime.ServerConfig{
		Gate: e.gate, ReconcileAudits: e.gate.ReconcileCrashedAudits, AllowOptionalReconciler: cfg.AllowOptionalReconciler,
		Inventory: e.mcpInventory, Session: e.mcpSession, Transfer: e.mcpTransfer, Automation: e.mcpAutomation,
		Observability: e.observability, ScopedFS: e.scopedFS, DiagnosticSink: e.diagSink, TransferRoot: cfg.TransferRoot, ArtifactRoot: cfg.ArtifactRoot,
		Clock: e.clock, Entropy: e.entropy, SystemBus: e.bus, ServerName: cfg.ServerName, ServerVersion: cfg.ServerVersion,
		Instructions: cfg.Instructions, MaxMessageBytes: cfg.MaxMessageBytes, MaxTrackedHandles: cfg.MaxTrackedHandles,
		HTTPChunkSize: cfg.HTTPChunkSize, MaxHTTPSessions: cfg.MaxHTTPSessions, MaxAuthConcurrency: cfg.MaxAuthConcurrency,
		MaxConcurrentStdioRequests: cfg.MaxConcurrentStdioRequests, MaxQueuedApprovalsPerSession: cfg.MaxQueuedApprovalsPerSession,
		AllowNonLoopbackHTTP: cfg.AllowNonLoopbackHTTP, PublicURL: cfg.PublicURL, TokenVerifier: cfg.TokenVerifier,
		HTTPAllowedOrigins: cfg.HTTPAllowedOrigins, HTTPAllowedHosts: cfg.HTTPAllowedHosts,
		HTTPReadHeaderTimeout: cfg.HTTPReadHeaderTimeout, HTTPShutdownTimeout: cfg.HTTPShutdownTimeout,
		SSEKeepaliveInterval:    cfg.SSEKeepaliveInterval,
		PruneSupersededJournals: cfg.PruneSupersededJournals, FailOnCorruptJournal: cfg.FailOnCorruptJournal,
		EnabledTools: cfg.EnabledTools,
	})
	if err != nil {
		return nil, engineutil.MapMCPError(err)
	}
	srv := &MCPServer{eng: e, inner: inner, valid: true}
	if err = registerChild(e, e.mcpServers, srv, func() { _ = inner.Close(context.Background()) }); err != nil {
		return nil, err
	}
	e.nativeMuxAuth.MarkMCPAttached()
	return srv, nil
}

func (s *MCPServer) Prepare(ctx context.Context) (MCPStartupReport, error) {
	return runChildVal(s != nil && s.valid, ErrMCPServerNotInitialized, func() (MCPStartupReport, error) { return s.inner.Prepare(ctx) })
}

func (s *MCPServer) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	return runChildErr(s != nil && s.valid, ErrMCPServerNotInitialized, func() error { return s.inner.ServeStdio(ctx, in, out) })
}

func (s *MCPServer) ListenHTTP(ctx context.Context, addr string) (net.Listener, error) {
	ln, err := runChildVal(s != nil && s.valid, ErrMCPServerNotInitialized, func() (net.Listener, error) { return s.inner.ListenHTTP(ctx, addr) })
	return ln, engineutil.MapMCPError(err)
}

func (s *MCPServer) ServeHTTPListener(ctx context.Context, ln net.Listener) error {
	return engineutil.MapMCPError(runChildErr(s != nil && s.valid, ErrMCPServerNotInitialized, func() error { return s.inner.ServeHTTPListener(ctx, ln) }))
}

func (s *MCPServer) ListenAndServeHTTP(ctx context.Context, addr string) error {
	return engineutil.MapMCPError(runChildErr(s != nil && s.valid, ErrMCPServerNotInitialized, func() error { return s.inner.ListenAndServeHTTP(ctx, addr) }))
}

func (s *MCPServer) Handler() http.Handler {
	if s == nil || !s.valid {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	}
	return s.inner.Handler()
}

func (s *MCPServer) HandleMessage(ctx context.Context, raw []byte) ([]byte, bool, error) {
	if s == nil || !s.valid {
		return nil, false, ErrMCPServerNotInitialized
	}
	resp, ok, err := s.inner.HandleMessage(ctx, raw)
	return resp, ok, mapEngineError(err)
}

func (s *MCPServer) PublicURL() string {
	if s == nil || !s.valid {
		return ""
	}
	return s.inner.PublicURL()
}

func (s *MCPServer) StartupReport() MCPStartupReport {
	if s == nil || !s.valid {
		return algebraic.Zero[MCPStartupReport]()
	}
	return s.inner.StartupReport()
}

func (s *MCPServer) IsClosed() bool { return s == nil || !s.valid || s.inner.IsClosed() }

func (s *MCPServer) Close(ctx context.Context) error {
	return runChildErr(s != nil && s.valid, ErrMCPServerNotInitialized, func() error {
		unregisterChild(s.eng, s.eng.mcpServers, s)
		return s.inner.Close(ctx)
	})
}

// MCPDefaultCoreToolNames returns the 6 default headless core MCP tools (gui excluded).
func MCPDefaultCoreToolNames() []string { return mcpruntime.DefaultCoreToolNames() }

// MCPAllToolNames returns all 7 canonical MCP tool names in descriptor order.
func MCPAllToolNames() []string { return mcpruntime.AllToolNames() }

// ResolveMCPEnabledTools validates and expands MCP tool names and presets ("core", "all").
func ResolveMCPEnabledTools(raw []string) ([]string, error) {
	resolved, err := mcpruntime.ResolveEnabledTools(raw)
	if err != nil {
		return nil, engineutil.MapMCPError(err)
	}
	return resolved, nil
}

//xops:syncclosure
func runChildVal[T any](ready bool, notInitErr error, fn func() (T, error)) (T, error) {
	if !ready {
		return algebraic.Zero[T](), notInitErr
	}
	return mapRes(fn())
}

//xops:syncclosure
func runChildErr(ready bool, notInitErr error, fn func() error) error {
	_, err := runChildVal(ready, notInitErr, func() (struct{}, error) { return struct{}{}, fn() })
	return err
}
