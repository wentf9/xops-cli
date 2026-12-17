package mcpruntime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/internal/session"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
)

const (
	headerMCPSessionID       = "Mcp-Session-Id"
	headerMCPProtocolVersion = "MCP-Protocol-Version"
	headerContentType        = "Content-Type"
	headerAccept             = "Accept"
	mimeJSON                 = "application/json"
	mimeEventStream          = "text/event-stream"
)

func (s *Server) Handler() http.Handler {
	if s != nil && s.valid && s.registry != nil {
		s.registry.SetHTTPActive(true)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", s.requireHTTPBearerAuth(s.handleMCPHTTP))
	mux.HandleFunc("/transfers/", s.requireHTTPBearerAuth(s.handleTransferHTTP))
	mux.HandleFunc("/healthz", s.handleHealthz)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s == nil || !s.valid {
			writeHTTPJSONError(w, http.StatusServiceUnavailable, "server_uninitialized", ErrServerNotInitialized.Error(), false)
			return
		}
		if err := s.validateHTTPHostAndOrigin(r); err != nil {
			writeHTTPJSONError(w, http.StatusForbidden, "forbidden_origin_or_host", "rejected unauthorized Host or Origin header (DNS rebinding / CSRF protection)", false)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// ListenHTTP 校验绑定策略并预绑定 HTTP 监听套接字，确保就绪摘要仅在内核进入 LISTEN 状态后发出。
func (s *Server) ListenHTTP(ctx context.Context, addr string) (net.Listener, error) {
	if err := s.checkReady(ctx); err != nil {
		return nil, err
	}
	if err := validateHTTPBindPolicy(addr, s.allowNonLoopbackHTTP, s.tokenVerifier != nil); err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("failed to listen on MCP HTTP address %s: %w", addr, err)
	}
	if err := validateHTTPListenerPolicy(ln, s.allowNonLoopbackHTTP, s.tokenVerifier != nil); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

func (s *Server) ListenAndServeHTTP(ctx context.Context, addr string) error {
	ln, err := s.ListenHTTP(ctx, addr)
	if err != nil {
		return err
	}
	return s.ServeHTTPListener(ctx, ln)
}

func (s *Server) ServeHTTPListener(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return fmt.Errorf("%w: net.Listener must not be nil", ErrInvalidConfig)
	}
	if s == nil || !s.valid {
		_ = ln.Close()
		return ErrServerNotInitialized
	}
	if err := validateHTTPListenerPolicy(ln, s.allowNonLoopbackHTTP, s.tokenVerifier != nil); err != nil {
		_ = ln.Close()
		return err
	}
	runCtx, cleanup, err := s.beginTransport(ctx)
	if err != nil {
		_ = ln.Close()
		return err
	}
	defer cleanup()

	if _, err := s.Prepare(runCtx); err != nil {
		_ = ln.Close()
		return err
	}
	conns := newHTTPConnTracker()
	httpSrv := &http.Server{
		Handler:           wrapDrainingHTTPHandler(conns, s.Handler()),
		ConnState:         conns.OnState,
		ReadHeaderTimeout: s.httpReadHeaderTimeout,
		BaseContext:       func(net.Listener) context.Context { return runCtx },
	}
	return s.serveHTTPManaged(runCtx, ln, httpSrv, conns)
}

func (s *Server) serveHTTPManaged(
	runCtx context.Context,
	ln net.Listener,
	httpSrv *http.Server,
	conns *httpConnTracker,
) error {
	return conc.RunScoped(runCtx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(wCtx context.Context) error {
			<-wCtx.Done()
			shutCtx, cancel := context.WithTimeout(context.WithoutCancel(wCtx), s.httpShutdownTimeout)
			defer cancel()
			if shutErr := httpSrv.Shutdown(shutCtx); shutErr != nil {
				_ = httpSrv.Close()
			}
			conns.Drain()
			return nil
		}); gErr != nil {
			_ = ln.Close()
			return gErr
		}
		serveErr := httpSrv.Serve(ln)
		if !errors.Is(serveErr, http.ErrServerClosed) {
			_ = httpSrv.Close()
			conns.Drain()
			return serveErr
		}
		if runCtx.Err() != nil && !errors.Is(context.Cause(runCtx), ErrServerClosed) {
			return runCtx.Err()
		}
		return nil
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	halted := s.gate.IsHalted()
	ready := s.isPrepared() && !halted && !s.IsClosed()
	status := http.StatusOK
	if !ready {
		status = http.StatusServiceUnavailable
	}
	writeHTTPJSON(w, status, struct {
		Ready  bool `json:"ready"`
		Halted bool `json:"halted"`
	}{Ready: ready, Halted: halted})
}

func (s *Server) handleMCPHTTP(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureHTTPServiceReady(w, r); err != nil {
		return
	}
	switch r.Method {
	case http.MethodPost:
		s.handleMCPHTTPPost(w, r)
	case http.MethodGet:
		s.handleMCPHTTPGetSSE(w, r)
	case http.MethodDelete:
		s.handleMCPHTTPDelete(w, r)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		writeHTTPJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET, POST, and DELETE are allowed", false)
	}
}

func (s *Server) handleMCPHTTPPost(w http.ResponseWriter, r *http.Request) {
	if !hasMediaTypePrefix(r.Header.Get(headerContentType), mimeJSON) {
		writeHTTPJSONError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json", false)
		return
	}
	raw, readStatus, err := readBoundedHTTPBody(w, r, s.maxMessageBytes)
	if err != nil {
		errCode := "bad_request"
		if readStatus == http.StatusRequestEntityTooLarge {
			errCode = "message_too_large"
		}
		writeHTTPJSONError(w, readStatus, errCode, protocol.SanitizeErrorMessage(err.Error()), false)
		return
	}
	msg, decErr := protocol.DecodeInboundMessage(raw)
	if decErr != nil {
		rpcCode, errCode := classifyDecodeError(decErr)
		clean := protocol.SanitizeErrorMessage(decErr.Error())
		writeHTTPJSONRPCError(w, http.StatusBadRequest, algebraic.None[protocol.RequestID](), rpcCode, clean, errCode)
		return
	}
	if err := s.routeMCPHTTPInbound(w, r, msg); err != nil {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, algebraic.None[protocol.RequestID](), protocol.CodeInvalidRequest, err.Error(), "invalid_request")
	}
}

func (s *Server) routeMCPHTTPInbound(w http.ResponseWriter, r *http.Request, msg protocol.InboundMessage) error {
	switch m := msg.(type) {
	case *protocol.InboundRequest:
		s.handleMCPHTTPInboundRequest(w, r, m)
		return nil
	case *protocol.InboundNotification:
		s.handleMCPHTTPInboundNotification(w, r, m)
		return nil
	case *protocol.InboundResponse:
		s.handleMCPHTTPInboundResponse(w, r, m)
		return nil
	default:
		return protocol.ErrInvalidJSONRPC
	}
}

func (s *Server) handleMCPHTTPInboundRequest(w http.ResponseWriter, r *http.Request, req *protocol.InboundRequest) {
	if req.Method() == protocol.MethodInitialize {
		s.handleMCPHTTPInitialize(w, r, req)
		return
	}
	if !s.validateMCPProtocolVersionHeader(w, r) {
		return
	}
	sess, statusCode, sessErr := s.lookupHTTPSession(r)
	if sessErr != nil {
		s.writeHTTPLookupSessionErr(w, statusCode, sessErr)
		return
	}
	if !sess.IsInitialized() && req.Method() != protocol.MethodPing {
		if sess.IsClosed() {
			s.writeHTTPBeginInflightErr(w, req.ID(), sess.CloseCause())
			return
		}
		writeHTTPJSONRPCError(w, http.StatusBadRequest, algebraic.Some(req.ID()), protocol.CodeInvalidRequest, protocol.ErrNotInitialized.Error(), "invalid_request")
		return
	}
	s.executeHTTPInflightRequest(w, r, sess, req)
}

func (s *Server) handleMCPHTTPInitialize(w http.ResponseWriter, r *http.Request, req *protocol.InboundRequest) {
	id := req.ID()
	if given := strings.TrimSpace(r.Header.Get(headerMCPSessionID)); given != "" && s.hasHTTPSession(given) {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, algebraic.Some(id), protocol.CodeInvalidRequest, protocol.ErrReinitForbidden.Error(), "invalid_request")
		return
	}
	negotiated, caps, errResp, err := parseAndValidateInitialize(id, req.Params())
	if err != nil {
		writeHTTPJSONError(w, http.StatusInternalServerError, "internal_error", protocol.SanitizeErrorMessage(err.Error()), false)
		return
	}
	if errResp != nil {
		sink := newHTTPPostFrameSink(w, r, "")
		defer sink.Close()
		sink.Finish(*errResp, true, false, s.gate.IsHalted())
		return
	}
	sess, err := s.createHTTPSession(negotiated, caps)
	if err != nil {
		s.writeHTTPSessionCreateErr(w, err)
		return
	}
	resp, err := s.buildInitializeResponse(id, negotiated)
	if err != nil {
		writeHTTPJSONError(w, http.StatusInternalServerError, "internal_error", protocol.SanitizeErrorMessage(err.Error()), false)
		return
	}
	sink := newHTTPPostFrameSink(w, r, sess.ID())
	defer sink.Close()
	sink.Finish(resp, true, false, s.gate.IsHalted())
}

func (s *Server) executeHTTPInflightRequest(w http.ResponseWriter, r *http.Request, sess *session.Session, req *protocol.InboundRequest) {
	id := req.ID()
	reqCtx, reqCancel := context.WithCancelCause(r.Context())
	defer reqCancel(nil)

	entry, err := sess.BeginInflight(id, reqCancel, true)
	if err != nil {
		s.writeHTTPBeginInflightErr(w, id, err)
		return
	}
	defer sess.EndInflight(id, entry)

	sink := newHTTPPostFrameSink(w, r, sess.ID())
	defer sink.Close()

	if entry.WasCancelledByClient() {
		if isHaltedCancelCause(context.Cause(reqCtx), entry.CancelCause()) {
			s.registry.ClearTrackedHandles()
			sink.Finish(mustGateHaltedResp(algebraic.Some(id)), true, true, true)
			return
		}
		sink.Finish(protocol.Response{}, false, true, false)
		return
	}
	resp, dispatchErr := s.dispatchSessionRequest(reqCtx, sess.ID(), req, s.newSessionApprover(sess, sink))
	if dispatchErr != nil {
		s.finishHTTPInflightError(w, reqCtx, sink, id, entry, dispatchErr)
		return
	}
	haltedOwn := isGateHaltedResponse(resp) || isHaltedCancelCause(context.Cause(reqCtx), entry.CancelCause())
	if !haltedOwn && s.gate.IsHalted() && !entry.WasCancelledByClient() {
		s.registry.ClearTrackedHandles()
		resp = mustGateHaltedResp(algebraic.Some(id))
		haltedOwn = true
	}
	if haltedOwn && !isGateHaltedResponse(resp) {
		s.registry.ClearTrackedHandles()
		resp = mustGateHaltedResp(algebraic.Some(id))
	}
	sink.Finish(resp, true, entry.WasCancelledByClient(), haltedOwn)
}

func (s *Server) finishHTTPInflightError(
	w http.ResponseWriter,
	reqCtx context.Context,
	sink *httpPostFrameSink,
	id protocol.RequestID,
	entry *session.InflightEntry,
	dispatchErr error,
) {
	haltedOwn := isGateHaltedErr(dispatchErr) || isHaltedCancelCause(context.Cause(reqCtx), entry.CancelCause())
	if haltedOwn || (s.gate.IsHalted() && !entry.WasCancelledByClient()) {
		s.registry.ClearTrackedHandles()
		sink.Finish(mustGateHaltedResp(algebraic.Some(id)), true, entry.WasCancelledByClient(), true)
		return
	}
	if sink != nil && (sink.hasStartedSSE() || sink.isClosed()) {
		if !sink.isClosed() {
			errResp, _ := protocolErrorResponse(algebraic.Some(id), dispatchErr)
			sink.Finish(errResp, true, entry.WasCancelledByClient(), isGateHaltedResponse(errResp))
		}
		return
	}
	if entry.WasCancelledByClient() {
		sink.Finish(protocol.Response{}, false, true, false)
		return
	}
	if sink != nil {
		sink.FinishHTTPJSONError(http.StatusInternalServerError, "internal_error", protocol.SanitizeErrorMessage(dispatchErr.Error()), false)
		return
	}
	writeHTTPJSONError(w, http.StatusInternalServerError, "internal_error", protocol.SanitizeErrorMessage(dispatchErr.Error()), false)
}

func (s *Server) handleMCPHTTPInboundNotification(w http.ResponseWriter, r *http.Request, note *protocol.InboundNotification) {
	if note.Method() == protocol.MethodInitialize {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, algebraic.None[protocol.RequestID](), protocol.CodeInvalidRequest, "initialize requires request id", "invalid_request")
		return
	}
	if !s.validateMCPProtocolVersionHeader(w, r) {
		return
	}
	sess, statusCode, sessErr := s.lookupHTTPSession(r)
	if sessErr != nil {
		s.writeHTTPLookupSessionErr(w, statusCode, sessErr)
		return
	}
	s.handleSessionNotification(sess, note)
	w.Header().Set(headerMCPSessionID, sess.ID())
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) handleMCPHTTPInboundResponse(w http.ResponseWriter, r *http.Request, resp *protocol.InboundResponse) {
	if !s.validateMCPProtocolVersionHeader(w, r) {
		return
	}
	sess, statusCode, sessErr := s.lookupHTTPSession(r)
	if sessErr != nil {
		s.writeHTTPLookupSessionErr(w, statusCode, sessErr)
		return
	}
	if err := sess.DeliverResponse(resp.Response()); err != nil {
		s.emitDiag(events.SeverityWarn, "mcp_orphan_client_response", err.Error(), map[string]string{
			"request_id": security.SanitizePromptText(resp.ID().String()),
		})
		writeHTTPJSONError(w, http.StatusBadRequest, "unknown_elicitation_response", err.Error(), false)
		return
	}
	w.Header().Set(headerMCPSessionID, sess.ID())
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) handleMCPHTTPGetSSE(w http.ResponseWriter, r *http.Request) {
	if !s.validateMCPProtocolVersionHeader(w, r) {
		return
	}
	sid := strings.TrimSpace(r.Header.Get(headerMCPSessionID))
	sess, ok := s.getHTTPSession(sid)
	if !ok || sess.IsClosed() {
		err := errors.New("missing or invalid Mcp-Session-Id")
		if ok && sess != nil && errors.Is(sess.CloseCause(), gate.ErrGateHalted) {
			err = gate.ErrGateHalted
		}
		s.writeHTTPLookupSessionErr(w, http.StatusNotFound, err)
		return
	}
	if !session.HasExplicitMediaType(r.Header.Values(headerAccept), mimeEventStream) {
		writeHTTPJSONError(w, http.StatusNotAcceptable, "not_acceptable", "GET /mcp requires Accept: text/event-stream", false)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeHTTPJSONError(w, http.StatusInternalServerError, "streaming_unsupported", "response writer does not support streaming flush", false)
		return
	}
	w.Header().Set(headerContentType, mimeEventStream)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set(headerMCPSessionID, sid)
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, ": connected\n\n")
	flusher.Flush()
	select {
	case <-r.Context().Done():
	case <-s.lifeCtx.Done():
	case <-sess.CloseCh():
	}
}

func (s *Server) handleMCPHTTPDelete(w http.ResponseWriter, r *http.Request) {
	if !s.validateMCPProtocolVersionHeader(w, r) {
		return
	}
	sid := strings.TrimSpace(r.Header.Get(headerMCPSessionID))
	sess, ok := s.deleteHTTPSession(sid)
	if !ok {
		s.writeHTTPLookupSessionErr(w, http.StatusNotFound, errors.New("Mcp-Session-Id session does not exist"))
		return
	}
	sess.Close(session.ErrSessionClosed)
	w.WriteHeader(http.StatusNoContent)
}

func readBoundedHTTPBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, int, error) {
	limited := http.MaxBytesReader(w, r.Body, maxBytes)
	data, err := io.ReadAll(limited)
	if err != nil {
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			return nil, http.StatusRequestEntityTooLarge, fmt.Errorf("%w: %w", ErrMessageTooLarge, err)
		}
		return nil, http.StatusBadRequest, fmt.Errorf("failed to read MCP HTTP request body: %w", err)
	}
	return data, 0, nil
}

func hasMediaTypePrefix(ct, want string) bool {
	base, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(ct)), ";")
	return strings.TrimSpace(base) == want
}

func writeRawJSON(w http.ResponseWriter, status int, raw []byte) {
	w.Header().Set(headerContentType, mimeJSON)
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func writeSSEResponse(w http.ResponseWriter, status int, raw []byte) {
	w.Header().Set(headerContentType, mimeEventStream)
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(status)
	_ = writeSSEMessageFrame(w, raw)
}

func writeHTTPJSON(w http.ResponseWriter, status int, payload any) {
	raw, err := protocol.MarshalCanonical(payload)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	writeRawJSON(w, status, raw)
}

func writeHTTPJSONError(w http.ResponseWriter, status int, code, msg string, halted bool) {
	writeHTTPJSON(w, status, protocol.ToolErrorPayload{
		Code:    code,
		Message: msg,
		Halted:  halted,
	})
}

func (s *Server) writeHTTPSessionCreateErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrServerClosed) || s.IsClosed():
		writeHTTPJSONError(w, http.StatusServiceUnavailable, "server_closed", ErrServerClosed.Error(), false)
	case errors.Is(err, gate.ErrGateHalted) || s.gate.IsHalted():
		s.registry.ClearTrackedHandles()
		writeHTTPJSONError(w, http.StatusServiceUnavailable, "gate_halted", gate.ErrGateHalted.Error(), true)
	case errors.Is(err, protocol.ErrServerBusy):
		writeHTTPJSON(w, http.StatusServiceUnavailable, protocol.ToolErrorPayload{
			Code: "server_busy", Message: err.Error(), Retryable: true,
		})
	default:
		writeHTTPJSONError(w, http.StatusServiceUnavailable, "invalid_session", protocol.SanitizeErrorMessage(err.Error()), false)
	}
}

func (s *Server) writeHTTPBeginInflightErr(w http.ResponseWriter, id protocol.RequestID, err error) {
	if s.IsClosed() {
		writeHTTPJSONError(w, http.StatusServiceUnavailable, "server_closed", ErrServerClosed.Error(), false)
		return
	}
	if s.gate.IsHalted() || errors.Is(err, gate.ErrGateHalted) {
		s.registry.ClearTrackedHandles()
		writeHTTPJSONError(w, http.StatusServiceUnavailable, "gate_halted", gate.ErrGateHalted.Error(), true)
		return
	}
	switch {
	case errors.Is(err, protocol.ErrDuplicateRequestID):
		writeHTTPJSONRPCError(w, http.StatusBadRequest, algebraic.Some(id), protocol.CodeInvalidRequest, err.Error(), "invalid_request")
	case errors.Is(err, ErrServerClosed):
		writeHTTPJSONError(w, http.StatusServiceUnavailable, "server_closed", ErrServerClosed.Error(), false)
	default:
		writeHTTPJSONError(w, http.StatusNotFound, "invalid_session", err.Error(), false)
	}
}

func writeHTTPJSONRPCError(w http.ResponseWriter, status int, id algebraic.Option[protocol.RequestID], rpcCode int, msg, errCode string) {
	respBytes, _, _ := encodeErrResp(id, rpcCode, msg, protocol.ToolErrorPayload{
		Code: errCode, Message: msg,
	})
	writeRawJSON(w, status, respBytes)
}
