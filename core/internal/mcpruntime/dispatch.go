package mcpruntime

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/internal/session"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools"
	"github.com/wentf9/xops-cli/core/ports"
)

func (s *Server) HandleMessage(ctx context.Context, raw []byte) ([]byte, bool, error) {
	if err := s.checkReady(ctx); err != nil {
		return nil, false, err
	}
	if err := s.ensurePrepared(ctx); err != nil && !errors.Is(err, gate.ErrGateHalted) {
		return nil, false, err
	}
	if int64(len(raw)) > s.maxMessageBytes {
		return encodeErrResp(algebraic.None[protocol.RequestID](), protocol.CodeInvalidRequest, ErrMessageTooLarge.Error(), protocol.ToolErrorPayload{
			Code: "message_too_large", Message: ErrMessageTooLarge.Error(),
		})
	}
	msg, decErr := protocol.DecodeInboundMessage(raw)
	if decErr != nil {
		code, errCode := classifyDecodeError(decErr)
		clean := protocol.SanitizeErrorMessage(decErr.Error())
		return encodeErrResp(algebraic.None[protocol.RequestID](), code, clean, protocol.ToolErrorPayload{
			Code: errCode, Message: clean,
		})
	}
	resp, hasResp, err := s.handleStatelessInbound(ctx, msg)
	if err != nil || !hasResp {
		return nil, false, err
	}
	out, err := protocol.MarshalCanonical(resp)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

func (s *Server) handleStatelessInbound(ctx context.Context, msg protocol.InboundMessage) (protocol.Response, bool, error) {
	switch m := msg.(type) {
	case *protocol.InboundNotification:
		return protocol.Response{}, false, nil
	case *protocol.InboundResponse:
		resp, err := protocol.NewErrorResponse(algebraic.Some(m.ID()), protocol.CodeInvalidRequest, protocol.ErrResponseUnknown.Error(), protocol.ToolErrorPayload{
			Code: "unknown_elicitation_response", Message: protocol.ErrResponseUnknown.Error(),
		})
		return resp, err == nil, err
	case *protocol.InboundRequest:
		return s.handleStatelessRequest(ctx, m)
	default:
		resp, err := protocol.NewErrorResponse(algebraic.None[protocol.RequestID](), protocol.CodeInvalidRequest, protocol.ErrInvalidJSONRPC.Error(), protocol.ToolErrorPayload{
			Code: "invalid_request", Message: protocol.ErrInvalidJSONRPC.Error(),
		})
		return resp, err == nil, err
	}
}

func (s *Server) handleStatelessRequest(ctx context.Context, req *protocol.InboundRequest) (protocol.Response, bool, error) {
	if s.gate.IsHalted() {
		s.registry.ClearTrackedHandles()
		resp, err := gateHaltedResponse(algebraic.Some(req.ID()))
		return resp, err == nil, err
	}
	if req.Method() == protocol.MethodInitialize {
		negotiated, _, errResp, err := parseAndValidateInitialize(req.ID(), req.Params())
		if err != nil {
			return protocol.Response{}, false, err
		}
		if errResp != nil {
			return *errResp, true, nil
		}
		resp, err := s.buildInitializeResponse(req.ID(), negotiated)
		return resp, err == nil, err
	}
	resp, err := s.dispatchSessionRequest(ctx, "", req, ports.DeniedApprovalPort())
	return resp, err == nil, err
}

func (s *Server) dispatchSessionRequest(
	ctx context.Context,
	sessID string,
	req *protocol.InboundRequest,
	approver ports.ApprovalPort,
) (protocol.Response, error) {
	id := req.ID()
	if s.gate.IsHalted() {
		s.registry.ClearTrackedHandles()
		if isPureClientCancelCause(context.Cause(ctx)) {
			return protocol.Response{}, fmt.Errorf("%w: %w", context.Canceled, session.ErrClientCancelled)
		}
		return gateHaltedResponse(algebraic.Some(id))
	}
	switch req.Method() {
	case protocol.MethodPing:
		return s.handlePing(id, req.Params())
	case protocol.MethodToolsList:
		return s.handleToolsList(id, req.Params())
	case protocol.MethodToolsCall:
		return s.handleToolsCall(ctx, id, req.Params(), tools.CallMeta{
			Approver:  approver,
			SessionID: sessID,
		})
	case protocol.MethodInitialize:
		return protocolErrorResponse(algebraic.Some(id), protocol.ErrReinitForbidden)
	default:
		return protocol.NewErrorResponse(algebraic.Some(id), protocol.CodeMethodNotFound, "method not found: "+security.SanitizePromptText(req.Method()), protocol.ToolErrorPayload{
			Code: "method_not_found", Message: "unsupported MCP method",
		})
	}
}

func (s *Server) handleSessionNotification(sess *session.Session, note *protocol.InboundNotification) {
	if sess == nil || !sess.IsValid() || note == nil || !note.IsValid() {
		return
	}
	switch note.Method() {
	case protocol.MethodInitializedNote:
		sess.MarkInitializedNotification()
	case protocol.MethodCancelledNote:
		if params, err := protocol.DecodeCancelledParams(note.Params()); err == nil {
			_ = sess.CancelInflight(params.RequestID, params.Reason)
		}
	}
}

func parseAndValidateInitialize(id protocol.RequestID, params jsontext.Value) (string, protocol.ClientCapabilities, *protocol.Response, error) {
	var zeroCaps protocol.ClientCapabilities
	negotiated := protocol.LatestProtocolVersion
	var rawCaps jsontext.Value
	if trimmed, present := trimOptionalParams(params); present {
		var p protocol.InitializeParams
		if err := protocol.UnmarshalStrict(trimmed, &p); err != nil {
			resp, rErr := invalidParamsResponse(id, protocol.SanitizeErrorMessage(err.Error()))
			return "", zeroCaps, &resp, rErr
		}
		if !protocol.IsOptionalJSONObject(p.Capabilities) {
			resp, rErr := invalidParamsResponse(id, "initialize capabilities must be a JSON object")
			return "", zeroCaps, &resp, rErr
		}
		negotiated = protocol.NegotiateProtocolVersion(p.ProtocolVersion)
		rawCaps = p.Capabilities
	}
	caps, capErr := protocol.ParseClientCapabilities(negotiated, rawCaps)
	if capErr != nil {
		resp, rErr := invalidParamsResponse(id, protocol.SanitizeErrorMessage(capErr.Error()))
		return "", zeroCaps, &resp, rErr
	}
	return negotiated, caps, nil, nil
}

func (s *Server) buildInitializeResponse(id protocol.RequestID, negotiated string) (protocol.Response, error) {
	return protocol.NewResultResponse(id, protocol.InitializeResult{
		ProtocolVersion: negotiated,
		Capabilities: protocol.ServerCapabilities{
			Tools: &protocol.ToolsCapability{ListChanged: false},
		},
		ServerInfo: protocol.ImplementationInfo{
			Name:    s.serverName,
			Version: s.serverVersion,
		},
		Instructions: s.instructions,
	})
}

func (s *Server) handlePing(id protocol.RequestID, params jsontext.Value) (protocol.Response, error) {
	if trimmed, present := trimOptionalParams(params); present {
		var p protocol.PingParams
		if err := protocol.UnmarshalStrict(trimmed, &p); err != nil {
			return invalidParamsResponse(id, protocol.SanitizeErrorMessage(err.Error()))
		}
	}
	return protocol.NewResultResponse(id, protocol.EmptyResult{})
}

func (s *Server) handleToolsList(id protocol.RequestID, params jsontext.Value) (protocol.Response, error) {
	if trimmed, present := trimOptionalParams(params); present {
		var p protocol.ListToolsParams
		if err := protocol.UnmarshalStrict(trimmed, &p); err != nil {
			return invalidParamsResponse(id, protocol.SanitizeErrorMessage(err.Error()))
		}
		if p.Cursor != "" {
			return invalidParamsResponse(id, "invalid pagination cursor")
		}
	}
	return protocol.NewResultResponse(id, protocol.ListToolsResult{Tools: s.descriptors})
}

func (s *Server) handleToolsCall(ctx context.Context, id protocol.RequestID, params jsontext.Value, meta tools.CallMeta) (protocol.Response, error) {
	var p protocol.CallToolParams
	if err := protocol.UnmarshalStrict([]byte(params), &p); err != nil {
		return invalidParamsResponse(id, protocol.SanitizeErrorMessage(err.Error()))
	}
	if strings.TrimSpace(p.Name) == "" {
		return protocol.NewErrorResponse(algebraic.Some(id), protocol.CodeInvalidParams, "tools/call requires tool name", protocol.ToolErrorPayload{
			Code: "invalid_params", Message: "missing tool name",
		})
	}
	if !protocol.IsOptionalJSONObject(p.Arguments) {
		return invalidParamsResponse(id, "tools/call arguments must be a JSON object")
	}
	if !s.isToolEnabled(p.Name) {
		if isKnownToolName(p.Name) {
			msg := fmt.Sprintf("tool %q is disabled; enable via --tools or mcp.enabled_tools", p.Name)
			return protocol.NewErrorResponse(algebraic.Some(id), protocol.CodeInvalidParams, msg, protocol.ToolErrorPayload{
				Code: "tool_disabled", Message: msg,
			})
		}
		clean := protocol.SanitizeErrorMessage(fmt.Sprintf("%s: unknown MCP tool %s", protocol.ErrToolNotFound, p.Name))
		return protocol.NewErrorResponse(algebraic.Some(id), protocol.CodeInvalidParams, clean, protocol.ToolErrorPayload{
			Code: "tool_not_found", Message: clean,
		})
	}
	callRes, rpcCode, err := s.registry.CallToolWithMeta(ctx, p.Name, p.Arguments, meta)
	if rpcCode == protocol.CodeGateHalted || isGateHaltedErr(err) {
		s.registry.ClearTrackedHandles()
		return gateHaltedResponse(algebraic.Some(id))
	}
	if s.gate.IsHalted() && !isClientCancelErr(err, context.Cause(ctx)) {
		s.registry.ClearTrackedHandles()
		return gateHaltedResponse(algebraic.Some(id))
	}
	if err != nil && errors.Is(err, protocol.ErrToolNotFound) {
		clean := protocol.SanitizeErrorMessage(err.Error())
		return protocol.NewErrorResponse(algebraic.Some(id), protocol.CodeInvalidParams, clean, protocol.ToolErrorPayload{
			Code: "tool_not_found", Message: clean,
		})
	}
	return protocol.NewResultResponse(id, callRes)
}

func classifyDecodeError(err error) (int, string) {
	if errors.Is(err, protocol.ErrParseJSON) {
		return protocol.CodeParseError, "parse_error"
	}
	return protocol.CodeInvalidRequest, "invalid_request"
}

func gateHaltedResponse(id algebraic.Option[protocol.RequestID]) (protocol.Response, error) {
	return protocol.NewErrorResponse(id, protocol.CodeGateHalted, gate.ErrGateHalted.Error(), protocol.ToolErrorPayload{
		Code: "gate_halted", Message: gate.ErrGateHalted.Error(), Halted: true,
	})
}

func isGateHaltedErr(err error) bool {
	return errors.Is(err, gate.ErrGateHalted) || errors.Is(err, ports.ErrAuditPostWrite)
}

func isGateHaltedResponse(resp protocol.Response) bool {
	return resp.Error != nil && resp.Error.Code == protocol.CodeGateHalted
}

func isPureClientCancelCause(ctxCause error) bool {
	return session.IsPureClientCancelCause(ctxCause)
}

func isHaltedCancelCause(ctxCause, entryCause error) bool {
	return errors.Is(ctxCause, gate.ErrGateHalted) || errors.Is(entryCause, gate.ErrGateHalted)
}

func isClientCancelErr(err, ctxCause error) bool {
	if isGateHaltedErr(err) || errors.Is(ctxCause, gate.ErrGateHalted) {
		return false
	}
	return isPureClientCancelCause(ctxCause) || errors.Is(err, session.ErrClientCancelled)
}

func protocolErrorResponse(id algebraic.Option[protocol.RequestID], err error) (protocol.Response, error) {
	code, payload := protocol.ClassifyError(err)
	return protocol.NewErrorResponse(id, code, payload.Message, payload)
}

func (s *Server) isPrepared() bool {
	if s == nil || !s.valid {
		return false
	}
	s.prepMu.Lock()
	ready := s.prepared
	s.prepMu.Unlock()
	return ready
}

func (s *Server) ensurePrepared(ctx context.Context) error {
	if err := s.checkReady(ctx); err != nil {
		return err
	}
	if s.isPrepared() {
		return nil
	}
	_, err := s.Prepare(ctx)
	return err
}

func trimOptionalParams(params jsontext.Value) ([]byte, bool) {
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, false
	}
	return trimmed, true
}

func invalidParamsResponse(id protocol.RequestID, msg string) (protocol.Response, error) {
	return protocol.NewErrorResponse(algebraic.Some(id), protocol.CodeInvalidParams, msg, protocol.ToolErrorPayload{
		Code: "invalid_params", Message: msg,
	})
}

func encodeErrResp(id algebraic.Option[protocol.RequestID], code int, msg string, data any) ([]byte, bool, error) {
	resp, err := protocol.NewErrorResponse(id, code, msg, data)
	if err != nil {
		return nil, false, err
	}
	raw, err := protocol.MarshalCanonical(resp)
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}

func (s *Server) checkReady(ctx context.Context) error {
	if s == nil || !s.valid {
		return ErrServerNotInitialized
	}
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.IsClosed() {
		return ErrServerClosed
	}
	return nil
}

func (s *Server) beginTransport(ctx context.Context) (context.Context, func(), error) {
	if err := s.checkReady(ctx); err != nil {
		return nil, nil, err
	}
	s.stateMu.Lock()
	if s.closing {
		s.stateMu.Unlock()
		return nil, nil, ErrServerClosed
	}
	s.inflight++
	s.stateMu.Unlock()

	runCtx, cancelRun := context.WithCancelCause(ctx)
	bridgeDone := make(chan struct{})
	stopBridge := context.AfterFunc(s.lifeCtx, func() {
		defer close(bridgeDone)
		cancelRun(context.Cause(s.lifeCtx))
	})
	cleanup := func() {
		if !stopBridge() {
			<-bridgeDone
		}
		cancelRun(nil)
		s.stateMu.Lock()
		s.inflight--
		if s.closing && s.inflight == 0 && s.drainCh != nil {
			close(s.drainCh)
			s.drainCh = nil
		}
		s.stateMu.Unlock()
	}
	return runCtx, cleanup, nil
}

func (s *Server) emitDiag(sev events.Severity, code, msg string, attrs map[string]string) {
	if s == nil || s.bus == nil || s.bus.IsClosed() {
		return
	}
	tid, err := trace.NewTraceIDFrom(s.entropy)
	if err != nil {
		return
	}
	meta, err := events.NewEventMeta(events.EventMetaSpec{
		TraceID:    tid,
		OccurredAt: s.clock.Now().UTC().Round(0),
		Seq:        s.diagSeq.Add(1),
	})
	if err != nil {
		return
	}
	ev, err := events.NewDiagnosticEvent(events.DiagnosticSpec{
		Meta:     meta,
		Scope:    events.DiagnosticScopeMCP,
		Severity: sev,
		Code:     code,
		Message:  security.SanitizePromptText(msg),
		Attrs:    attrs,
	})
	if err == nil {
		_ = s.bus.Publish(ev)
	}
}
