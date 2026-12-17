package mcpruntime

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/internal/session"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

const stdioReadBufBytes = 64 * 1024

func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	if in == nil || out == nil {
		return fmt.Errorf("%w: stdio_io must not be nil", ErrInvalidConfig)
	}
	runCtx, cleanup, err := s.beginTransport(ctx)
	if err != nil {
		return err
	}
	defer cleanup()

	if _, err := s.Prepare(runCtx); err != nil {
		return err
	}
	sess, err := session.NewSession("stdio", s.clock.Now().UTC(), 0, s.maxQueuedApprovals)
	if err != nil {
		return err
	}
	if err := s.registerStdioSession(sess); err != nil {
		sess.Close(err)
		return err
	}
	bridgeDone := make(chan struct{})
	stopBridge := context.AfterFunc(runCtx, func() {
		defer close(bridgeDone)
		sess.Close(context.Cause(runCtx))
	})
	defer func() {
		if !stopBridge() {
			<-bridgeDone
		}
		s.unregisterStdioSession(sess)
		sess.Close(ErrServerClosed)
	}()

	runErr := s.serveStdioMux(runCtx, in, session.NewNDJSONFrameSink(out), sess)
	if runErr != nil && runCtx.Err() != nil && errors.Is(context.Cause(runCtx), ErrServerClosed) {
		return nil
	}
	return runErr
}

func (s *Server) serveStdioMux(runCtx context.Context, in io.Reader, sink *session.NDJSONFrameSink, sess *session.Session) error {
	br := bufio.NewReaderSize(in, stdioReadBufBytes)
	workerSlots := make(chan struct{}, s.maxStdioRequests)
	return conc.RunWait(runCtx, func(scopeCtx context.Context, n *conc.Nursery) error {
		for {
			done, err := s.stepStdioMuxMessage(scopeCtx, n, br, sink, sess, workerSlots)
			if done || err != nil {
				return err
			}
		}
	})
}

func (s *Server) stepStdioMuxMessage(
	scopeCtx context.Context,
	n *conc.Nursery,
	br *bufio.Reader,
	sink *session.NDJSONFrameSink,
	sess *session.Session,
	workerSlots chan struct{},
) (bool, error) {
	if scopeCtx.Err() != nil {
		return true, classifyStdioCtxErr(scopeCtx)
	}
	line, tooLarge, readErr := readBoundedNDJSONLine(br, s.maxMessageBytes)
	if tooLarge {
		if err := writeStdioOversizeError(scopeCtx, sink); err != nil {
			return true, err
		}
		if errors.Is(readErr, io.EOF) {
			sess.AbortPendingElicits(io.EOF)
			return true, nil
		}
		return false, nil
	}
	if len(line) > 0 {
		if err := s.dispatchStdioLine(scopeCtx, n, line, sink, sess, workerSlots); err != nil {
			return true, err
		}
	}
	return handleStdioMuxReadErr(scopeCtx, sess, readErr)
}

func (s *Server) dispatchStdioLine(
	scopeCtx context.Context,
	n *conc.Nursery,
	line []byte,
	sink *session.NDJSONFrameSink,
	sess *session.Session,
	workerSlots chan struct{},
) error {
	msg, decErr := protocol.DecodeInboundMessage(line)
	if decErr != nil {
		code, errCode := classifyDecodeError(decErr)
		clean := protocol.SanitizeErrorMessage(decErr.Error())
		return sendStdioErrorResp(scopeCtx, sink, algebraic.None[protocol.RequestID](), code, clean, protocol.ToolErrorPayload{
			Code: errCode, Message: clean,
		})
	}
	switch m := msg.(type) {
	case *protocol.InboundResponse:
		if err := sess.DeliverResponse(m.Response()); err != nil {
			s.emitDiag(events.SeverityWarn, "mcp_orphan_client_response", err.Error(), map[string]string{
				"request_id": security.SanitizePromptText(m.ID().String()),
			})
		}
		return nil
	case *protocol.InboundNotification:
		s.handleSessionNotification(sess, m)
		return nil
	case *protocol.InboundRequest:
		return s.dispatchStdioRequest(scopeCtx, n, sink, sess, workerSlots, m)
	default:
		return sendStdioErrorResp(scopeCtx, sink, algebraic.None[protocol.RequestID](), protocol.CodeInvalidRequest, protocol.ErrInvalidJSONRPC.Error(), protocol.ToolErrorPayload{
			Code: "invalid_request", Message: protocol.ErrInvalidJSONRPC.Error(),
		})
	}
}

func (s *Server) dispatchStdioRequest(
	scopeCtx context.Context,
	n *conc.Nursery,
	sink *session.NDJSONFrameSink,
	sess *session.Session,
	workerSlots chan struct{},
	req *protocol.InboundRequest,
) error {
	id := req.ID()
	if s.IsClosed() {
		return nil
	}
	if s.gate.IsHalted() {
		s.registry.ClearTrackedHandles()
		return sendStdioHaltedResponse(scopeCtx, sink, algebraic.Some(id))
	}
	switch req.Method() {
	case protocol.MethodInitialize:
		return s.handleStdioInitialize(scopeCtx, sink, sess, req)
	case protocol.MethodPing:
		return s.handleStdioPing(scopeCtx, sink, sess, req)
	default:
		return s.spawnStdioWorker(scopeCtx, n, sink, sess, workerSlots, req)
	}
}

func (s *Server) handleStdioInitialize(scopeCtx context.Context, sink *session.NDJSONFrameSink, sess *session.Session, req *protocol.InboundRequest) error {
	id := req.ID()
	if sess.IsInitialized() {
		return sendStdioProtocolError(scopeCtx, sink, algebraic.Some(id), protocol.ErrReinitForbidden)
	}
	negotiated, caps, errResp, err := parseAndValidateInitialize(id, req.Params())
	if err != nil {
		return err
	}
	if errResp != nil {
		return sendStdioResponse(scopeCtx, sink, *errResp)
	}
	if err := sess.CompleteInitialize(negotiated, caps); err != nil {
		return sendStdioProtocolError(scopeCtx, sink, algebraic.Some(id), err)
	}
	resp, err := s.buildInitializeResponse(id, negotiated)
	if err != nil {
		return err
	}
	return sendStdioResponse(scopeCtx, sink, resp)
}

func (s *Server) handleStdioPing(scopeCtx context.Context, sink *session.NDJSONFrameSink, sess *session.Session, req *protocol.InboundRequest) error {
	id := req.ID()
	entry, err := sess.BeginInflight(id, nil, false)
	if err != nil {
		return sendStdioProtocolError(scopeCtx, sink, algebraic.Some(id), err)
	}
	defer sess.EndInflight(id, entry)
	resp, err := s.handlePing(id, req.Params())
	if err != nil {
		return err
	}
	return sendStdioResponse(scopeCtx, sink, resp)
}

func (s *Server) spawnStdioWorker(
	scopeCtx context.Context,
	n *conc.Nursery,
	sink *session.NDJSONFrameSink,
	sess *session.Session,
	workerSlots chan struct{},
	req *protocol.InboundRequest,
) error {
	id := req.ID()
	if !sess.IsInitialized() {
		if s.IsClosed() {
			return nil
		}
		if s.gate.IsHalted() || errors.Is(sess.CloseCause(), gate.ErrGateHalted) {
			s.registry.ClearTrackedHandles()
			return sendStdioHaltedResponse(scopeCtx, sink, algebraic.Some(id))
		}
		if sess.IsClosed() {
			return sendStdioProtocolError(scopeCtx, sink, algebraic.Some(id), sess.CloseCause())
		}
		return sendStdioProtocolError(scopeCtx, sink, algebraic.Some(id), protocol.ErrNotInitialized)
	}
	select {
	case workerSlots <- struct{}{}:
	default:
		return sendStdioProtocolError(scopeCtx, sink, algebraic.Some(id), protocol.ErrServerBusy)
	}
	reqCtx, reqCancel := context.WithCancelCause(scopeCtx)
	entry, err := sess.BeginInflight(id, reqCancel, true)
	if err != nil {
		reqCancel(nil)
		<-workerSlots
		if s.IsClosed() {
			return nil
		}
		if s.gate.IsHalted() || errors.Is(err, gate.ErrGateHalted) {
			s.registry.ClearTrackedHandles()
			return sendStdioHaltedResponse(scopeCtx, sink, algebraic.Some(id))
		}
		return sendStdioProtocolError(scopeCtx, sink, algebraic.Some(id), err)
	}
	if gErr := n.Go(func(context.Context) error {
		defer func() {
			sess.EndInflight(id, entry)
			reqCancel(nil)
			<-workerSlots
		}()
		return s.runStdioWorker(scopeCtx, reqCtx, sink, sess, req, entry)
	}); gErr != nil {
		sess.EndInflight(id, entry)
		reqCancel(nil)
		<-workerSlots
		return gErr
	}
	return nil
}

func (s *Server) runStdioWorker(
	scopeCtx context.Context,
	reqCtx context.Context,
	sink *session.NDJSONFrameSink,
	sess *session.Session,
	req *protocol.InboundRequest,
	entry *session.InflightEntry,
) error {
	if entry.WasCancelledByClient() {
		if isHaltedCancelCause(context.Cause(reqCtx), entry.CancelCause()) {
			s.registry.ClearTrackedHandles()
			return sendStdioHaltedResponse(scopeCtx, sink, algebraic.Some(req.ID()))
		}
		return nil
	}
	approver := s.newSessionApprover(sess, sink)
	resp, err := s.dispatchSessionRequest(reqCtx, sess.ID(), req, approver)
	haltedOwn := isGateHaltedErr(err) || isGateHaltedResponse(resp) || isHaltedCancelCause(context.Cause(reqCtx), entry.CancelCause())
	if err != nil {
		if haltedOwn || (s.gate.IsHalted() && !entry.WasCancelledByClient()) {
			s.registry.ClearTrackedHandles()
			return sendStdioHaltedResponse(scopeCtx, sink, algebraic.Some(req.ID()))
		}
		resp, _ = protocolErrorResponse(algebraic.Some(req.ID()), err)
		haltedOwn = haltedOwn || isGateHaltedResponse(resp)
	} else if !haltedOwn && s.gate.IsHalted() && !entry.WasCancelledByClient() {
		s.registry.ClearTrackedHandles()
		resp = mustGateHaltedResp(algebraic.Some(req.ID()))
		haltedOwn = true
	}
	if entry.WasCancelledByClient() && !haltedOwn {
		return nil
	}
	if haltedOwn {
		if !isGateHaltedResponse(resp) {
			resp = mustGateHaltedResp(algebraic.Some(req.ID()))
		}
		return sendStdioResponse(withoutCancelOrNil(scopeCtx), sink, resp)
	}
	return sendStdioResponse(scopeCtx, sink, resp)
}

func (s *Server) newSessionApprover(sess *session.Session, sink session.FrameSink) ports.ApprovalPort {
	approver, err := session.NewElicitationApprover(sess, sink, s.clock, s.entropy, s.sseKeepaliveInterval)
	if err != nil {
		return ports.DeniedApprovalPort()
	}
	return approver
}

func mustGateHaltedResp(id algebraic.Option[protocol.RequestID]) protocol.Response {
	resp, _ := gateHaltedResponse(id)
	return resp
}

func withoutCancelOrNil(ctx context.Context) context.Context {
	if ctx == nil {
		return nil
	}
	return context.WithoutCancel(ctx)
}

func sendStdioHaltedResponse(ctx context.Context, sink *session.NDJSONFrameSink, id algebraic.Option[protocol.RequestID]) error {
	return sendStdioResponse(withoutCancelOrNil(ctx), sink, mustGateHaltedResp(id))
}

func sendStdioResponse(ctx context.Context, sink *session.NDJSONFrameSink, resp protocol.Response) error {
	raw, err := protocol.MarshalCanonical(resp)
	if err != nil {
		return err
	}
	return sink.SendFrame(ctx, raw)
}

func sendStdioProtocolError(ctx context.Context, sink *session.NDJSONFrameSink, id algebraic.Option[protocol.RequestID], protoErr error) error {
	resp, err := protocolErrorResponse(id, protoErr)
	if err != nil {
		return err
	}
	return sendStdioResponse(ctx, sink, resp)
}

func sendStdioErrorResp(ctx context.Context, sink *session.NDJSONFrameSink, id algebraic.Option[protocol.RequestID], code int, msg string, data any) error {
	raw, has, err := encodeErrResp(id, code, msg, data)
	if err != nil || !has {
		return err
	}
	return sink.SendFrame(ctx, raw)
}

func writeStdioOversizeError(ctx context.Context, sink *session.NDJSONFrameSink) error {
	return sendStdioErrorResp(ctx, sink, algebraic.None[protocol.RequestID](), protocol.CodeInvalidRequest, ErrMessageTooLarge.Error(), protocol.ToolErrorPayload{
		Code: "message_too_large", Message: ErrMessageTooLarge.Error(),
	})
}

func classifyStdioCtxErr(ctx context.Context) error {
	if errors.Is(context.Cause(ctx), ErrServerClosed) {
		return nil
	}
	return ctx.Err()
}

func handleStdioMuxReadErr(ctx context.Context, sess *session.Session, readErr error) (bool, error) {
	if readErr == nil {
		return false, nil
	}
	if errors.Is(readErr, io.EOF) {
		sess.AbortPendingElicits(io.EOF)
		return true, nil
	}
	if ctx.Err() != nil && errors.Is(context.Cause(ctx), ErrServerClosed) {
		return true, nil
	}
	return true, readErr
}

func readBoundedNDJSONLine(br *bufio.Reader, maxBytes int64) (line []byte, tooLarge bool, err error) {
	var acc []byte
	for {
		frag, rErr := br.ReadSlice('\n')
		acc, tooLarge = appendBoundedFrag(acc, frag, maxBytes, tooLarge)
		if errors.Is(rErr, bufio.ErrBufferFull) {
			continue
		}
		if tooLarge {
			return nil, true, rErr
		}
		return bytes.TrimSpace(acc), false, rErr
	}
}

func appendBoundedFrag(acc, frag []byte, maxBytes int64, alreadyTooLarge bool) ([]byte, bool) {
	if alreadyTooLarge {
		return nil, true
	}
	if len(frag) == 0 {
		return acc, false
	}
	if int64(len(acc)+len(frag)) > maxBytes {
		return nil, true
	}
	return append(acc, frag...), false
}
