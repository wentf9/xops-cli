package session

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	elicitIDEntropyBytes = 16
	elicitIDPrefix       = "xops-elicit-"
)

func wrapSentinel(sentinel, cause error) error {
	if cause == nil {
		return sentinel
	}
	return fmt.Errorf("%w: %w", sentinel, cause)
}

func NewElicitRequestID(entropy ports.Entropy) (protocol.RequestID, error) {
	var zero protocol.RequestID
	if entropy == nil {
		return zero, fmt.Errorf("%w: entropy must not be nil", ports.ErrInvalidArgument)
	}
	var raw [elicitIDEntropyBytes]byte
	if _, err := io.ReadFull(entropy, raw[:]); err != nil {
		return zero, fmt.Errorf("failed to generate elicit_request_id: %w", err)
	}
	return protocol.StringRequestID(elicitIDPrefix + hex.EncodeToString(raw[:]))
}

var _ ports.ApprovalPort = (*ElicitationApprover)(nil)

//xops:opaque
//xops:failclosed
type ElicitationApprover struct {
	sess              *Session
	sink              FrameSink
	clock             ports.Clock
	entropy           ports.Entropy
	keepaliveInterval time.Duration
	valid             bool
}

func NewElicitationApprover(
	sess *Session,
	sink FrameSink,
	clock ports.Clock,
	entropy ports.Entropy,
	keepaliveInterval time.Duration,
) (*ElicitationApprover, error) {
	switch {
	case sess == nil || !sess.IsValid():
		return nil, fmt.Errorf("%w: session is invalid", ports.ErrInvalidArgument)
	case sink == nil:
		return nil, fmt.Errorf("%w: sink must not be nil", ports.ErrInvalidArgument)
	case clock == nil:
		return nil, fmt.Errorf("%w: clock must not be nil", ports.ErrInvalidArgument)
	case entropy == nil:
		return nil, fmt.Errorf("%w: entropy must not be nil", ports.ErrInvalidArgument)
	case keepaliveInterval < 0:
		return nil, fmt.Errorf("%w: keepaliveInterval must be positive", ports.ErrInvalidArgument)
	}
	if keepaliveInterval == 0 {
		keepaliveInterval = DefaultSSEKeepaliveInterval
	}
	return &ElicitationApprover{
		sess:              sess,
		sink:              sink,
		clock:             clock,
		entropy:           entropy,
		keepaliveInterval: keepaliveInterval,
		valid:             true,
	}, nil
}

func (a *ElicitationApprover) Channel() ports.ApprovalChannel {
	if a == nil || !a.valid {
		return ports.ApprovalChannelInvalid
	}
	return ports.ApprovalChannelMCPElicitation
}

func (a *ElicitationApprover) CanApprove() bool {
	return a != nil && a.valid &&
		a.sess != nil && a.sess.IsValid() && !a.sess.IsClosed() && !a.sess.isElicitAborted() &&
		a.sess.IsInitialized() && a.sess.ClientCapabilities().SupportsElicitationForm() &&
		a.sink != nil && a.sink.CanPushServerRequest()
}

func (a *ElicitationApprover) PromptApproval(ctx context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	if err := a.preflightPrompt(ctx, req); err != nil {
		return zero, err
	}
	if !a.sess.tryAcquireApprovalQueueSlot() {
		return zero, gate.ErrPendingLimitExceeded
	}
	defer a.sess.releaseApprovalQueueSlot()

	var result ports.ApprovalDecisionResponse
	lockErr := a.sess.elicitTurn.WithLock(ctx, func() error {
		var turnErr error
		result, turnErr = a.runSingleElicitTurn(ctx, req)
		return turnErr
	})
	if lockErr != nil {
		return zero, a.normalizeTurnError(ctx, lockErr)
	}
	return result, nil
}

func (a *ElicitationApprover) preflightPrompt(ctx context.Context, req ports.ApprovalPromptRequest) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if a == nil || !a.valid || a.sess == nil || !a.sess.IsValid() {
		return ports.ErrApprovalChannelUnavailable
	}
	if !req.IsValid() {
		return fmt.Errorf("%w: approval_prompt_request is invalid", ports.ErrInvalidArgument)
	}
	if errors.Is(a.sess.CloseCause(), gate.ErrGateHalted) {
		return gate.ErrGateHalted
	}
	if ctx.Err() != nil {
		_, exitErr := a.classifyAbort(ctx, nil)
		return exitErr
	}
	if !a.CanApprove() {
		return ports.ErrApprovalChannelUnavailable
	}
	return nil
}

func (a *ElicitationApprover) runSingleElicitTurn(ctx context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	if err := a.recheckStateInsideTurn(ctx, req); err != nil {
		return zero, err
	}
	rpcID, rawFrame, err := a.buildElicitFrame(req)
	if err != nil {
		return zero, err
	}
	sendCtx, cancelSend := context.WithCancelCause(ctx)
	defer cancelSend(nil)
	pe, err := a.sess.registerPendingElicit(rpcID, cancelSend)
	if err != nil {
		return zero, a.classifyRegisterErr(err)
	}
	if sendErr := a.sendElicitFrame(sendCtx, ctx, req, rpcID, pe, rawFrame); sendErr != nil {
		return zero, sendErr
	}
	a.sess.clearPendingElicitSendCancel(pe)
	cancelSend(nil)
	return a.waitForElicitOutcome(ctx, rpcID, pe, req.EnvelopeDigest())
}

func (a *ElicitationApprover) sendElicitFrame(
	sendCtx context.Context,
	parentCtx context.Context,
	req ports.ApprovalPromptRequest,
	rpcID protocol.RequestID,
	pe *pendingElicit,
	rawFrame []byte,
) error {
	if abortErr, aborted := pollPendingAbort(pe, a.sess); aborted {
		a.sess.unregisterPendingElicit(rpcID, pe)
		_, exitErr := a.classifyAbort(parentCtx, abortErr)
		return exitErr
	}
	if parentCtx.Err() != nil {
		a.sess.unregisterPendingElicit(rpcID, pe)
		_, exitErr := a.classifyAbort(parentCtx, nil)
		return exitErr
	}
	if req.Envelope().IsExpiredAt(a.clock.Now().UTC()) {
		a.sess.unregisterPendingElicit(rpcID, pe)
		return gate.ErrApprovalExpired
	}
	if sendErr := a.sink.SendFrame(sendCtx, rawFrame); sendErr != nil {
		a.sess.unregisterPendingElicit(rpcID, pe)
		return a.classifySendElicitError(sendCtx, parentCtx, pe, sendErr)
	}
	return nil
}

func (a *ElicitationApprover) classifySendElicitError(
	sendCtx context.Context,
	parentCtx context.Context,
	pe *pendingElicit,
	sendErr error,
) error {
	if abortErr, aborted := pollPendingAbort(pe, a.sess); aborted {
		_, exitErr := a.classifyAbort(parentCtx, abortErr)
		return exitErr
	}
	if parentCtx.Err() != nil {
		_, exitErr := a.classifyAbort(parentCtx, nil)
		return exitErr
	}
	if cause := context.Cause(sendCtx); cause != nil && errors.Is(sendErr, context.Canceled) {
		_, exitErr := a.classifyAbort(parentCtx, cause)
		return exitErr
	}
	return wrapSentinel(ports.ErrApprovalChannelUnavailable, sendErr)
}

func (a *ElicitationApprover) recheckStateInsideTurn(ctx context.Context, req ports.ApprovalPromptRequest) error {
	if errors.Is(a.sess.CloseCause(), gate.ErrGateHalted) {
		return gate.ErrGateHalted
	}
	if ctx.Err() != nil {
		_, exitErr := a.classifyAbort(ctx, nil)
		return exitErr
	}
	if a.sess.IsClosed() {
		return wrapSentinel(ports.ErrApprovalChannelUnavailable, a.sess.CloseCause())
	}
	if abortCause, aborted := a.sess.elicitAbortReason(); aborted {
		return wrapSentinel(ports.ErrApprovalChannelUnavailable, abortCause)
	}
	if !a.CanApprove() {
		return ports.ErrApprovalChannelUnavailable
	}
	if req.Envelope().IsExpiredAt(a.clock.Now().UTC()) {
		return gate.ErrApprovalExpired
	}
	return nil
}

func (a *ElicitationApprover) buildElicitFrame(req ports.ApprovalPromptRequest) (protocol.RequestID, []byte, error) {
	var zeroID protocol.RequestID
	rpcID, err := NewElicitRequestID(a.entropy)
	if err != nil {
		return zeroID, nil, wrapSentinel(ports.ErrApprovalChannelUnavailable, err)
	}
	msg, err := FormatApprovalPromptMessage(req)
	if err != nil {
		return zeroID, nil, err
	}
	elicitReq, err := protocol.NewApprovalElicitRequest(rpcID, a.sess.ProtocolVersion(), msg)
	if err != nil {
		return zeroID, nil, err
	}
	raw, err := elicitReq.MarshalCanonical()
	if err != nil {
		return zeroID, nil, err
	}
	return rpcID, raw, nil
}

func (a *ElicitationApprover) classifyRegisterErr(err error) error {
	if errors.Is(err, gate.ErrGateHalted) {
		return err
	}
	return wrapSentinel(ports.ErrApprovalChannelUnavailable, err)
}

func (a *ElicitationApprover) waitForElicitOutcome(
	ctx context.Context,
	rpcID protocol.RequestID,
	pe *pendingElicit,
	expectedDigest security.Digest,
) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	timer := a.clock.NewTimer(a.keepaliveInterval)
	defer timer.Stop()

	closeCh := a.sess.CloseCh()
	for {
		select {
		case resp := <-pe.respCh:
			if cause := a.sess.CloseCause(); cause != nil {
				_, exitErr := a.classifyAbort(ctx, cause)
				return zero, exitErr
			}
			return decodeElicitApprovalResponse(resp, expectedDigest)
		case <-timer.C():
			if err := a.handleKeepaliveTick(ctx, rpcID, pe, timer); err != nil {
				return zero, err
			}
		case abortErr := <-pe.abortCh:
			return zero, a.abortAndNotifyClient(ctx, rpcID, pe, abortErr)
		case <-closeCh:
			return zero, a.abortAndNotifyClient(ctx, rpcID, pe, a.sess.CloseCause())
		case <-ctx.Done():
			return zero, a.abortAndNotifyClient(ctx, rpcID, pe, nil)
		}
	}
}

func (a *ElicitationApprover) handleKeepaliveTick(
	ctx context.Context,
	rpcID protocol.RequestID,
	pe *pendingElicit,
	timer ports.Timer,
) error {
	if abortErr, aborted := pollPendingAbort(pe, a.sess); aborted {
		return a.abortAndNotifyClient(ctx, rpcID, pe, abortErr)
	}
	if ctx.Err() != nil {
		return a.abortAndNotifyClient(ctx, rpcID, pe, nil)
	}
	if kErr := a.sink.SendKeepalive(ctx); kErr != nil {
		if abortErr, aborted := pollPendingAbort(pe, a.sess); aborted {
			return a.abortAndNotifyClient(ctx, rpcID, pe, abortErr)
		}
		if ctx.Err() != nil {
			return a.abortAndNotifyClient(ctx, rpcID, pe, nil)
		}
		if errors.Is(kErr, gate.ErrGateHalted) {
			return a.abortAndNotifyClient(ctx, rpcID, pe, kErr)
		}
		a.sess.unregisterPendingElicit(rpcID, pe)
		return wrapSentinel(ports.ErrApprovalChannelUnavailable, kErr)
	}
	timer.Reset(a.keepaliveInterval)
	return nil
}

func pollPendingAbort(pe *pendingElicit, sess *Session) (error, bool) {
	if sess.IsClosed() {
		return sess.CloseCause(), true
	}
	select {
	case abortErr := <-pe.abortCh:
		return abortErr, true
	default:
	}
	if abortCause, aborted := sess.elicitAbortReason(); aborted {
		return abortCause, true
	}
	return nil, false
}

func decodeElicitApprovalResponse(resp protocol.Response, expectedDigest security.Digest) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	decision, err := protocol.DecodeApprovalElicitResponse(resp, expectedDigest)
	if err == nil {
		return decision, nil
	}
	if resp.Error == nil && errors.Is(err, protocol.ErrElicitationInvalid) {
		return zero, wrapSentinel(gate.ErrApprovalMismatch, err)
	}
	return zero, err
}

func (a *ElicitationApprover) abortAndNotifyClient(ctx context.Context, rpcID protocol.RequestID, pe *pendingElicit, abortErr error) error {
	shouldNotify := a.sess.unregisterPendingElicit(rpcID, pe)
	cancelReason, exitErr := a.classifyAbort(ctx, abortErr)
	if shouldNotify && a.shouldSendCancelNotification(exitErr) {
		if note, nErr := protocol.NewCancelledNotification(rpcID, cancelReason); nErr == nil {
			if raw, mErr := note.MarshalCanonical(); mErr == nil {
				_ = a.sink.SendFrame(context.WithoutCancel(ctx), raw)
			}
		}
	}
	return exitErr
}

func (a *ElicitationApprover) shouldSendCancelNotification(exitErr error) bool {
	if errors.Is(exitErr, gate.ErrGateHalted) {
		return true
	}
	if a.sess.IsClosed() || a.sess.isElicitAborted() {
		return false
	}
	return errors.Is(exitErr, gate.ErrApprovalExpired) ||
		errors.Is(exitErr, context.DeadlineExceeded) ||
		errors.Is(exitErr, ErrClientCancelled)
}

func (a *ElicitationApprover) classifyAbort(ctx context.Context, abortErr error) (cancelReason string, exitErr error) {
	ctxCause := context.Cause(ctx)
	closeCause := a.sess.CloseCause()
	switch {
	case errors.Is(abortErr, gate.ErrGateHalted) || errors.Is(closeCause, gate.ErrGateHalted) || errors.Is(ctxCause, gate.ErrGateHalted):
		return "security gate halted", gate.ErrGateHalted
	case errors.Is(ctxCause, gate.ErrApprovalExpired):
		return "approval expired", ctxCause
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return "approval expired", context.DeadlineExceeded
	case errors.Is(ctxCause, ErrClientCancelled):
		return "request canceled by client", wrapSentinel(context.Canceled, ErrClientCancelled)
	case abortErr != nil:
		return "session closed", wrapSentinel(ports.ErrApprovalChannelUnavailable, abortErr)
	case ctx.Err() != nil:
		return "request canceled", ctx.Err()
	default:
		return "session closed", ports.ErrApprovalChannelUnavailable
	}
}

func (a *ElicitationApprover) normalizeTurnError(ctx context.Context, err error) error {
	if errors.Is(err, gate.ErrGateHalted) || errors.Is(a.sess.CloseCause(), gate.ErrGateHalted) || errors.Is(context.Cause(ctx), gate.ErrGateHalted) {
		return gate.ErrGateHalted
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	if errors.Is(err, context.Canceled) {
		cause := context.Cause(ctx)
		if errors.Is(cause, gate.ErrApprovalExpired) {
			return cause
		}
		if errors.Is(cause, ErrClientCancelled) {
			return wrapSentinel(context.Canceled, ErrClientCancelled)
		}
		if a.sess.IsClosed() {
			return wrapSentinel(ports.ErrApprovalChannelUnavailable, a.sess.CloseCause())
		}
	}
	return err
}

func (s *Session) isElicitAborted() bool {
	if !s.IsValid() {
		return true
	}
	s.mu.Lock()
	aborted := s.elicitAborted
	s.mu.Unlock()
	return aborted
}

func (s *Session) elicitAbortReason() (error, bool) {
	if !s.IsValid() {
		return ErrSessionNotInitialized, true
	}
	s.mu.Lock()
	aborted, cause := s.elicitAborted, s.elicitAbortCause
	s.mu.Unlock()
	return cause, aborted
}

func (s *Session) registerPendingElicit(id protocol.RequestID, cancelSend context.CancelCauseFunc) (*pendingElicit, error) {
	if !s.IsValid() {
		return nil, ErrSessionNotInitialized
	}
	if !id.IsValid() {
		return nil, protocol.ErrInvalidRequestID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, s.closedErrLocked()
	}
	if s.elicitAborted {
		return nil, wrapSentinel(ports.ErrApprovalChannelUnavailable, s.elicitAbortCause)
	}
	if _, exists := s.pendingElicits[id]; exists {
		return nil, protocol.ErrDuplicateRequestID
	}
	pe := &pendingElicit{
		respCh:     make(chan protocol.Response, 1),
		abortCh:    make(chan error, 1),
		cancelSend: cancelSend,
	}
	s.pendingElicits[id] = pe
	return pe, nil
}

func (s *Session) clearPendingElicitSendCancel(pe *pendingElicit) {
	if !s.IsValid() || pe == nil {
		return
	}
	s.mu.Lock()
	pe.cancelSend = nil
	s.mu.Unlock()
}

func (s *Session) unregisterPendingElicit(id protocol.RequestID, pe *pendingElicit) bool {
	if !s.IsValid() || pe == nil {
		return false
	}
	s.mu.Lock()
	if cur, exists := s.pendingElicits[id]; exists && cur == pe {
		delete(s.pendingElicits, id)
	}
	pe.cancelSend = nil
	shouldNotify := !pe.responseClaimed
	s.mu.Unlock()
	return shouldNotify
}

func (s *Session) tryAcquireApprovalQueueSlot() bool {
	if !s.IsValid() {
		return false
	}
	for {
		cur := s.queuedElicits.Load()
		if int(cur) >= s.maxQueuedApprovals {
			return false
		}
		if s.queuedElicits.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (s *Session) releaseApprovalQueueSlot() {
	if !s.IsValid() {
		return
	}
	s.queuedElicits.Add(-1)
}
