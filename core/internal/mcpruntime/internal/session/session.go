package session

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

// IsPureClientCancelCause reports whether ctxCause indicates a pure client-initiated
// cancellation (ErrClientCancelled) rather than a Gate halt cancellation.
func IsPureClientCancelCause(ctxCause error) bool {
	return errors.Is(ctxCause, ErrClientCancelled) && !errors.Is(ctxCause, gate.ErrGateHalted)
}

// ClientCancelledErr returns the canonical wrapped error for a pure client cancellation.
func ClientCancelledErr() error {
	return fmt.Errorf("%w: %w", context.Canceled, ErrClientCancelled)
}

// GateHaltedOrClientCancelErr returns ClientCancelledErr when ctx carries a pure
// client-initiated cancellation, otherwise gate.ErrGateHalted. MCP tool implementations
// must route halted error returns through this canonical seam (enforced by xopsvet SG-23).
func GateHaltedOrClientCancelErr(ctx context.Context) error {
	if ctx != nil && IsPureClientCancelCause(context.Cause(ctx)) {
		return ClientCancelledErr()
	}
	return gate.ErrGateHalted
}

//xops:opaque
//xops:failclosed
type InflightEntry struct {
	id                protocol.RequestID
	cancel            context.CancelCauseFunc
	cancellable       bool
	cancelledByClient atomic.Bool
	cancelCause       atomic.Pointer[error]
	cancelReason      string
	valid             bool
}

func (e *InflightEntry) IsValid() bool { return e != nil && e.valid && e.id.IsValid() }

func (e *InflightEntry) ID() protocol.RequestID {
	var zero protocol.RequestID
	if !e.IsValid() {
		return zero
	}
	return e.id
}

func (e *InflightEntry) Cancellable() bool { return e.IsValid() && e.cancellable }

func (e *InflightEntry) WasCancelledByClient() bool {
	return e.IsValid() && e.cancelledByClient.Load()
}

// CancelCause returns the first-caller cancel cause latched under Session.mu
// (either ErrClientCancelled from CancelInflight or the Session.Close cause),
// or nil if neither has cancelled this entry yet.
func (e *InflightEntry) CancelCause() error {
	if !e.IsValid() {
		return nil
	}
	if p := e.cancelCause.Load(); p != nil {
		return *p
	}
	return nil
}

func (e *InflightEntry) latchCancelCauseLocked(cause error) {
	if e.cancelCause.Load() != nil {
		return
	}
	c := cause
	e.cancelCause.Store(&c)
}

func (e *InflightEntry) invokeLatchedCancel() {
	if !e.IsValid() || e.cancel == nil {
		return
	}
	if p := e.cancelCause.Load(); p != nil {
		e.cancel(*p)
	}
}

type pendingElicit struct {
	respCh          chan protocol.Response
	abortCh         chan error
	cancelSend      context.CancelCauseFunc
	responseClaimed bool
}

//xops:opaque
//xops:failclosed
type Session struct {
	mu                  sync.Mutex
	id                  string
	valid               bool
	initialized         bool
	initializedNoteSeen bool
	protocolVersion     string
	clientCaps          protocol.ClientCapabilities
	inflight            map[protocol.RequestID]*InflightEntry
	pendingElicits      map[protocol.RequestID]*pendingElicit
	elicitTurn          *conc.CtxMutex
	queuedElicits       atomic.Int32
	maxQueuedApprovals  int
	elicitAborted       bool
	elicitAbortCause    error
	closed              bool
	closeCause          error
	closeCh             chan struct{}
	createdAt           time.Time
	seq                 uint64
}

func NewSession(id string, createdAt time.Time, seq uint64, maxQueuedApprovals int) (*Session, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: session_id must not be empty", ports.ErrInvalidArgument)
	}
	if maxQueuedApprovals < 0 || maxQueuedApprovals > MaxAllowedQueuedApprovals {
		return nil, fmt.Errorf("%w: maxQueuedApprovals value %d is out of range [%d, %d]",
			ports.ErrInvalidArgument, maxQueuedApprovals, 0, MaxAllowedQueuedApprovals)
	}
	if maxQueuedApprovals == 0 {
		maxQueuedApprovals = DefaultMaxQueuedApprovals
	}
	return &Session{
		id:                 id,
		valid:              true,
		inflight:           make(map[protocol.RequestID]*InflightEntry),
		pendingElicits:     make(map[protocol.RequestID]*pendingElicit),
		elicitTurn:         conc.NewCtxMutex(),
		maxQueuedApprovals: maxQueuedApprovals,
		closeCh:            make(chan struct{}),
		createdAt:          createdAt.UTC().Round(0),
		seq:                seq,
	}, nil
}

func (s *Session) IsValid() bool { return s != nil && s.valid }

func (s *Session) ID() string {
	if !s.IsValid() {
		return ""
	}
	return s.id
}

func (s *Session) Seq() uint64 {
	if !s.IsValid() {
		return 0
	}
	return s.seq
}

func (s *Session) CreatedAt() time.Time {
	if !s.IsValid() {
		return time.Time{}
	}
	return s.createdAt
}

func (s *Session) IsClosed() bool {
	if !s.IsValid() {
		return true
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	return closed
}

func (s *Session) CloseCause() error {
	if !s.IsValid() {
		return ErrSessionNotInitialized
	}
	s.mu.Lock()
	cause := s.closeCause
	s.mu.Unlock()
	return cause
}

func (s *Session) CloseCh() <-chan struct{} {
	if !s.IsValid() || s.closeCh == nil {
		closed := make(chan struct{})
		close(closed)
		return closed
	}
	return s.closeCh
}

func (s *Session) IsInitialized() bool {
	if !s.IsValid() {
		return false
	}
	s.mu.Lock()
	ok := s.initialized && !s.closed
	s.mu.Unlock()
	return ok
}

func (s *Session) HasInitializedNotification() bool {
	if !s.IsValid() {
		return false
	}
	s.mu.Lock()
	seen := s.initializedNoteSeen
	s.mu.Unlock()
	return seen
}

func (s *Session) ProtocolVersion() string {
	if !s.IsValid() {
		return ""
	}
	s.mu.Lock()
	ver := s.protocolVersion
	s.mu.Unlock()
	return ver
}

func (s *Session) ClientCapabilities() protocol.ClientCapabilities {
	var zero protocol.ClientCapabilities
	if !s.IsValid() {
		return zero
	}
	s.mu.Lock()
	caps := s.clientCaps
	s.mu.Unlock()
	return caps
}

func (s *Session) CompleteInitialize(negotiatedVer string, caps protocol.ClientCapabilities) error {
	if !s.IsValid() {
		return ErrSessionNotInitialized
	}
	if !protocol.IsSupportedProtocolVersion(negotiatedVer) || !caps.IsValid() {
		return fmt.Errorf("%w: initialize is invalid", protocol.ErrInvalidParams)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return s.closedErrLocked()
	}
	if s.initialized {
		return protocol.ErrReinitForbidden
	}
	s.initialized = true
	s.protocolVersion = negotiatedVer
	s.clientCaps = caps
	return nil
}

func (s *Session) MarkInitializedNotification() {
	if !s.IsValid() {
		return
	}
	s.mu.Lock()
	if !s.closed {
		s.initializedNoteSeen = true
	}
	s.mu.Unlock()
}

func (s *Session) BeginInflight(id protocol.RequestID, cancel context.CancelCauseFunc, cancellable bool) (*InflightEntry, error) {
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
	if _, exists := s.inflight[id]; exists {
		return nil, protocol.ErrDuplicateRequestID
	}
	entry := &InflightEntry{
		id:          id,
		cancel:      cancel,
		cancellable: cancellable,
		valid:       true,
	}
	s.inflight[id] = entry
	return entry, nil
}

func (s *Session) EndInflight(id protocol.RequestID, entry *InflightEntry) {
	if !s.IsValid() || entry == nil || !id.IsValid() {
		return
	}
	s.mu.Lock()
	if cur, ok := s.inflight[id]; ok && cur == entry {
		delete(s.inflight, id)
	}
	s.mu.Unlock()
}

func (s *Session) InflightCount() int {
	if !s.IsValid() {
		return 0
	}
	s.mu.Lock()
	n := len(s.inflight)
	s.mu.Unlock()
	return n
}

func (s *Session) CancelInflight(id protocol.RequestID, reason string) bool {
	if !s.IsValid() || !id.IsValid() {
		return false
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false
	}
	entry, ok := s.inflight[id]
	if !ok || !entry.cancellable {
		s.mu.Unlock()
		return false
	}
	entry.latchCancelCauseLocked(ErrClientCancelled)
	entry.cancelledByClient.Store(true)
	entry.cancelReason = reason
	s.mu.Unlock()
	entry.invokeLatchedCancel()
	return true
}

func (s *Session) DeliverResponse(resp protocol.Response) error {
	if !s.IsValid() {
		return protocol.ErrResponseUnknown
	}
	id, ok := resp.ID.Get()
	if !ok || !id.IsValid() {
		return protocol.ErrResponseUnknown
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return protocol.ErrResponseUnknown
	}
	pe, exists := s.pendingElicits[id]
	if !exists {
		s.mu.Unlock()
		return protocol.ErrResponseUnknown
	}
	delete(s.pendingElicits, id)
	pe.responseClaimed = true
	pe.respCh <- resp
	s.mu.Unlock()
	return nil
}

func (s *Session) AbortPendingElicits(cause error) {
	if !s.IsValid() {
		return
	}
	if cause == nil {
		cause = ErrSessionClosed
	}
	var cancelSends []context.CancelCauseFunc
	s.mu.Lock()
	if !s.elicitAborted {
		s.elicitAborted = true
		s.elicitAbortCause = cause
	}
	if len(s.pendingElicits) > 0 {
		cancelSends = make([]context.CancelCauseFunc, 0, len(s.pendingElicits))
		for id, pe := range s.pendingElicits {
			delete(s.pendingElicits, id)
			sendAbortNonBlocking(pe.abortCh, cause)
			if pe.cancelSend != nil {
				cancelSends = append(cancelSends, pe.cancelSend)
				pe.cancelSend = nil
			}
		}
	}
	s.mu.Unlock()
	for _, cancelSend := range cancelSends {
		cancelSend(cause)
	}
}

func (s *Session) Close(cause error) {
	if !s.IsValid() {
		return
	}
	if cause == nil {
		cause = ErrSessionClosed
	}
	var (
		sendCancels     []context.CancelCauseFunc
		inflightEntries []*InflightEntry
	)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.closeCause = cause
	close(s.closeCh)
	if len(s.pendingElicits) > 0 {
		sendCancels = make([]context.CancelCauseFunc, 0, len(s.pendingElicits))
	}
	if len(s.inflight) > 0 {
		inflightEntries = make([]*InflightEntry, 0, len(s.inflight))
	}
	for id, pe := range s.pendingElicits {
		delete(s.pendingElicits, id)
		sendAbortNonBlocking(pe.abortCh, cause)
		if pe.cancelSend != nil {
			sendCancels = append(sendCancels, pe.cancelSend)
			pe.cancelSend = nil
		}
	}
	for id, entry := range s.inflight {
		delete(s.inflight, id)
		if entry == nil {
			continue
		}
		entry.latchCancelCauseLocked(cause)
		if entry.cancel != nil {
			inflightEntries = append(inflightEntries, entry)
		}
	}
	s.mu.Unlock()
	for _, cancelSend := range sendCancels {
		cancelSend(cause)
	}
	for _, entry := range inflightEntries {
		entry.invokeLatchedCancel()
	}
}

func (s *Session) closedErrLocked() error {
	if s.closeCause != nil {
		return s.closeCause
	}
	return ErrSessionClosed
}

func sendAbortNonBlocking(ch chan error, cause error) {
	select {
	case ch <- cause:
	default:
	}
}
