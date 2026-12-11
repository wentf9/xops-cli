package events

import (
	"cmp"
	"context"
	"fmt"
	"iter"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
)

type OperationStreamConfig struct {
	TraceID         security.TraceID
	OperationID     security.OperationID
	OperationBuffer int
	MaxCoalesceKeys int
}

type OperationStreamStats struct {
	Published, Delivered, Coalesced          uint64
	BufferedOperations, PendingCoalescedKeys int
	Closed                                   bool
}

// OperationStream isolates one operation: BlockWithContext for Operation events, CoalesceLatest for Progress events;
// latches terminal OperationCompletedEvent and drains residual progress snapshots before emitting it.
//
//xops:opaque
//xops:failclosed
type OperationStream struct {
	traceID         security.TraceID
	opID            security.OperationID
	opCap           int
	maxCoalesceKeys int

	mu                                              sync.Mutex
	initialized, closed, completed, preferCoalesced bool
	opQueue                                         []Event
	opHead, opCount                                 int
	coalOrder                                       []string
	coalLatest                                      map[string]Event
	dataReady, spaceReady                           chan struct{}
	publishedTotal, deliveredTotal, coalN           uint64
}

func NewOperationStream(cfg OperationStreamConfig) (*OperationStream, error) {
	if !cfg.TraceID.IsValid() || !cfg.OperationID.IsValid() || cfg.OperationBuffer <= 0 || cfg.MaxCoalesceKeys < 0 {
		return nil, fieldErr(ErrInvalidStreamConfig, "operation_stream_config")
	}
	return &OperationStream{
		traceID: cfg.TraceID, opID: cfg.OperationID, opCap: cfg.OperationBuffer,
		maxCoalesceKeys: cmp.Or(cfg.MaxCoalesceKeys, defaultMaxCoalesceKeys),
		initialized:     true, opQueue: make([]Event, cfg.OperationBuffer), coalLatest: make(map[string]Event),
		dataReady: make(chan struct{}), spaceReady: make(chan struct{}),
	}, nil
}

func (s *OperationStream) TraceID() security.TraceID {
	if s == nil || !s.initialized {
		return algebraic.Zero[security.TraceID]()
	}
	return s.traceID
}
func (s *OperationStream) OperationID() security.OperationID {
	if s == nil || !s.initialized {
		return algebraic.Zero[security.OperationID]()
	}
	return s.opID
}

func (s *OperationStream) Emit(ctx context.Context, ev Event) error {
	if err := s.validateEmitInput(ctx, ev); err != nil {
		return err
	}
	switch ev.Backpressure() {
	case BackpressureCoalesceLatest:
		return s.emitCoalesced(ctx, ev)
	case BackpressureBlockWithContext:
		return s.emitBlocking(ctx, ev)
	default:
		return fmt.Errorf("%w: %s is not supported", ErrUnsupportedEventClass, ev.Backpressure().String())
	}
}

func (s *OperationStream) validateEmitInput(ctx context.Context, ev Event) error {
	if s == nil || !s.initialized {
		return ErrStreamNotInitialized
	}
	if ctx == nil {
		return ErrNilContext
	}
	if ev == nil || !ev.IsValid() {
		return ErrInvalidEvent
	}
	if cls := ev.Class(); cls != EventClassOperation && cls != EventClassProgress {
		return fmt.Errorf("%w: channel requires operation/progress event, got %s", ErrUnsupportedEventClass, cls.String())
	}
	meta := ev.Meta()
	if opID, ok := meta.OperationID().Get(); !meta.TraceID().Equal(s.traceID) || !ok || !opID.Equal(s.opID) {
		return fieldErr(ErrOperationMismatch, "trace_id/operation_id")
	}
	return nil
}

func (s *OperationStream) emitCoalesced(ctx context.Context, ev Event) error {
	if s.IsClosed() {
		return ErrStreamClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	key := ev.CoalesceKey()
	if key == "" {
		key = ev.Kind().String()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrStreamClosed
	}
	if s.completed {
		return fmt.Errorf("%w: cannot emit in state completed", ErrInvalidEvent)
	}
	s.upsertCoalescedLocked(key, ev)
	s.publishedTotal++
	s.notifyDataLocked()
	return nil
}

func (s *OperationStream) upsertCoalescedLocked(key string, ev Event) {
	if _, exists := s.coalLatest[key]; exists {
		s.coalLatest[key] = ev
		s.coalN++
		return
	}
	if len(s.coalLatest) >= s.maxCoalesceKeys && len(s.coalOrder) > 0 {
		s.popCoalKeyLocked()
		s.coalN++
	}
	s.coalOrder = append(s.coalOrder, key)
	s.coalLatest[key] = ev
}

func (s *OperationStream) emitBlocking(ctx context.Context, ev Event) error {
	for {
		if s.IsClosed() {
			return ErrStreamClosed
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		waitCh, done, err := s.tryEnqueueOp(ev)
		if done || err != nil {
			return err
		}
		select {
		case <-waitCh:
		case <-ctx.Done():
			if s.IsClosed() {
				return ErrStreamClosed
			}
			return ctx.Err()
		}
	}
}

func (s *OperationStream) tryEnqueueOp(ev Event) (<-chan struct{}, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, true, ErrStreamClosed
	}
	if s.completed {
		return nil, true, fmt.Errorf("%w: cannot emit in state completed", ErrInvalidEvent)
	}
	if s.opCount < s.opCap {
		s.opQueue[(s.opHead+s.opCount)%s.opCap] = ev
		s.opCount++
		s.publishedTotal++
		if ev.Kind() == EventKindOperationCompleted {
			s.completed = true
			s.notifySpaceLocked()
		}
		s.notifyDataLocked()
		return nil, true, nil
	}
	return s.spaceReady, false, nil
}

func (s *OperationStream) Next(ctx context.Context) (Event, bool, error) {
	if s == nil || !s.initialized {
		return nil, false, ErrStreamNotInitialized
	}
	if ctx == nil {
		return nil, false, ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	for {
		ev, ok, eof, waitCh := s.tryPopNext()
		if ok || eof {
			return ev, ok, nil
		}
		select {
		case <-waitCh:
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
}

func (s *OperationStream) tryPopNext() (Event, bool, bool, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	hasOp, hasCoal := s.opCount > 0, len(s.coalOrder) > 0
	if hasOp || hasCoal {
		s.deliveredTotal++
		if hasCoal && (!hasOp || s.preferCoalesced || s.opQueue[s.opHead].Kind() == EventKindOperationCompleted) {
			s.preferCoalesced = false
			return s.popCoalKeyLocked(), true, false, nil
		}
		s.preferCoalesced = true
		return s.popOpLocked(), true, false, nil
	}
	if s.closed {
		return nil, false, true, nil
	}
	return nil, false, false, s.dataReady
}

func (s *OperationStream) popOpLocked() Event {
	ev := s.opQueue[s.opHead]
	s.opQueue[s.opHead] = nil
	s.opHead = (s.opHead + 1) % s.opCap
	s.opCount--
	s.notifySpaceLocked()
	return ev
}

func (s *OperationStream) popCoalKeyLocked() Event {
	key := s.coalOrder[0]
	copy(s.coalOrder, s.coalOrder[1:])
	s.coalOrder[len(s.coalOrder)-1] = ""
	s.coalOrder = s.coalOrder[:len(s.coalOrder)-1]
	ev := s.coalLatest[key]
	delete(s.coalLatest, key)
	return ev
}

func (s *OperationStream) All(ctx context.Context) iter.Seq2[Event, error] {
	return iterNextStream(ctx, s.Next)
}

func (s *OperationStream) Close() {
	if s == nil || !s.initialized {
		return
	}
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.dataReady)
		close(s.spaceReady)
	}
	s.mu.Unlock()
}
func (s *OperationStream) IsClosed() bool {
	if s == nil || !s.initialized {
		return true
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	return closed
}
func (s *OperationStream) Stats() OperationStreamStats {
	if s == nil || !s.initialized {
		return OperationStreamStats{Closed: true}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return OperationStreamStats{s.publishedTotal, s.deliveredTotal, s.coalN, s.opCount, len(s.coalLatest), s.closed}
}

func (s *OperationStream) notifyDataLocked() {
	if !s.closed {
		close(s.dataReady)
		s.dataReady = make(chan struct{})
	}
}
func (s *OperationStream) notifySpaceLocked() {
	if !s.closed {
		close(s.spaceReady)
		s.spaceReady = make(chan struct{})
	}
}
