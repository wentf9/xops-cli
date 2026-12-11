package pool

import (
	"context"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
	"sync"
	"sync/atomic"
	"time"
)

type PoolConfig struct {
	Dialer                   ports.DialerPort
	Clock                    ports.Clock
	Entropy                  ports.Entropy
	Bus                      *events.SystemBus
	Domain                   string
	AcquireBuffer            int
	MaxConns                 int
	MaxHandles               int
	TeardownGrace            time.Duration
	IdleTTL                  time.Duration
	DefaultKeepaliveInterval time.Duration
}

type PoolStats struct {
	ActiveConns, DialingConns, ActiveHandles int
	ActiveLeases                             int64
	TotalDials, DialErrors, CacheHits        uint64
	ParentCASRejections                      uint64
	TeardownCompleted, TeardownEscalations   uint64
	Halted, Closed                           bool
}

//xops:opaque
//xops:failclosed
type HandleStatus struct {
	kind          plan.HandleKindCode
	id            plan.HandleID
	gen           uint64
	planDigest    plan.PlanDigest
	binding       security.OperationBinding
	active, valid bool
}

func (s HandleStatus) IsValid() bool {
	return s.valid && s.kind.IsValid() && s.id.IsValid() && s.gen > 0 && s.planDigest.IsValid() && s.binding.IsValid()
}
func (s HandleStatus) IsZero() bool              { return !s.IsValid() }
func (s HandleStatus) Active() bool              { return s.IsValid() && s.active }
func (s HandleStatus) Kind() plan.HandleKindCode { return algebraic.OrZero(s.IsValid(), s.kind) }
func (s HandleStatus) ID() plan.HandleID         { return algebraic.OrZero(s.IsValid(), s.id) }
func (s HandleStatus) Generation() uint64        { return algebraic.OrZero(s.IsValid(), s.gen) }
func (s HandleStatus) PlanDigest() plan.PlanDigest {
	return algebraic.OrZero(s.IsValid(), s.planDigest)
}
func (s HandleStatus) Binding() security.OperationBinding {
	return algebraic.OrZero(s.IsValid(), s.binding)
}

type hopInstance struct {
	digest                        plan.HopDigest
	hopSpec                       plan.HopSpec
	epoch, parentEpoch            uint64
	parent                        *hopInstance
	conn                          ports.TransportConn
	revokeCtx                     context.Context
	revokeCancel                  context.CancelCauseFunc
	epochAtom                     atomic.Uint64
	active, closing, abortClaimed atomic.Bool
	closeOnce                     sync.Once
	closeDone                     chan struct{}
	activeLeases                  int
	pinnedHandles                 map[plan.HandleID]uint64
	children                      map[*hopInstance]struct{}
	planDigests                   map[plan.PlanDigest]struct{}
	lastUsed                      time.Time
	inActiveMap                   bool
}

func (h *hopInstance) isValidEpoch(expect uint64) bool {
	return h != nil && expect > 0 && h.active.Load() && h.epochAtom.Load() == expect
}
func (h *hopInstance) rootAncestor() *hopInstance {
	cur := h
	for cur != nil && cur.parent != nil {
		cur = cur.parent
	}
	return cur
}

const (
	waiterWaiting int32 = iota
	waiterGranted
	waiterCanceled
)

type acquireReply struct {
	inst *hopInstance
	err  error
}
type acquireWaiter struct {
	state   atomic.Int32
	replyCh chan acquireReply
	traceID security.TraceID
	opID    algebraic.Option[security.OperationID]
}

func newAcquireWaiter(tid security.TraceID, oid algebraic.Option[security.OperationID]) *acquireWaiter {
	return &acquireWaiter{replyCh: make(chan acquireReply, 1), traceID: tid, opID: oid}
}
func (w *acquireWaiter) claimGrant() bool {
	return w.state.CompareAndSwap(waiterWaiting, waiterGranted)
}
func (w *acquireWaiter) deliverGrant(inst *hopInstance, err error) {
	w.replyCh <- acquireReply{inst: inst, err: err}
}
func (w *acquireWaiter) tryGrant(inst *hopInstance, err error) bool {
	if !w.claimGrant() {
		return false
	}
	w.deliverGrant(inst, err)
	return true
}
func (w *acquireWaiter) isWaiting() bool {
	return w != nil && w.state.Load() == waiterWaiting
}
func (w *acquireWaiter) tryCancel() bool {
	return w.state.CompareAndSwap(waiterWaiting, waiterCanceled)
}

type dialInflight struct {
	digest            plan.HopDigest
	hopSpec           plan.HopSpec
	planDigest        algebraic.Option[plan.PlanDigest]
	parent            *hopInstance
	parentEpoch       uint64
	startedAt         time.Time
	dialCancel        context.CancelCauseFunc
	waiters           []*acquireWaiter
	parentPinReleased bool
}

type acquireKind uint8

const (
	acqFastPlan acquireKind = iota + 1
	acqHop
)

type acquireMsg struct {
	kind        acquireKind
	connPlan    plan.SealedConnectionPlan
	hopSpec     plan.HopSpec
	hopDigest   plan.HopDigest
	planDigest  algebraic.Option[plan.PlanDigest]
	parent      *hopInstance
	parentEpoch uint64
	waiter      *acquireWaiter
}

type controlKind uint8

const (
	ctrlReleaseLease controlKind = iota + 1
	ctrlDialDone
	ctrlCancelWaiter
	ctrlRetireHop
	ctrlRetirePlan
	ctrlRetireInstance
	ctrlKeepaliveFailed
	ctrlEvictIdle
	ctrlAbortRoot
	ctrlGateHalted
	ctrlPinHandle
	ctrlUnpinHandle
)

type pinHandleReply struct {
	inst *hopInstance
	err  error
}
type controlMsg struct {
	kind                 controlKind
	inst                 *hopInstance
	inflight             *dialInflight
	waiter               *acquireWaiter
	hopDigest            plan.HopDigest
	hopEpoch, handleGen  uint64
	planDigest           plan.PlanDigest
	handleID             plan.HandleID
	pinStrict, forceIdle bool
	conn                 ports.TransportConn
	err                  error
	cutoff               time.Time
	doneCh               chan struct{}
	countCh              chan int
	pinResCh             chan pinHandleReply
}
