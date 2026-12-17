package pool

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
)

type ManagedResource interface {
	IsValid() bool
	Close() error
}

type ComparableManagedResource interface {
	ManagedResource
	comparable
}

type slotRecord struct {
	occupied        bool
	active          *atomic.Bool
	gen, boundEpoch uint64
	id              plan.HandleID
	kind            plan.HandleKindCode
	planDigest      plan.PlanDigest
	boundHop        plan.HopDigest
	binding         security.OperationBinding
	resource        ManagedResource
	revokeCtx       context.Context
	revokeCancel    context.CancelCauseFunc
}

type slotMap struct {
	mu         sync.Mutex
	maxHandles int
	nextGen    uint64
	slots      []slotRecord
	freeList   []uint32
	byID       map[plan.HandleID]uint32
	activeCnt  atomic.Int64
}

func newSlotMap(maxHandles int) *slotMap {
	return &slotMap{maxHandles: maxHandles, byID: make(map[plan.HandleID]uint32)}
}
func (m *slotMap) len() int {
	if m == nil {
		return 0
	}
	return int(m.activeCnt.Load())
}

func RegisterLeaseHandle[K plan.HandleKind, R ComparableManagedResource](p *Pool, lease *Lease, binding security.OperationBinding, resource R) (plan.ManagedHandle[K], error) {
	hopDig, hopEpoch, planDig, err := extractLeasePinMeta[K](p, lease, binding)
	if err != nil {
		return algebraic.Zero[plan.ManagedHandle[K]](), err
	}
	return registerHandleCore[K, R](p, planDig, binding, resource, hopDig, hopEpoch, true)
}

func RegisterHandle[K plan.HandleKind, R ComparableManagedResource](p *Pool, planDigest plan.PlanDigest, binding security.OperationBinding, resource R) (plan.ManagedHandle[K], error) {
	return registerHandleCore[K, R](p, planDigest, binding, resource, algebraic.Zero[plan.HopDigest](), 0, false)
}
func registerHandleCore[K plan.HandleKind, R ComparableManagedResource](
	p *Pool,
	planDigest plan.PlanDigest,
	binding security.OperationBinding,
	resource R,
	hopDigest plan.HopDigest,
	hopEpoch uint64,
	pinStrict bool,
) (plan.ManagedHandle[K], error) {
	var zero plan.ManagedHandle[K]
	if err := validateRegisterInputs[K](p, planDigest, binding, resource); err != nil {
		return zero, err
	}
	id, err := plan.NewHandleIDFrom(p.entropy)
	if err != nil {
		return zero, fmt.Errorf("%w: failed to generate HandleID: %w", ErrInvalidHandle, err)
	}
	meta, err := p.slots.allocateHandle(p, id, planDigest, binding, plan.HandleKindOf[K]())
	if err != nil {
		return zero, err
	}
	typed, err := plan.NewManagedHandle[K](meta.id, meta.gen, planDigest, binding)
	if err != nil {
		p.rollbackSlot(meta.id, meta.gen)
		return zero, err
	}
	inst, pinErr := p.pinHandleOnActor(meta.id, meta.gen, planDigest, hopDigest, hopEpoch, pinStrict)
	if pinErr != nil || (pinStrict && inst == nil) {
		p.rollbackSlot(meta.id, meta.gen)
		if pinErr != nil {
			return zero, pinErr
		}
		return zero, ErrLeaseRevoked
	}
	if err := p.slots.attachResource(p, meta.id, meta.gen, resource); err != nil {
		p.rollbackSlot(meta.id, meta.gen)
		if inst != nil {
			p.sendUnpinIfBound(inst.digest, inst.epoch, meta.id, meta.gen)
		}
		return zero, err
	}
	p.emitHandleEvent(events.PoolActionMuxHandover, typed.Kind(), typed.ID(), planDigest, typed.Generation(), "managed handle registered")
	return typed, nil
}
func (p *Pool) pinHandleOnActor(id plan.HandleID, gen uint64, pd plan.PlanDigest, hopDig plan.HopDigest, hopEpoch uint64, strict bool) (*hopInstance, error) {
	pinResCh := make(chan pinHandleReply, 1)
	if !p.actor.SendControl(controlMsg{kind: ctrlPinHandle, hopDigest: hopDig, hopEpoch: hopEpoch, planDigest: pd, handleID: id, handleGen: gen, pinStrict: strict, pinResCh: pinResCh}) {
		return nil, p.terminalStateError()
	}
	select {
	case rep := <-pinResCh:
		return rep.inst, rep.err
	case <-p.actor.Done():
		return nil, p.terminalStateError()
	}
}
func validateRegisterInputs[K plan.HandleKind, R ComparableManagedResource](p *Pool, planDigest plan.PlanDigest, binding security.OperationBinding, resource R) error {
	if err := checkPoolAvailable(p); err != nil {
		return err
	}
	if err := validateHandleBinding[K](planDigest, binding); err != nil {
		return err
	}
	return checkValidManagedResource(resource)
}
func checkPoolAvailable(p *Pool) error {
	switch {
	case p == nil || !p.initialized:
		return ErrPoolNotInitialized
	case p.halted.Load():
		return p.haltCause()
	case p.closed.Load():
		return ErrPoolClosed
	default:
		return nil
	}
}

type allocatedSlotMeta struct {
	id        plan.HandleID
	gen       uint64
	revokeCtx context.Context
	active    *atomic.Bool
}

func (m *slotMap) allocateHandle(p *Pool, id plan.HandleID, planDigest plan.PlanDigest, binding security.OperationBinding, kind plan.HandleKindCode) (allocatedSlotMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := checkPoolAvailable(p); err != nil {
		return allocatedSlotMeta{}, err
	}
	if m.maxHandles > 0 && len(m.byID) >= m.maxHandles {
		return allocatedSlotMeta{}, ErrHandleLimitExceeded
	}
	if _, dup := m.byID[id]; dup {
		return allocatedSlotMeta{}, ErrInvalidHandle
	}
	idx := m.claimFreeSlotLocked()
	m.nextGen++
	gen := m.nextGen
	revokeCtx, revokeCancel := context.WithCancelCause(p.haltCtx)
	slotActive := new(atomic.Bool)
	slotActive.Store(true)
	m.slots[idx] = slotRecord{
		occupied: true, active: slotActive, gen: gen, id: id, kind: kind, planDigest: planDigest,
		binding: binding, revokeCtx: revokeCtx, revokeCancel: revokeCancel,
	}
	m.byID[id] = idx
	m.activeCnt.Store(int64(len(m.byID)))
	return allocatedSlotMeta{id: id, gen: gen, revokeCtx: revokeCtx, active: slotActive}, nil
}
func (m *slotMap) attachResource(p *Pool, id plan.HandleID, gen uint64, res ManagedResource) error {
	_, err := m.attachResourceInternal(p, id, gen, res, false)
	return err
}
func (m *slotMap) attachResourceOrReserveClose(p *Pool, id plan.HandleID, gen uint64, res ManagedResource) (bool, error) {
	return m.attachResourceInternal(p, id, gen, res, true)
}
func (m *slotMap) attachResourceInternal(p *Pool, id plan.HandleID, gen uint64, res ManagedResource, reserveOnErr bool) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := checkPoolAvailable(p); err != nil {
		if idx, ok := m.byID[id]; ok && m.slots[idx].gen == gen && m.slots[idx].resource == nil {
			rec := m.slots[idx]
			_ = m.evictIndexLocked(idx, err)
			p.sendUnpinIfBound(rec.boundHop, rec.boundEpoch, rec.id, rec.gen)
		}
		reserved := false
		if reserveOnErr && res != nil {
			reserved = p.tryIncTeardownPending()
		}
		return reserved, err
	}
	idx, ok := m.byID[id]
	if !ok || !m.slots[idx].occupied || m.slots[idx].gen != gen || m.slots[idx].active == nil || !m.slots[idx].active.Load() {
		reserved := false
		if reserveOnErr && res != nil {
			reserved = p.tryIncTeardownPending()
		}
		return reserved, ErrHandleRevoked
	}
	m.slots[idx].resource = res
	return false, nil
}
func (m *slotMap) claimFreeSlotLocked() uint32 {
	if n := len(m.freeList); n > 0 {
		idx := m.freeList[n-1]
		m.freeList = m.freeList[:n-1]
		return idx
	}
	idx := uint32(len(m.slots))
	m.slots = append(m.slots, slotRecord{})
	return idx
}
func (m *slotMap) bindSlotToHop(id plan.HandleID, gen uint64, hopDig plan.HopDigest, hopEpoch uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx, ok := m.byID[id]
	if !ok || !m.slots[idx].occupied || m.slots[idx].gen != gen {
		return false
	}
	m.slots[idx].boundHop, m.slots[idx].boundEpoch = hopDig, hopEpoch
	return true
}
func (p *Pool) rollbackSlot(id plan.HandleID, gen uint64) {
	p.slots.mu.Lock()
	if idx, ok := p.slots.byID[id]; ok && p.slots.slots[idx].gen == gen && p.slots.slots[idx].resource == nil {
		rec := p.slots.slots[idx]
		_ = p.slots.evictIndexLocked(idx, ErrHandleRevoked)
		p.sendUnpinIfBound(rec.boundHop, rec.boundEpoch, rec.id, rec.gen)
	}
	p.slots.mu.Unlock()
}

//xops:syncclosure
//xops:borrowed
func WithManagedHandle[K plan.HandleKind, R ComparableManagedResource](
	ctx context.Context, p *Pool, handle plan.ManagedHandle[K], fn func(ctx context.Context, res R) error,
) error {
	if err := checkWithHandleArgs(ctx, p, fn == nil, !handle.IsValid()); err != nil {
		return err
	}
	typed, revokeCtx, err := lookupTypedHandle[K, R](p, handle)
	if err != nil {
		return err
	}
	scopedCtx, cleanup := deriveRevocableContext(ctx, revokeCtx)
	defer cleanup()
	if err := checkPreHandleCallback(p, revokeCtx, typed); err != nil {
		return err
	}
	return fn(scopedCtx, typed)
}
func checkWithHandleArgs(ctx context.Context, p *Pool, nilFn, invalidHandle bool) error {
	if err := checkPoolAvailable(p); err != nil {
		return err
	}
	switch {
	case ctx == nil:
		return ErrNilContext
	case nilFn:
		return ErrNilCallback
	case invalidHandle:
		return ErrInvalidHandle
	default:
		return ctx.Err()
	}
}
func checkPreHandleCallback[R ComparableManagedResource](p *Pool, revokeCtx context.Context, typed R) error {
	if err := checkPoolAvailable(p); err != nil {
		return err
	}
	if revokeCtx.Err() != nil {
		return ErrHandleRevoked
	}
	var zeroRes R
	if typed == zeroRes || !typed.IsValid() {
		return ErrInvalidResource
	}
	return nil
}
func lookupTypedHandle[K plan.HandleKind, R ComparableManagedResource](p *Pool, handle plan.ManagedHandle[K]) (R, context.Context, error) {
	var zero R
	p.slots.mu.Lock()
	defer p.slots.mu.Unlock()
	if err := checkPoolAvailable(p); err != nil {
		return zero, nil, err
	}
	rec, err := p.slots.matchLocked(handle.ID(), handle.Kind(), handle.Generation(), handle.PlanDigest(), handle.Binding())
	if err != nil {
		return zero, nil, err
	}
	typed, ok := rec.resource.(R)
	if !ok {
		return zero, nil, ErrHandleTypeMismatch
	}
	return typed, rec.revokeCtx, nil
}

func ReleaseHandle[K plan.HandleKind](p *Pool, handle plan.ManagedHandle[K]) error {
	if p == nil || !p.initialized {
		return ErrPoolNotInitialized
	}
	if !handle.IsValid() {
		return ErrInvalidHandle
	}
	p.slots.mu.Lock()
	rec, err := p.slots.matchLocked(handle.ID(), handle.Kind(), handle.Generation(), handle.PlanDigest(), handle.Binding())
	if err != nil {
		p.slots.mu.Unlock()
		return err
	}
	idx := p.slots.byID[handle.ID()]
	res := p.slots.evictIndexLocked(idx, ErrHandleRevoked)
	if res != nil {
		p.incTeardownPending()
		defer p.scheduleResourceCloseReserved(res)
	}
	p.sendUnpinIfBound(rec.boundHop, rec.boundEpoch, rec.id, rec.gen)
	p.slots.mu.Unlock()
	p.emitHandleEvent(events.PoolActionRetired, rec.kind, rec.id, rec.planDigest, rec.gen, "managed handle released")
	return nil
}

func InspectHandle[K plan.HandleKind](p *Pool, handle plan.ManagedHandle[K]) (HandleStatus, error) {
	if err := checkPoolAvailable(p); err != nil {
		return HandleStatus{}, err
	}
	if !handle.IsValid() {
		return HandleStatus{}, ErrInvalidHandle
	}
	p.slots.mu.Lock()
	rec, err := p.slots.matchLocked(handle.ID(), handle.Kind(), handle.Generation(), handle.PlanDigest(), handle.Binding())
	if err != nil {
		p.slots.mu.Unlock()
		return HandleStatus{}, err
	}
	status := HandleStatus{
		kind: rec.kind, id: rec.id, gen: rec.gen, planDigest: rec.planDigest, binding: rec.binding,
		active: rec.occupied && !p.halted.Load() && !p.closed.Load(), valid: true,
	}
	p.slots.mu.Unlock()
	return status, nil
}

type revokedSlot struct {
	id         plan.HandleID
	kind       plan.HandleKindCode
	gen        uint64
	pd         plan.PlanDigest
	boundHop   plan.HopDigest
	boundEpoch uint64
	res        ManagedResource
}

func (p *Pool) RevokeHandlesByPlan(planDigest plan.PlanDigest) int {
	if p == nil || !p.initialized || !planDigest.IsValid() {
		return 0
	}
	evicted := p.evictMatchingSlots(ErrHandleRevoked, true, func(rec slotRecord) bool {
		return rec.occupied && rec.planDigest.Equal(planDigest)
	})
	p.finalizeRevokedSlots(evicted, events.PoolActionEvicted, "revoked by plan digest")
	return len(evicted)
}

func (p *Pool) revokeSlotsForHop(pinned map[plan.HandleID]uint64, cause error) {
	if p == nil || p.slots == nil || len(pinned) == 0 {
		return
	}
	cause = cmp.Or(cause, ErrHandleRevoked)
	evicted := p.evictMatchingSlots(cause, false, func(rec slotRecord) bool {
		gen, ok := pinned[rec.id]
		return ok && rec.occupied && rec.gen == gen
	})
	p.finalizeRevokedSlots(evicted, events.PoolActionEvicted, "revoked by detached hop")
}

func (p *Pool) revokeAllSlots(action events.PoolEventAction, cause error) {
	if p == nil || p.slots == nil {
		return
	}
	evicted := p.evictMatchingSlots(cause, false, func(slotRecord) bool { return true })
	p.finalizeRevokedSlots(evicted, action, cause.Error())
}
func (p *Pool) evictMatchingSlots(cause error, sendUnpin bool, match func(slotRecord) bool) []revokedSlot {
	var evicted []revokedSlot
	p.slots.mu.Lock()
	for id, idx := range p.slots.byID {
		rec := p.slots.slots[idx]
		if match(rec) {
			res := p.slots.evictIndexLocked(idx, cause)
			if res != nil {
				p.incTeardownPending()
			}
			if sendUnpin {
				p.sendUnpinIfBound(rec.boundHop, rec.boundEpoch, id, rec.gen)
			}
			evicted = append(evicted, revokedSlot{id: id, kind: rec.kind, gen: rec.gen, pd: rec.planDigest, boundHop: rec.boundHop, boundEpoch: rec.boundEpoch, res: res})
		}
	}
	p.slots.mu.Unlock()
	return evicted
}
func (p *Pool) finalizeRevokedSlots(evicted []revokedSlot, action events.PoolEventAction, detail string) {
	if len(evicted) == 0 {
		return
	}
	slices.SortFunc(evicted, func(a, b revokedSlot) int { return cmp.Compare(a.gen, b.gen) })
	scheduled := 0
	defer func() {
		for i := scheduled; i < len(evicted); i++ {
			p.scheduleResourceCloseReserved(evicted[i].res)
		}
	}()
	for i, ev := range evicted {
		p.emitHandleEvent(action, ev.kind, ev.id, ev.pd, ev.gen, detail)
		scheduled = i + 1
		p.scheduleResourceCloseReserved(ev.res)
	}
}
func (p *Pool) sendUnpinIfBound(hopDig plan.HopDigest, hopEpoch uint64, id plan.HandleID, gen uint64) {
	if hopEpoch == 0 || !hopDig.IsValid() || p.actor == nil {
		return
	}
	p.actor.SendControl(controlMsg{kind: ctrlUnpinHandle, hopDigest: hopDig, hopEpoch: hopEpoch, handleID: id, handleGen: gen})
}
func (m *slotMap) matchLocked(id plan.HandleID, kind plan.HandleKindCode, gen uint64, pd plan.PlanDigest, binding security.OperationBinding) (slotRecord, error) {
	idx, ok := m.byID[id]
	if !ok || m.slots[idx].resource == nil {
		return slotRecord{}, ErrHandleNotFound
	}
	rec := m.slots[idx]
	if rec.gen != gen {
		return slotRecord{}, ErrHandleGenerationMismatch
	}
	if rec.kind != kind || !rec.planDigest.Equal(pd) || !rec.binding.Equal(binding) {
		return slotRecord{}, ErrHandleBindingMismatch
	}
	return rec, nil
}
func (m *slotMap) evictIndexLocked(idx uint32, cause error) ManagedResource {
	rec := &m.slots[idx]
	res, id, gen := rec.resource, rec.id, rec.gen
	if rec.active != nil {
		rec.active.Store(false)
	}
	if rec.revokeCancel != nil {
		rec.revokeCancel(cause)
	}
	delete(m.byID, id)
	m.slots[idx] = slotRecord{gen: gen}
	m.freeList = append(m.freeList, idx)
	m.activeCnt.Store(int64(len(m.byID)))
	return res
}
func (p *Pool) emitHandleEvent(action events.PoolEventAction, kind plan.HandleKindCode, id plan.HandleID, pd plan.PlanDigest, gen uint64, detail string) {
	p.emitPoolEvent(poolEventInput{
		action: action, planDigest: algebraic.Some(pd), handleKind: algebraic.Some(kind),
		handleID: algebraic.Some(id), generation: gen, detail: detail,
	})
}
