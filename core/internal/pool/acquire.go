package pool

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/foundation/actor"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
)

//xops:syncclosure
//xops:borrowed
func (p *Pool) WithLease(ctx context.Context, connPlan plan.SealedConnectionPlan, fn func(ctx context.Context, lease *Lease) error) error {
	if err := p.checkAcquirePreconditions(ctx, fn != nil); err != nil {
		return err
	}
	if !connPlan.IsValid() {
		return ErrInvalidPlan
	}
	inst, err := p.acquirePlan(ctx, connPlan)
	if err != nil {
		return err
	}
	return p.invokeSingleLease(ctx, connPlan, inst, fn)
}
func (p *Pool) invokeSingleLease(ctx context.Context, connPlan plan.SealedConnectionPlan, inst *hopInstance, fn func(ctx context.Context, lease *Lease) error) error {
	leaseID := p.nextLeaseID()
	scope, err := trace.NewLeaseScope(p.domain, leaseID)
	if err != nil {
		p.releaseHopLease(inst)
		return err
	}
	leaseCtx, cleanupCtx := deriveRevocableContext(ctx, inst.revokeCtx)
	scopedCtx, err := trace.WithLeaseScope(leaseCtx, scope)
	if err != nil {
		cleanupCtx()
		p.releaseHopLease(inst)
		return err
	}
	lease := newLease(p, inst, connPlan.PlanDigest(), leaseID)
	defer func() { lease.invalidate(); cleanupCtx(); p.releaseHopLease(inst) }()
	if err := p.checkPreCallbackAlive(inst); err != nil {
		return err
	}
	return fn(scopedCtx, lease)
}

//xops:syncclosure
//xops:borrowed
func (p *Pool) WithMultiLease(ctx context.Context, plans []plan.SealedConnectionPlan, fn func(ctx context.Context, leases []*Lease) error) error {
	if err := p.checkAcquirePreconditions(ctx, fn != nil); err != nil {
		return err
	}
	if len(plans) == 0 {
		return ErrEmptyPlanList
	}
	uniquePlans, origToUnique, err := canonicalizePlanList(plans)
	if err != nil {
		return err
	}
	acquired, err := p.acquireCanonicalPlans(ctx, uniquePlans)
	if err != nil {
		return err
	}
	return p.invokeMultiLease(ctx, plans, origToUnique, acquired, fn)
}

type indexedPlan struct {
	origIdx int
	plan    plan.SealedConnectionPlan
}

func canonicalizePlanList(plans []plan.SealedConnectionPlan) ([]plan.SealedConnectionPlan, []int, error) {
	items := make([]indexedPlan, len(plans))
	for i, pl := range plans {
		if !pl.IsValid() {
			return nil, nil, fmt.Errorf("%w: plans[%d] is invalid", ErrInvalidPlan, i)
		}
		items[i] = indexedPlan{origIdx: i, plan: pl}
	}
	slices.SortFunc(items, func(a, b indexedPlan) int {
		if c := cmp.Compare(a.plan.Len(), b.plan.Len()); c != 0 {
			return c
		}
		return a.plan.PlanDigest().Compare(b.plan.PlanDigest())
	})
	unique := make([]plan.SealedConnectionPlan, 0, len(items))
	origToUnique := make([]int, len(items))
	for _, it := range items {
		if len(unique) == 0 || !unique[len(unique)-1].PlanDigest().Equal(it.plan.PlanDigest()) {
			unique = append(unique, it.plan)
		}
		origToUnique[it.origIdx] = len(unique) - 1
	}
	return unique, origToUnique, nil
}
func (p *Pool) acquireCanonicalPlans(ctx context.Context, uniquePlans []plan.SealedConnectionPlan) ([]*hopInstance, error) {
	acquired := make([]*hopInstance, 0, len(uniquePlans))
	for _, pl := range uniquePlans {
		inst, err := p.acquirePlan(ctx, pl)
		if err != nil {
			p.releaseAllHops(acquired)
			return nil, err
		}
		acquired = append(acquired, inst)
	}
	return acquired, nil
}
func (p *Pool) invokeMultiLease(ctx context.Context, origPlans []plan.SealedConnectionPlan, origToUnique []int, acquired []*hopInstance, fn func(ctx context.Context, leases []*Lease) error) error {
	leaseID := p.nextLeaseID()
	scope, err := trace.NewLeaseScope(p.domain, leaseID)
	if err != nil {
		p.releaseAllHops(acquired)
		return err
	}
	leaseCtx, cleanups := combineRevocableContexts(ctx, acquired)
	scopedCtx, err := trace.WithLeaseScope(leaseCtx, scope)
	if err != nil {
		runCleanupsReverse(cleanups)
		p.releaseAllHops(acquired)
		return err
	}
	leases := make([]*Lease, len(origPlans))
	for i, pl := range origPlans {
		leases[i] = newLease(p, acquired[origToUnique[i]], pl.PlanDigest(), leaseID)
	}
	defer func() {
		for _, l := range leases {
			l.invalidate()
		}
		runCleanupsReverse(cleanups)
		p.releaseAllHops(acquired)
	}()
	if err := p.checkPreCallbackAlive(acquired...); err != nil {
		return err
	}
	return fn(scopedCtx, leases)
}
func (p *Pool) checkPreCallbackAlive(insts ...*hopInstance) error {
	if err := checkPoolAvailable(p); err != nil {
		return err
	}
	for _, inst := range insts {
		if inst == nil || !inst.active.Load() {
			return ErrLeaseRevoked
		}
	}
	return nil
}
func combineRevocableContexts(parent context.Context, insts []*hopInstance) (context.Context, []func()) {
	cur, cleanups := parent, make([]func(), 0, len(insts))
	for _, inst := range insts {
		next, cleanup := deriveRevocableContext(cur, inst.revokeCtx)
		cur, cleanups = next, append(cleanups, cleanup)
	}
	return cur, cleanups
}
func runCleanupsReverse(cleanups []func()) {
	for i := len(cleanups) - 1; i >= 0; i-- {
		cleanups[i]()
	}
}
func (p *Pool) releaseAllHops(insts []*hopInstance) {
	for i := len(insts) - 1; i >= 0; i-- {
		p.releaseHopLease(insts[i])
	}
}
func (p *Pool) checkAcquirePreconditions(ctx context.Context, hasFn bool) error {
	if err := checkPoolAvailable(p); err != nil {
		return err
	}
	switch {
	case ctx == nil:
		return ErrNilContext
	case !hasFn:
		return ErrNilCallback
	}
	if err := trace.CheckNonReentrant(ctx); err != nil {
		return err
	}
	return ctx.Err()
}
func (p *Pool) acquirePlan(ctx context.Context, connPlan plan.SealedConnectionPlan) (*hopInstance, error) {
	leafDig, ok := connPlan.HopDigestAt(connPlan.Len() - 1)
	if !ok {
		return nil, ErrInvalidPlan
	}
	tid, oid := traceFromContextOrDefault(ctx, p.poolTraceID)
	inst, err := p.submitAcquire(ctx, acquireMsg{kind: acqFastPlan, connPlan: connPlan, hopDigest: leafDig, waiter: newAcquireWaiter(tid, oid)})
	if err == nil || !errors.Is(err, errFastPathMiss) {
		return inst, err
	}
	return p.acquireMultiHopPlan(ctx, connPlan)
}
func (p *Pool) acquireMultiHopPlan(ctx context.Context, connPlan plan.SealedConnectionPlan) (*hopInstance, error) {
	var parent *hopInstance
	var parentEpoch uint64
	hopCount := connPlan.Len()
	for i := range hopCount {
		hop, okH := connPlan.HopAt(i)
		dig, okD := connPlan.HopDigestAt(i)
		if !okH || !okD {
			p.releaseHopLease(parent)
			return nil, ErrInvalidPlan
		}
		var pdOpt algebraic.Option[plan.PlanDigest]
		if i == hopCount-1 {
			pdOpt = algebraic.Some(connPlan.PlanDigest())
		}
		inst, err := p.acquireHop(ctx, hop, dig, pdOpt, parent, parentEpoch)
		if parent != nil {
			p.releaseHopLease(parent)
		}
		if err != nil {
			return nil, err
		}
		parent, parentEpoch = inst, inst.epoch
	}
	return parent, nil
}
func (p *Pool) acquireHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, pdOpt algebraic.Option[plan.PlanDigest], parent *hopInstance, parentEpoch uint64) (*hopInstance, error) {
	tid, oid := traceFromContextOrDefault(ctx, p.poolTraceID)
	return p.submitAcquire(ctx, acquireMsg{kind: acqHop, hopSpec: hop, hopDigest: dig, planDigest: pdOpt, parent: parent, parentEpoch: parentEpoch, waiter: newAcquireWaiter(tid, oid)})
}
func (p *Pool) submitAcquire(ctx context.Context, msg acquireMsg) (*hopInstance, error) {
	if err := p.actor.SendAcquire(ctx, msg); err != nil {
		if errors.Is(err, actor.ErrActorStopped) {
			return nil, p.terminalStateError()
		}
		return nil, err
	}
	select {
	case rep := <-msg.waiter.replyCh:
		return rep.inst, rep.err
	case <-ctx.Done():
		return p.cancelOrDrainWaiter(msg, ctx.Err())
	case <-p.actor.Done():
		return p.cancelOrDrainWaiter(msg, p.terminalStateError())
	}
}
func (p *Pool) cancelOrDrainWaiter(msg acquireMsg, fallbackErr error) (*hopInstance, error) {
	if msg.waiter.tryCancel() {
		p.actor.SendControl(controlMsg{kind: ctrlCancelWaiter, hopDigest: msg.hopDigest, waiter: msg.waiter})
		return nil, fallbackErr
	}
	select {
	case rep := <-msg.waiter.replyCh:
		if rep.err == nil && rep.inst != nil {
			p.releaseHopLease(rep.inst)
		}
	case <-p.actor.Done():
		// Guard against permanent block if the actor panicked between claimGrant() and deliverGrant().
		select {
		case rep := <-msg.waiter.replyCh:
			if rep.err == nil && rep.inst != nil {
				p.releaseHopLease(rep.inst)
			}
		default:
		}
	}
	return nil, fallbackErr
}

func (p *Pool) releaseHopLease(inst *hopInstance) {
	if p == nil || !p.initialized || inst == nil {
		return
	}
	doneCh := make(chan struct{})
	if !p.actor.SendControl(controlMsg{kind: ctrlReleaseLease, inst: inst, doneCh: doneCh}) {
		p.activeLeases.Add(-1)
		return
	}
	select {
	case <-doneCh:
	case <-p.actor.Done():
	}
}
