package pool

import (
	"context"
	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
	"time"
)

func (p *Pool) runDial(dialCtx context.Context, inf *dialInflight, parentConn ports.TransportConn) {
	conn, err := p.dialer.DialHop(dialCtx, inf.hopSpec, inf.digest, parentConn)
	if !p.actor.SendControl(controlMsg{
		kind:     ctrlDialDone,
		inflight: inf,
		conn:     conn,
		err:      err,
	}) {
		p.scheduleOrphanConnClose(conn)
	}
}

func (p *Pool) startKeepalive(inst *hopInstance) {
	interval := inst.hopSpec.Transport().ServerAliveInterval().Std()
	if interval <= 0 {
		interval = p.defaultKeepaliveInterval
	}
	if interval <= 0 {
		return
	}
	maxMisses := max(inst.hopSpec.Transport().ServerAliveCountMax(), 1)
	_ = p.workNursery.Go(func(_ context.Context) error {
		p.runKeepalive(inst.revokeCtx, inst, interval, maxMisses)
		return nil
	})
}
func (p *Pool) runKeepalive(ctx context.Context, inst *hopInstance, interval time.Duration, maxMisses uint32) {
	tm := p.clock.NewTimer(interval)
	defer tm.Stop()
	var misses uint32
	for {
		select {
		case <-ctx.Done():
			return
		case <-tm.C():
		}
		if !inst.active.Load() || ctx.Err() != nil {
			return
		}
		err := p.sendBoundedKeepalive(ctx, inst, interval)
		if err == nil {
			misses = 0
			tm.Reset(interval)
			continue
		}
		if ctx.Err() != nil {
			return
		}
		misses++
		if misses >= maxMisses {
			p.actor.SendControl(controlMsg{
				kind: ctrlKeepaliveFailed,
				inst: inst,
				err:  err,
			})
			return
		}
		tm.Reset(interval)
	}
}

func (p *Pool) sendBoundedKeepalive(ctx context.Context, inst *hopInstance, timeout time.Duration) error {
	probeCtx, cancelProbe := context.WithCancelCause(ctx)
	defer cancelProbe(nil)
	var probeErr error
	runErr := conc.RunScoped(probeCtx, func(_ context.Context, n *conc.Nursery) error {
		ptm := p.clock.NewTimer(timeout)
		if gErr := n.Go(func(wCtx context.Context) error {
			defer ptm.Stop()
			select {
			case <-wCtx.Done():
				return nil
			case <-ptm.C():
				cancelProbe(context.DeadlineExceeded)
				return nil
			}
		}); gErr != nil {
			ptm.Stop()
			return gErr
		}
		probeErr = inst.conn.SendKeepalive(probeCtx)
		if probeErr == nil {
			probeErr = probeCtx.Err()
		}
		return nil
	})
	if probeErr != nil {
		return probeErr
	}
	return runErr
}

func (p *Pool) runIdleSweeper(ctx context.Context) error {
	step := max(p.idleTTL/2, time.Millisecond)
	tm := p.clock.NewTimer(step)
	defer tm.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tm.C():
			p.actor.SendControl(controlMsg{
				kind:   ctrlEvictIdle,
				cutoff: p.clock.Now().Add(-p.idleTTL),
			})
			tm.Reset(step)
		}
	}
}
func (p *Pool) incTeardownPending() {
	p.tdMu.Lock()
	if p.tdPending == 0 {
		p.tdIdleCh = make(chan struct{})
	}
	p.tdPending++
	p.tdMu.Unlock()
}
func (p *Pool) sealTeardownPending() {
	p.tdMu.Lock()
	p.tdSealed = true
	p.tdMu.Unlock()
}
func (p *Pool) tryIncTeardownPending() bool {
	p.tdMu.Lock()
	defer p.tdMu.Unlock()
	if p.tdSealed {
		return false
	}
	if p.tdPending == 0 {
		p.tdIdleCh = make(chan struct{})
	}
	p.tdPending++
	return true
}
func (p *Pool) decTeardownPending() {
	p.tdMu.Lock()
	p.tdPending--
	if p.tdPending == 0 {
		close(p.tdIdleCh)
	}
	p.tdMu.Unlock()
}

func (p *Pool) commitActiveConnsAndTeardown(batch []*hopInstance, activeCount int64) {
	if len(batch) == 0 {
		p.activeConns.Store(activeCount)
		return
	}
	p.incTeardownPending()
	p.activeConns.Store(activeCount)
	p.scheduleTeardownBatchReserved(batch)
}

func (p *Pool) scheduleTeardownBatchReserved(batch []*hopInstance) {
	if len(batch) == 0 {
		p.decTeardownPending()
		return
	}
	if err := p.teardownNursery.Go(func(_ context.Context) error {
		defer p.decTeardownPending()
		p.executeTeardownBatch(batch)
		return nil
	}); err != nil {
		defer p.decTeardownPending()
		for _, inst := range batch {
			p.closeInstanceDirect(inst)
		}
	}
}
func (p *Pool) executeTeardownBatch(batch []*hopInstance) {
	for _, inst := range batch {
		p.teardownSingleInstance(inst)
	}
}

func (p *Pool) teardownSingleInstance(inst *hopInstance) {
	if inst == nil || inst.conn == nil {
		return
	}
	alreadyClosing := inst.closing.Swap(true)
	if !alreadyClosing {
		p.launchInstanceCloseWorker(inst)
	}
	tm := p.clock.NewTimer(p.teardownGrace)
	defer tm.Stop()
	select {
	case <-inst.closeDone:
		if !alreadyClosing {
			p.teardownCompleted.Add(1)
		}
	case <-tm.C():
		if !alreadyClosing {
			p.teardownEscalated.Add(1)
			p.escalateStuckTeardown(inst)
		}
	}
}
func (p *Pool) launchInstanceCloseWorker(inst *hopInstance) {
	if err := p.teardownNursery.Go(func(_ context.Context) error {
		p.closeInstanceDirect(inst)
		return nil
	}); err != nil {
		p.closeInstanceDirect(inst)
	}
}
func (p *Pool) closeInstanceDirect(inst *hopInstance) {
	if inst == nil || inst.conn == nil {
		return
	}
	inst.closeOnce.Do(func() {
		defer close(inst.closeDone)
		_ = inst.conn.Close()
	})
}

func (p *Pool) escalateStuckTeardown(inst *hopInstance) {
	root := inst.rootAncestor()
	if root == nil || root == inst {
		p.emitDiagnostic(events.SeverityWarn, "teardown_grace_exceeded", "root transport close exceeded 90ms teardown grace")
		return
	}
	doneCh := make(chan struct{})
	if p.actor.SendControl(controlMsg{
		kind:   ctrlAbortRoot,
		inst:   root,
		doneCh: doneCh,
	}) {
		select {
		case <-doneCh:
		case <-p.actor.Done():
			p.fallbackAbortRootDirect(root)
		}
		return
	}
	p.fallbackAbortRootDirect(root)
}
func (p *Pool) fallbackAbortRootDirect(root *hopInstance) {
	if root == nil || !root.abortClaimed.CompareAndSwap(false, true) {
		return
	}
	p.deactivateInstance(root, ErrTeardownEscalated)
	if !root.closing.Swap(true) {
		p.launchInstanceCloseWorker(root)
	}
}

func (p *Pool) scheduleOrphanConnClose(conn ports.TransportConn) { p.scheduleCloserBounded(conn) }
func (p *Pool) scheduleResourceCloseReserved(res ManagedResource) {
	p.scheduleCloserBoundedReserved(res)
}
func (p *Pool) scheduleCloserBounded(c closeOnly) {
	if c == nil {
		return
	}
	p.incTeardownPending()
	p.scheduleCloserBoundedReserved(c)
}
func (p *Pool) scheduleCloserBoundedReserved(c closeOnly) {
	if c == nil {
		return
	}
	if err := p.teardownNursery.Go(func(_ context.Context) error {
		defer p.decTeardownPending()
		p.closeCloserBounded(c)
		return nil
	}); err != nil {
		defer p.decTeardownPending()
		_ = c.Close()
	}
}

type closeOnly interface {
	Close() error
}

func (p *Pool) closeCloserBounded(c closeOnly) {
	done := make(chan struct{})
	if err := p.teardownNursery.Go(func(_ context.Context) error {
		defer close(done)
		_ = c.Close()
		return nil
	}); err != nil {
		_ = c.Close()
		p.teardownCompleted.Add(1)
		return
	}
	tm := p.clock.NewTimer(p.teardownGrace)
	defer tm.Stop()
	select {
	case <-done:
		p.teardownCompleted.Add(1)
	case <-tm.C():
		p.teardownEscalated.Add(1)
		p.emitDiagnostic(events.SeverityWarn, "resource_teardown_grace_exceeded", "managed resource close exceeded 90ms teardown grace")
	}
}
