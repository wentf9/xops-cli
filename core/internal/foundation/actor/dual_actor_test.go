package actor

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
)

func TestDualActorInvalidAndZeroFailClosed(t *testing.T) {
	invalidConfigs := []DualActorConfig[int, int]{
		{AcquireBuffer: 0, OnRequest: func(int) {}, OnControl: func(int) {}},
		{AcquireBuffer: 1, OnRequest: nil, OnControl: func(int) {}},
		{AcquireBuffer: 1, OnRequest: func(int) {}, OnControl: nil},
	}
	for i, cfg := range invalidConfigs {
		if _, err := NewDualActor(cfg); !errors.Is(err, ErrInvalidActorConfig) {
			t.Fatalf("case %d: err = %v, want ErrInvalidActorConfig", i, err)
		}
	}

	var zero DualActor[int, int]
	var nilPtr *DualActor[int, int]
	checkUninitializedActor(t, &zero)
	checkUninitializedActor(t, nilPtr)
}

func checkUninitializedActor(t *testing.T, a *DualActor[int, int]) {
	t.Helper()
	if a.SendControl(1) {
		t.Fatal("uninitialized SendControl must return false")
	}
	if err := a.SendAcquire(context.Background(), 1); !errors.Is(err, ErrActorNotInitialized) {
		t.Fatalf("SendAcquire error = %v, want ErrActorNotInitialized", err)
	}
	if err := a.Run(context.Background()); !errors.Is(err, ErrActorNotInitialized) {
		t.Fatalf("Run error = %v, want ErrActorNotInitialized", err)
	}
	a.Stop()
	select {
	case <-a.Done():
	default:
		t.Fatal("uninitialized Done() must be pre-closed")
	}
}

func TestDualActorStage1DrainsControlsBeforeRequests(t *testing.T) {
	var mu sync.Mutex
	order := make([]string, 0, 16)
	reqRelease := make(chan struct{})
	firstReqStarted := make(chan struct{})
	allDone := make(chan struct{})

	a, err := NewDualActor(DualActorConfig[string, string]{
		AcquireBuffer: 8,
		OnRequest: func(req string) {
			if req == "req-block" {
				close(firstReqStarted)
				<-reqRelease
			}
			mu.Lock()
			order = append(order, "req:"+req)
			done := len(order) == 7
			mu.Unlock()
			if done {
				close(allDone)
			}
		},
		OnControl: func(ctrl string) {
			mu.Lock()
			order = append(order, "ctrl:"+ctrl)
			done := len(order) == 7
			mu.Unlock()
			if done {
				close(allDone)
			}
		},
	})
	if err != nil {
		t.Fatalf("NewDualActor failed: %v", err)
	}

	err = conc.RunWait(context.Background(), func(ctx context.Context, n *conc.Nursery) error {
		if goErr := n.Go(func(runCtx context.Context) error {
			return a.Run(runCtx)
		}); goErr != nil {
			return goErr
		}
		if sendErr := a.SendAcquire(ctx, "req-block"); sendErr != nil {
			return sendErr
		}
		<-firstReqStarted

		enqueuePriorityBurst(t, a)
		close(reqRelease)

		select {
		case <-allDone:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for actor order")
		}

		a.Stop()
		<-a.Done()
		return nil
	})
	if err != nil {
		t.Fatalf("RunWait error = %v", err)
	}

	verifyControlPriorityOrder(t, order)
}

func enqueuePriorityBurst(t *testing.T, a *DualActor[string, string]) {
	t.Helper()
	for _, r := range []string{"req-1", "req-2"} {
		if err := a.SendAcquire(context.Background(), r); err != nil {
			t.Fatalf("SendAcquire %s failed: %v", r, err)
		}
	}
	for _, c := range []string{"ctrl-1", "ctrl-2", "ctrl-3", "ctrl-4"} {
		if !a.SendControl(c) {
			t.Fatalf("SendControl %s returned false", c)
		}
	}
}

func verifyControlPriorityOrder(t *testing.T, order []string) {
	t.Helper()
	wantPrefix := []string{"req:req-block", "ctrl:ctrl-1", "ctrl:ctrl-2", "ctrl:ctrl-3", "ctrl:ctrl-4", "req:req-1", "req:req-2"}
	if len(order) != len(wantPrefix) {
		t.Fatalf("order len = %d (%v), want %d", len(order), order, len(wantPrefix))
	}
	for i := range wantPrefix {
		if order[i] != wantPrefix[i] {
			t.Fatalf("order[%d] = %q, want %q (full=%v)", i, order[i], wantPrefix[i], order)
		}
	}
}

func TestDualActorUnboundedControlBurstNeverBlocks(t *testing.T) {
	const totalControls = 12000
	var ctrlCount atomic.Int64
	gate := make(chan struct{})
	gateEntered := make(chan struct{})

	a, err := NewDualActor(DualActorConfig[int, int]{
		AcquireBuffer: 4,
		OnRequest: func(int) {
			close(gateEntered)
			<-gate
		},
		OnControl: func(v int) {
			got := ctrlCount.Add(1)
			if int64(v+1) != got {
				ctrlCount.Store(-1)
			}
		},
	})
	if err != nil {
		t.Fatalf("NewDualActor failed: %v", err)
	}

	err = conc.RunWait(context.Background(), func(ctx context.Context, n *conc.Nursery) error {
		if goErr := n.Go(a.Run); goErr != nil {
			return goErr
		}
		if sendErr := a.SendAcquire(ctx, 1); sendErr != nil {
			return sendErr
		}
		<-gateEntered

		for i := range totalControls {
			if !a.SendControl(i) {
				t.Fatalf("SendControl(%d) returned false", i)
			}
		}
		close(gate)

		a.Stop()
		<-a.Done()
		return nil
	})
	if err != nil {
		t.Fatalf("RunWait error = %v", err)
	}
	if got := ctrlCount.Load(); got != totalControls {
		t.Fatalf("ctrlCount = %d, want %d", got, totalControls)
	}
}

func TestDualActorShutdownDrainsAndStopsHangingSenders(t *testing.T) {
	var drainedReqs atomic.Int32
	var drainedCtrls atomic.Int32
	blockReq := make(chan struct{})
	entered := make(chan struct{})

	a, err := NewDualActor(DualActorConfig[int, int]{
		AcquireBuffer: 2,
		OnRequest: func(int) {
			close(entered)
			<-blockReq
		},
		OnDrainRequest: func(int) {
			drainedReqs.Add(1)
		},
		OnControl: func(int) {
			drainedCtrls.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewDualActor failed: %v", err)
	}

	checkActorNilContextFailClosed(t, a)

	blockedSendErr := make(chan error, 1)
	err = conc.RunWait(context.Background(), func(ctx context.Context, n *conc.Nursery) error {
		return driveShutdownDrainScenario(t, ctx, n, a, entered, blockReq, blockedSendErr)
	})
	if err != nil {
		t.Fatalf("RunWait error = %v", err)
	}

	verifyPostShutdownState(t, a, <-blockedSendErr, drainedReqs.Load(), drainedCtrls.Load())
}

func checkActorNilContextFailClosed(t *testing.T, a *DualActor[int, int]) {
	t.Helper()
	var nilCtx context.Context
	if err := a.Run(nilCtx); !errors.Is(err, ErrNilContext) {
		t.Fatalf("Run(nil) error = %v, want ErrNilContext", err)
	}
	if err := a.SendAcquire(nilCtx, 1); !errors.Is(err, ErrNilContext) {
		t.Fatalf("SendAcquire(nil) error = %v, want ErrNilContext", err)
	}
}

func driveShutdownDrainScenario(
	t *testing.T,
	ctx context.Context,
	n *conc.Nursery,
	a *DualActor[int, int],
	entered <-chan struct{},
	blockReq chan struct{},
	blockedSendErr chan<- error,
) error {
	t.Helper()
	if goErr := n.Go(a.Run); goErr != nil {
		return goErr
	}
	if sendErr := a.SendAcquire(ctx, 1); sendErr != nil {
		return sendErr
	}
	<-entered
	if dupErr := a.Run(ctx); !errors.Is(dupErr, ErrActorAlreadyStarted) {
		t.Fatalf("second Run error = %v, want ErrActorAlreadyStarted", dupErr)
	}
	for _, req := range []int{2, 3} {
		if sendErr := a.SendAcquire(ctx, req); sendErr != nil {
			return sendErr
		}
	}
	if goErr := n.Go(func(sendCtx context.Context) error {
		blockedSendErr <- a.SendAcquire(sendCtx, 4)
		return nil
	}); goErr != nil {
		return goErr
	}
	time.Sleep(2 * time.Millisecond)

	if !a.SendControl(10) || !a.SendControl(20) {
		t.Fatal("SendControl before Stop failed")
	}
	a.Stop()
	close(blockReq)
	<-a.Done()
	return nil
}

func verifyPostShutdownState(t *testing.T, a *DualActor[int, int], blockedErr error, drainedReqs, drainedCtrls int32) {
	t.Helper()
	if !errors.Is(blockedErr, ErrActorStopped) {
		t.Fatalf("blocked SendAcquire error = %v, want ErrActorStopped", blockedErr)
	}
	if a.SendControl(30) {
		t.Fatal("SendControl after shutdown must return false")
	}
	if err := a.SendAcquire(context.Background(), 5); !errors.Is(err, ErrActorStopped) {
		t.Fatalf("SendAcquire after shutdown error = %v, want ErrActorStopped", err)
	}
	if drainedReqs != 2 || drainedCtrls != 2 {
		t.Fatalf("drainedReqs=%d drainedCtrls=%d, want 2 and 2", drainedReqs, drainedCtrls)
	}
}

func TestDualActorContextCancellationAndSendAcquireCancel(t *testing.T) {
	a, err := NewDualActor(DualActorConfig[int, int]{
		AcquireBuffer: 1,
		OnRequest:     func(int) {},
		OnControl:     func(int) {},
	})
	if err != nil {
		t.Fatalf("NewDualActor failed: %v", err)
	}

	if err := a.SendAcquire(context.Background(), 1); err != nil {
		t.Fatalf("SendAcquire failed: %v", err)
	}
	cancelledCtx, cancelSend := context.WithCancel(context.Background())
	cancelSend()
	if err := a.SendAcquire(cancelledCtx, 2); !errors.Is(err, context.Canceled) {
		t.Fatalf("SendAcquire cancelled error = %v, want context.Canceled", err)
	}

	runCtx, cancelRun := context.WithCancel(context.Background())
	runErr := make(chan error, 1)
	err = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if goErr := n.Go(func(context.Context) error {
			runErr <- a.Run(runCtx)
			return nil
		}); goErr != nil {
			return goErr
		}
		cancelRun()
		<-a.Done()
		return nil
	})
	if err != nil {
		t.Fatalf("RunWait failed: %v", err)
	}
	if err := <-runErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run error = %v, want context.Canceled", err)
	}

	if err := a.SendAcquire(cancelledCtx, 3); !errors.Is(err, ErrActorStopped) {
		t.Fatalf("SendAcquire(stopped, cancelledCtx) error = %v, want ErrActorStopped", err)
	}
}

func TestDualActorSendAcquireStopBarrierZeroDrop(t *testing.T) {
	runSendAcquireBarrierStress(t, false)
}

func TestDualActorSendAcquireContextCancelBarrierZeroDrop(t *testing.T) {
	runSendAcquireBarrierStress(t, true)
}

type barrierStressState struct {
	handledNormal   atomic.Int64
	handledDrain    atomic.Int64
	accepted        atomic.Int64
	rejectedStopped atomic.Int64
	firstHandled    chan struct{}
	firstOnce       sync.Once
}

func runSendAcquireBarrierStress(t *testing.T, stopByContextCancel bool) {
	t.Helper()

	const producers = 12
	state := &barrierStressState{firstHandled: make(chan struct{})}

	a, err := NewDualActor(DualActorConfig[int, int]{
		AcquireBuffer: 4,
		OnRequest: func(int) {
			state.handledNormal.Add(1)
			state.firstOnce.Do(func() { close(state.firstHandled) })
		},
		OnDrainRequest: func(int) {
			state.handledDrain.Add(1)
		},
		OnControl: func(int) {},
	})
	if err != nil {
		t.Fatalf("NewDualActor failed: %v", err)
	}

	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	runErrCh := make(chan error, 1)
	stopFn := a.Stop
	if stopByContextCancel {
		stopFn = cancelRun
	}

	err = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		return launchBarrierProducersAndStop(n, a, runCtx, runErrCh, producers, state, stopFn)
	})
	if err != nil {
		t.Fatalf("RunWait failed: %v", err)
	}

	verifyBarrierResult(t, <-runErrCh, stopByContextCancel, producers, state)
}

func launchBarrierProducersAndStop(
	n *conc.Nursery,
	a *DualActor[int, int],
	runCtx context.Context,
	runErrCh chan<- error,
	producers int,
	state *barrierStressState,
	stopFn func(),
) error {
	if goErr := n.Go(func(context.Context) error {
		runErrCh <- a.Run(runCtx)
		return nil
	}); goErr != nil {
		return goErr
	}
	for p := range producers {
		producerID := p
		if goErr := n.Go(func(sendCtx context.Context) error {
			return hammerSendAcquireUntilStop(sendCtx, a, producerID, &state.accepted, &state.rejectedStopped)
		}); goErr != nil {
			return goErr
		}
	}

	<-state.firstHandled
	time.Sleep(time.Millisecond)
	stopFn()
	<-a.Done()
	return nil
}

func verifyBarrierResult(t *testing.T, runErr error, stopByContextCancel bool, producers int64, state *barrierStressState) {
	t.Helper()
	if stopByContextCancel {
		if !errors.Is(runErr, context.Canceled) {
			t.Fatalf("Run error = %v, want context.Canceled", runErr)
		}
	} else if runErr != nil {
		t.Fatalf("Run error = %v, want nil", runErr)
	}

	totalHandled := state.handledNormal.Load() + state.handledDrain.Load()
	if state.accepted.Load() == 0 || totalHandled != state.accepted.Load() {
		t.Fatalf(
			"barrier mismatch: accepted=%d handled=%d (normal=%d drain=%d) rejected=%d",
			state.accepted.Load(),
			totalHandled,
			state.handledNormal.Load(),
			state.handledDrain.Load(),
			state.rejectedStopped.Load(),
		)
	}
	if state.rejectedStopped.Load() != producers {
		t.Fatalf("rejectedStopped = %d, want %d", state.rejectedStopped.Load(), producers)
	}
}

func hammerSendAcquireUntilStop(
	ctx context.Context,
	a *DualActor[int, int],
	producerID int,
	accepted *atomic.Int64,
	rejectedStopped *atomic.Int64,
) error {
	for i := 0; ; i++ {
		err := a.SendAcquire(ctx, producerID*100000+i)
		if err == nil {
			accepted.Add(1)
			continue
		}
		if errors.Is(err, ErrActorStopped) {
			rejectedStopped.Add(1)
			return nil
		}
		return err
	}
}

type panicCtrlPayload struct {
	tag string
}

func TestDualActorOnRequestPanicCleansUpAndStopsSenders(t *testing.T) {
	entered := make(chan struct{})
	releasePanic := make(chan struct{})

	a, err := NewDualActor(DualActorConfig[int, *panicCtrlPayload]{
		AcquireBuffer: 1,
		OnRequest: func(int) {
			close(entered)
			<-releasePanic
			panic("actor callback exploded")
		},
		OnControl: func(*panicCtrlPayload) {},
	})
	if err != nil {
		t.Fatalf("NewDualActor failed: %v", err)
	}

	actorNursery := mustStartNursery(t, a.Run)
	preparePanicActorBacklog(t, a, entered)

	blockedErrCh := make(chan error, 1)
	senderNursery := mustStartNursery(t, func(sendCtx context.Context) error {
		blockedErrCh <- a.SendAcquire(sendCtx, 3)
		return nil
	})
	time.Sleep(2 * time.Millisecond)

	close(releasePanic)
	<-a.Done()

	if waitErr := actorNursery.Wait(); !errors.Is(waitErr, conc.ErrTaskPanicked) {
		t.Fatalf("actorNursery.Wait() = %v, want conc.ErrTaskPanicked", waitErr)
	}
	if waitErr := senderNursery.Wait(); waitErr != nil {
		t.Fatalf("senderNursery.Wait() = %v, want nil", waitErr)
	}
	verifyPostPanicActorState(t, a, <-blockedErrCh)
}

func mustStartNursery(t *testing.T, fn func(context.Context) error) *conc.Nursery {
	t.Helper()
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery failed: %v", err)
	}
	if err := n.Go(fn); err != nil {
		t.Fatalf("Nursery.Go failed: %v", err)
	}
	return n
}

func preparePanicActorBacklog(t *testing.T, a *DualActor[int, *panicCtrlPayload], entered <-chan struct{}) {
	t.Helper()
	if err := a.SendAcquire(context.Background(), 1); err != nil {
		t.Fatalf("SendAcquire(1) failed: %v", err)
	}
	<-entered
	if err := a.SendAcquire(context.Background(), 2); err != nil {
		t.Fatalf("SendAcquire(2) failed: %v", err)
	}
	for range 16 {
		if !a.SendControl(&panicCtrlPayload{tag: "pending"}) {
			t.Fatal("SendControl before panic returned false")
		}
	}
}

func verifyPostPanicActorState(t *testing.T, a *DualActor[int, *panicCtrlPayload], blockedErr error) {
	t.Helper()
	if !errors.Is(blockedErr, ErrActorStopped) {
		t.Fatalf("blocked SendAcquire after panic = %v, want ErrActorStopped", blockedErr)
	}
	if sendErr := a.SendAcquire(context.Background(), 4); !errors.Is(sendErr, ErrActorStopped) {
		t.Fatalf("SendAcquire after panic = %v, want ErrActorStopped", sendErr)
	}
	if a.SendControl(&panicCtrlPayload{tag: "after"}) {
		t.Fatal("SendControl after panic must return false")
	}

	a.ctrlMu.Lock()
	ctrlClosed := a.ctrlClosed
	queueLen := a.ctrlQueue.len()
	retainedPtr := hasNonNilCtrlSlot(a.ctrlQueue.buf)
	a.ctrlMu.Unlock()

	if !ctrlClosed || queueLen != 0 || retainedPtr {
		t.Fatalf("post-panic ctrl state: closed=%v len=%d retainedPtr=%v", ctrlClosed, queueLen, retainedPtr)
	}
	if acqLen := len(a.acquireCh); acqLen != 0 {
		t.Fatalf("post-panic acquireCh len = %d, want 0", acqLen)
	}
}

func hasNonNilCtrlSlot(buf []*panicCtrlPayload) bool {
	for _, slot := range buf {
		if slot != nil {
			return true
		}
	}
	return false
}

func TestDualActorWithNurseryRunScopedNormalReturnIsNil(t *testing.T) {
	var processed atomic.Int32
	allProcessed := make(chan struct{})
	const reqCount = 4

	a, err := NewDualActor(DualActorConfig[int, int]{
		AcquireBuffer: 4,
		OnRequest: func(int) {
			if processed.Add(1) == reqCount {
				close(allProcessed)
			}
		},
		OnControl: func(int) {},
	})
	if err != nil {
		t.Fatalf("NewDualActor failed: %v", err)
	}

	err = conc.RunScoped(context.Background(), func(ctx context.Context, n *conc.Nursery) error {
		if goErr := n.Go(a.Run); goErr != nil {
			return goErr
		}
		for i := range reqCount {
			if sendErr := a.SendAcquire(ctx, i); sendErr != nil {
				return sendErr
			}
		}
		<-allProcessed
		return nil
	})

	if err != nil {
		t.Fatalf("RunScoped with DualActor normal return error = %v, want nil", err)
	}
	select {
	case <-a.Done():
	default:
		t.Fatal("DualActor Done() must be closed after RunScoped returns")
	}
	if got := processed.Load(); got != reqCount {
		t.Fatalf("processed = %d, want %d", got, reqCount)
	}
}

func TestRingQueueWrapGrowAndShrink(t *testing.T) {
	var q ringQueue[int]
	if _, ok := q.pop(); ok {
		t.Fatal("empty pop must return false")
	}

	for i := range 100 {
		q.push(i)
	}
	for i := range 60 {
		v, ok := q.pop()
		if !ok || v != i {
			t.Fatalf("pop = (%d, %v), want (%d, true)", v, ok, i)
		}
	}
	for i := 100; i < 200; i++ {
		q.push(i)
	}
	if q.len() != 140 {
		t.Fatalf("q.len() = %d, want 140", q.len())
	}
	for i := 60; i < 200; i++ {
		v, ok := q.pop()
		if !ok || v != i {
			t.Fatalf("wrapped pop = (%d, %v), want (%d, true)", v, ok, i)
		}
	}
	if q.len() != 0 {
		t.Fatalf("q.len() after drain = %d, want 0", q.len())
	}
}

func TestRingQueueResetZeroAllocsAndClearsPointers(t *testing.T) {
	var q ringQueue[*panicCtrlPayload]
	for range 128 {
		q.push(&panicCtrlPayload{tag: "live"})
	}
	backing := q.buf
	allocs := testing.AllocsPerRun(20, func() {
		q.reset()
	})
	if allocs != 0 {
		t.Fatalf("ringQueue.reset() allocs = %v, want 0", allocs)
	}
	if q.buf != nil || q.head != 0 || q.count != 0 {
		t.Fatalf("reset state invalid: buf=%v head=%d count=%d", q.buf, q.head, q.count)
	}
	if hasNonNilCtrlSlot(backing) {
		t.Fatal("reset did not zero retained pointers in backing array")
	}
}

func TestRingQueuePopAllWrapShrinkAndClear(t *testing.T) {
	var q ringQueue[*panicCtrlPayload]
	// Grow backing array to > ringShrinkMin (128), pop without triggering pop-shrink, then push to wrap around.
	for i := range 120 {
		q.push(&panicCtrlPayload{tag: string(rune('a' + (i % 26)))})
	}
	for range 40 {
		if _, ok := q.pop(); !ok {
			t.Fatal("expected pop to succeed")
		}
	}
	for i := range 20 {
		q.push(&panicCtrlPayload{tag: string(rune('A' + (i % 26)))})
	}
	bigBacking := q.buf
	bigCap := cap(bigBacking)
	if bigCap <= ringShrinkMin {
		t.Fatalf("expected wrapped queue cap > %d before popAll, got %d", ringShrinkMin, bigCap)
	}
	dst := make([]*panicCtrlPayload, 0, 16)
	dst = q.popAll(dst)
	if len(dst) != 100 {
		t.Fatalf("popAll len = %d, want 100", len(dst))
	}
	if q.len() != 0 || q.head != 0 {
		t.Fatalf("post-popAll queue not reset: len=%d head=%d", q.len(), q.head)
	}
	if hasNonNilCtrlSlot(bigBacking) {
		t.Fatal("popAll did not clear retained pointers in old backing array")
	}
	if dst[0].tag != string(rune('a'+(40%26))) || dst[99].tag != string(rune('A'+(19%26))) {
		t.Fatalf("popAll FIFO order broken: first=%q last=%q", dst[0].tag, dst[99].tag)
	}
	if cap(q.buf) != ringShrinkMin {
		t.Fatalf("expected popAll to shrink backing array from %d to %d, got %d", bigCap, ringShrinkMin, cap(q.buf))
	}
	prevCap := cap(dst)
	q.push(&panicCtrlPayload{tag: "z"})
	dst = q.popAll(dst[:0])
	if len(dst) != 1 || dst[0].tag != "z" || cap(dst) != prevCap {
		t.Fatalf("reused dst popAll = %v (cap=%d), want [z] (cap=%d)", dst, cap(dst), prevCap)
	}
}

func TestDualActorControlStopDuringAcquireDrainsPendingFIFO(t *testing.T) {
	var mu sync.Mutex
	var normalReqs, drainedReqs []string
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})

	a := mustNewControlStopActor(t, &mu, &normalReqs, &drainedReqs, firstStarted, releaseFirst)

	err := conc.RunWait(context.Background(), func(ctx context.Context, n *conc.Nursery) error {
		return driveControlStopDuringAcquire(t, ctx, n, a, firstStarted, releaseFirst)
	})
	if err != nil {
		t.Fatalf("RunWait failed: %v", err)
	}

	assertStringSliceEqual(t, "normalReqs", normalReqs, []string{"req-0"})
	assertStringSliceEqual(t, "drainedReqs", drainedReqs, []string{"req-1", "req-2"})
}

func mustNewControlStopActor(
	t *testing.T,
	mu *sync.Mutex,
	normalReqs *[]string,
	drainedReqs *[]string,
	firstStarted chan struct{},
	releaseFirst <-chan struct{},
) *DualActor[string, string] {
	t.Helper()
	var a *DualActor[string, string]
	var err error
	a, err = NewDualActor(DualActorConfig[string, string]{
		AcquireBuffer: 8,
		OnRequest: func(req string) {
			if req == "req-0" {
				close(firstStarted)
				<-releaseFirst
			}
			mu.Lock()
			*normalReqs = append(*normalReqs, req)
			mu.Unlock()
		},
		OnDrainRequest: func(req string) {
			mu.Lock()
			*drainedReqs = append(*drainedReqs, req)
			mu.Unlock()
		},
		OnControl: func(ctrl string) {
			if ctrl == "halt-stop" {
				a.Stop()
			}
		},
	})
	if err != nil {
		t.Fatalf("NewDualActor failed: %v", err)
	}
	return a
}

func driveControlStopDuringAcquire(
	t *testing.T,
	ctx context.Context,
	n *conc.Nursery,
	a *DualActor[string, string],
	firstStarted <-chan struct{},
	releaseFirst chan struct{},
) error {
	t.Helper()
	if goErr := n.Go(a.Run); goErr != nil {
		return goErr
	}
	if sendErr := a.SendAcquire(ctx, "req-0"); sendErr != nil {
		return sendErr
	}
	<-firstStarted

	for _, r := range []string{"req-1", "req-2"} {
		if sendErr := a.SendAcquire(ctx, r); sendErr != nil {
			return sendErr
		}
	}
	if !a.SendControl("halt-stop") {
		t.Fatal("SendControl(halt-stop) returned false")
	}
	close(releaseFirst)
	<-a.Done()
	return nil
}

type hookDoneContext struct {
	context.Context
	targetCall int32
	calls      atomic.Int32
	triggered  atomic.Bool
	closedCh   chan struct{}
	onTarget   func()
}

func (c *hookDoneContext) Done() <-chan struct{} {
	if n := c.calls.Add(1); n == c.targetCall {
		if c.triggered.CompareAndSwap(false, true) && c.onTarget != nil {
			c.onTarget()
		}
		return c.closedCh
	}
	if c.triggered.Load() {
		return c.closedCh
	}
	return c.Context.Done()
}

func (c *hookDoneContext) Err() error {
	if c.triggered.Load() {
		return context.Canceled
	}
	return c.Context.Err()
}

func TestDualActorStopPriorityOverConcurrentContextCancel(t *testing.T) {
	// Deterministically trigger a.Stop() inside ctx.Done() right at Check 2 (call #2:
	// call #1 is drainControls->isShutdownPending; call #2 is isShutdown Check 2 after
	// Check 1 observed open stopCh), and also at post-receive isShutdown Check 2 (call #5).
	for _, tc := range []struct {
		name       string
		seedReq    bool
		targetCall int32
	}{
		{name: "isShutdown_check2", seedReq: false, targetCall: 2},
		{name: "post_recv_isShutdown_check2", seedReq: true, targetCall: 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var drained []int
			a, err := NewDualActor(DualActorConfig[int, int]{
				AcquireBuffer: 2,
				OnRequest:     func(int) { t.Fatal("unexpected OnRequest after Check 3 stop") },
				OnControl:     func(int) {},
				OnDrainRequest: func(r int) {
					drained = append(drained, r)
				},
			})
			if err != nil {
				t.Fatalf("NewDualActor failed: %v", err)
			}
			if tc.seedReq {
				a.acquireCh <- 7
			}
			closedCh := make(chan struct{})
			close(closedCh)
			hctx := &hookDoneContext{
				Context:    context.Background(),
				targetCall: tc.targetCall,
				closedCh:   closedCh,
				onTarget:   a.Stop,
			}
			runErr := a.Run(hctx)
			if !hctx.triggered.Load() {
				t.Fatalf("expected Done() call #%d to fire, got %d calls", tc.targetCall, hctx.calls.Load())
			}
			if runErr != nil {
				t.Fatalf("Run with Stop() triggered at Check 2 = %v, want nil (Check 3 stopCh priority)", runErr)
			}
			if tc.seedReq && (len(drained) != 1 || drained[0] != 7) {
				t.Fatalf("drained = %v, want [7]", drained)
			}
		})
	}
}

func assertStringSliceEqual(t *testing.T, label string, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s = %v, want %v", label, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%s[%d] = %q, want %q (full=%v)", label, i, got[i], want[i], got)
		}
	}
}

func TestDualActorDrainAndStopWithPendingPreservesStrictFIFO(t *testing.T) {
	var controls, drained []string
	a, err := NewDualActor(DualActorConfig[string, string]{
		AcquireBuffer: 4,
		OnRequest:     func(string) { t.Error("unexpected OnRequest during drainAndStopWithPending") },
		OnControl:     func(c string) { controls = append(controls, c) },
		OnDrainRequest: func(r string) {
			drained = append(drained, r)
		},
	})
	if err != nil {
		t.Fatalf("NewDualActor failed: %v", err)
	}
	a.acquireCh <- "req-1"
	a.acquireCh <- "req-2"
	if !a.SendControl("ctrl-final") {
		t.Fatal("SendControl failed")
	}
	a.drainAndStopWithPending("req-0")
	assertStringSliceEqual(t, "controls", controls, []string{"ctrl-final"})
	assertStringSliceEqual(t, "drained", drained, []string{"req-0", "req-1", "req-2"})
}

func TestDualActorStage2CtxDoneHonorsStopChPriority(t *testing.T) {
	// Trigger a.Stop() and return a pre-closed channel on Done() call #3 (Stage 2 select
	// evaluation) so both stopCh and ctx.Done() are already ready when selectgo chooses.
	// Across 64 iterations, selectgo selects <-ctx.Done() with probability 1 - 2^-64.
	for range 64 {
		a, err := NewDualActor(DualActorConfig[int, int]{
			AcquireBuffer: 1,
			OnRequest:     func(int) {},
			OnControl:     func(int) {},
		})
		if err != nil {
			t.Fatalf("NewDualActor failed: %v", err)
		}
		closedCh := make(chan struct{})
		close(closedCh)
		hctx := &hookDoneContext{
			Context:    context.Background(),
			targetCall: 3,
			closedCh:   closedCh,
			onTarget:   a.Stop,
		}
		runErr := a.Run(hctx)
		if !hctx.triggered.Load() {
			t.Fatalf("expected Stage 2 select Done() call #3 to fire, got %d", hctx.calls.Load())
		}
		if runErr != nil {
			t.Fatalf("Run error at Stage 2 select with both channels closed = %v, want nil", runErr)
		}
	}
}

func TestDualActorShutdownTerminatesUnderContinuousSendControl(t *testing.T) {
	runContinuousControlShutdownCase(t, false)
	runContinuousControlShutdownCase(t, true)
	runReentrantControlShutdownCase(t, false)
	runReentrantControlShutdownCase(t, true)
}

func runContinuousControlShutdownCase(t *testing.T, stopByCancel bool) {
	t.Helper()
	var (
		accepted  atomic.Int64
		processed atomic.Int64
		firstCtrl = make(chan struct{})
		firstOnce sync.Once
	)
	a, err := NewDualActor(DualActorConfig[int, int]{
		AcquireBuffer: 2,
		OnRequest:     func(int) {},
		OnControl: func(int) {
			processed.Add(1)
			firstOnce.Do(func() { close(firstCtrl) })
		},
	})
	if err != nil {
		t.Fatalf("NewDualActor failed: %v", err)
	}

	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	runErrCh := make(chan error, 1)

	err = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			runErrCh <- a.Run(runCtx)
			return nil
		}); gErr != nil {
			return gErr
		}
		for range 4 {
			if gErr := n.Go(func(context.Context) error {
				for i := 0; a.SendControl(i); i++ {
					accepted.Add(1)
				}
				return nil
			}); gErr != nil {
				return gErr
			}
		}
		<-firstCtrl
		if stopByCancel {
			cancelRun()
		} else {
			a.Stop()
		}
		select {
		case <-a.Done():
		case <-time.After(5 * time.Second):
			t.Fatalf("shutdown starved under continuous SendControl (stopByCancel=%v, accepted=%d, processed=%d)",
				stopByCancel, accepted.Load(), processed.Load())
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RunWait failed: %v", err)
	}
	gotErr := <-runErrCh
	if stopByCancel {
		if !errors.Is(gotErr, context.Canceled) {
			t.Fatalf("Run error = %v, want context.Canceled", gotErr)
		}
	} else if gotErr != nil {
		t.Fatalf("Run error = %v, want nil", gotErr)
	}
	if acc, proc := accepted.Load(), processed.Load(); acc == 0 || proc != acc {
		t.Fatalf("zero-drop mismatch (stopByCancel=%v): accepted=%d processed=%d", stopByCancel, acc, proc)
	}
}

func runReentrantControlShutdownCase(t *testing.T, stopByCancel bool) {
	t.Helper()
	var (
		accepted  atomic.Int64
		processed atomic.Int64
		started   = make(chan struct{})
		once      sync.Once
		a         *DualActor[int, int]
	)
	var err error
	a, err = NewDualActor(DualActorConfig[int, int]{
		AcquireBuffer: 2,
		OnRequest:     func(int) {},
		OnControl: func(v int) {
			processed.Add(1)
			once.Do(func() { close(started) })
			if a.SendControl(v + 1) {
				accepted.Add(1)
			}
		},
	})
	if err != nil {
		t.Fatalf("NewDualActor failed: %v", err)
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	err = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			if rErr := a.Run(runCtx); rErr != nil && (!stopByCancel || !errors.Is(rErr, context.Canceled)) {
				return rErr
			}
			return nil
		}); gErr != nil {
			return gErr
		}
		if !a.SendControl(1) {
			t.Fatal("initial SendControl failed")
		}
		accepted.Add(1)
		<-started
		if stopByCancel {
			runCancel()
		} else {
			a.Stop()
		}
		select {
		case <-a.Done():
		case <-time.After(5 * time.Second):
			t.Fatalf("shutdown starved under self-reentrant SendControl (stopByCancel=%v, accepted=%d, processed=%d)",
				stopByCancel, accepted.Load(), processed.Load())
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RunWait failed: %v", err)
	}
	if acc, proc := accepted.Load(), processed.Load(); acc == 0 || proc != acc {
		t.Fatalf("reentrant zero-drop mismatch (stopByCancel=%v): accepted=%d processed=%d", stopByCancel, acc, proc)
	}
}

func TestDualActorOnDrainRequestFallbackToOnRequest(t *testing.T) {
	var got []int
	a, err := NewDualActor(DualActorConfig[int, int]{
		AcquireBuffer: 2,
		OnRequest:     func(v int) { got = append(got, v) },
		OnControl:     func(int) {},
	})
	if err != nil {
		t.Fatalf("NewDualActor failed: %v", err)
	}
	if err := a.SendAcquire(context.Background(), 42); err != nil {
		t.Fatalf("SendAcquire: %v", err)
	}
	a.Stop()
	if err := a.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(got) != 1 || got[0] != 42 {
		t.Fatalf("OnDrainRequest nil fallback expected [42], got %v", got)
	}
}

func TestDualActorPanicWaitsForInFlightSendAcquireBeforeDone(t *testing.T) {
	entered := make(chan struct{})
	releasePanic := make(chan struct{})

	a, err := NewDualActor(DualActorConfig[int, int]{
		AcquireBuffer: 4,
		OnRequest: func(int) {
			close(entered)
			<-releasePanic
			panic("boom")
		},
		OnControl: func(int) {},
	})
	if err != nil {
		t.Fatalf("NewDualActor failed: %v", err)
	}

	actorNursery := mustStartNursery(t, a.Run)
	if sendErr := a.SendAcquire(context.Background(), 1); sendErr != nil {
		t.Fatalf("SendAcquire(1) failed: %v", sendErr)
	}
	<-entered
	if sendErr := a.SendAcquire(context.Background(), 2); sendErr != nil {
		t.Fatalf("SendAcquire(2) failed: %v", sendErr)
	}

	// Simulate an in-flight SendAcquire that passed acqMu and incremented acqSenders
	// right before the callback panic begins unwinding.
	a.acqMu.Lock()
	if a.acqClosed {
		a.acqMu.Unlock()
		t.Fatal("acqClosed unexpectedly true before panic")
	}
	a.acqSenders.Add(1)
	a.acqMu.Unlock()

	close(releasePanic)
	select {
	case <-a.stopCh:
	case <-time.After(2 * time.Second):
		a.acqSenders.Done()
		t.Fatal("timed out waiting for panic defer beginStop()")
	}

	// Done() must NOT close while acqSenders > 0, preventing post-Done SendAcquire pushes.
	select {
	case <-a.Done():
		a.acqSenders.Done()
		t.Fatal("Done() closed while in-flight SendAcquire was still in acqSenders")
	case <-time.After(20 * time.Millisecond):
	}

	// Push a request while still inside acqSenders to pin Wait() strictly before discardPendingAcquires().
	a.acquireCh <- 99
	a.acqSenders.Done()
	select {
	case <-a.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Done() after in-flight SendAcquire finished")
	}

	if waitErr := actorNursery.Wait(); !errors.Is(waitErr, conc.ErrTaskPanicked) {
		t.Fatalf("actorNursery.Wait() = %v, want conc.ErrTaskPanicked", waitErr)
	}
	if acqLen := len(a.acquireCh); acqLen != 0 {
		t.Fatalf("post-panic acquireCh len = %d, want 0", acqLen)
	}
	if sendErr := a.SendAcquire(context.Background(), 3); !errors.Is(sendErr, ErrActorStopped) {
		t.Fatalf("SendAcquire after Done = %v, want ErrActorStopped", sendErr)
	}
}

func TestDualActorPanicConcurrentSendAcquireNeverSucceedsAfterDone(t *testing.T) {
	for round := range 24 {
		runPanicSendAcquireRaceRound(t, round)
	}
	runPanicInDrainRequestRaceRound(t)
}

func runPanicSendAcquireRaceRound(t *testing.T, round int) {
	t.Helper()
	var reqCount atomic.Int32
	a, err := NewDualActor(DualActorConfig[int, int]{
		AcquireBuffer: 8,
		OnRequest: func(int) {
			if reqCount.Add(1) == 3 {
				panic("request panic")
			}
		},
		OnControl: func(int) {},
	})
	if err != nil {
		t.Fatalf("round %d: NewDualActor failed: %v", round, err)
	}

	actorNursery := mustStartNursery(t, a.Run)
	senders, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("round %d: NewNursery failed: %v", round, err)
	}
	var accepted, rejected atomic.Int64
	for p := range 8 {
		pid := p
		if gErr := senders.Go(func(ctx context.Context) error {
			return hammerSendAcquireUntilStop(ctx, a, pid, &accepted, &rejected)
		}); gErr != nil {
			t.Fatalf("round %d: senders.Go failed: %v", round, gErr)
		}
	}

	<-a.Done()
	if waitErr := senders.Wait(); waitErr != nil {
		t.Fatalf("round %d: senders.Wait() = %v, want nil", round, waitErr)
	}
	if waitErr := actorNursery.Wait(); !errors.Is(waitErr, conc.ErrTaskPanicked) {
		t.Fatalf("round %d: actorNursery.Wait() = %v, want conc.ErrTaskPanicked", round, waitErr)
	}
	if acqLen := len(a.acquireCh); acqLen != 0 {
		t.Fatalf("round %d: post-Done acquireCh len = %d, want 0 (post-Done push leak)", round, acqLen)
	}
	if rejected.Load() != 8 {
		t.Fatalf("round %d: rejected = %d, want 8", round, rejected.Load())
	}
}

func runPanicInDrainRequestRaceRound(t *testing.T) {
	t.Helper()
	entered := make(chan struct{})
	release := make(chan struct{})
	a, err := NewDualActor(DualActorConfig[int, int]{
		AcquireBuffer: 4,
		OnRequest: func(int) {
			close(entered)
			<-release
		},
		OnDrainRequest: func(int) {
			panic("drain panic")
		},
		OnControl: func(int) {},
	})
	if err != nil {
		t.Fatalf("NewDualActor failed: %v", err)
	}

	actorNursery := mustStartNursery(t, a.Run)
	if sendErr := a.SendAcquire(context.Background(), 1); sendErr != nil {
		t.Fatalf("SendAcquire(1) failed: %v", sendErr)
	}
	<-entered
	for _, r := range []int{2, 3} {
		if sendErr := a.SendAcquire(context.Background(), r); sendErr != nil {
			t.Fatalf("SendAcquire(%d) failed: %v", r, sendErr)
		}
	}
	a.Stop()
	close(release)
	<-a.Done()

	if waitErr := actorNursery.Wait(); !errors.Is(waitErr, conc.ErrTaskPanicked) {
		t.Fatalf("actorNursery.Wait() = %v, want conc.ErrTaskPanicked", waitErr)
	}
	if acqLen := len(a.acquireCh); acqLen != 0 {
		t.Fatalf("post-drain-panic acquireCh len = %d, want 0", acqLen)
	}
}
