package actor

import (
	"context"
	"sync"
	"sync/atomic"
)

type DualActorConfig[Req any, Ctrl any] struct {
	AcquireBuffer  int
	OnRequest      func(req Req)
	OnControl      func(ctrl Ctrl)
	OnDrainRequest func(req Req)
}

//xops:opaque
//xops:failclosed
type DualActor[Req any, Ctrl any] struct {
	acquireCh    chan Req
	controlReady chan struct{}
	stopCh       chan struct{}
	actorDone    chan struct{}

	acqMu      sync.Mutex
	acqClosed  bool
	acqSenders sync.WaitGroup

	ctrlMu     sync.Mutex
	ctrlQueue  ringQueue[Ctrl]
	ctrlClosed bool

	onRequest      func(Req)
	onControl      func(Ctrl)
	onDrainRequest func(Req)

	initialized bool
	started     atomic.Bool
	stopOnce    sync.Once
}

func NewDualActor[Req any, Ctrl any](cfg DualActorConfig[Req, Ctrl]) (*DualActor[Req, Ctrl], error) {
	if cfg.AcquireBuffer <= 0 || cfg.OnRequest == nil || cfg.OnControl == nil {
		return nil, ErrInvalidActorConfig
	}
	onDrain := cfg.OnDrainRequest
	if onDrain == nil {
		onDrain = cfg.OnRequest
	}
	return &DualActor[Req, Ctrl]{
		acquireCh:      make(chan Req, cfg.AcquireBuffer),
		controlReady:   make(chan struct{}, 1),
		stopCh:         make(chan struct{}),
		actorDone:      make(chan struct{}),
		onRequest:      cfg.OnRequest,
		onControl:      cfg.OnControl,
		onDrainRequest: onDrain,
		initialized:    true,
	}, nil
}

func (a *DualActor[Req, Ctrl]) SendControl(ctrl Ctrl) bool {
	if a == nil || !a.initialized {
		return false
	}
	select {
	case <-a.actorDone:
		return false
	default:
	}

	a.ctrlMu.Lock()
	if a.ctrlClosed {
		a.ctrlMu.Unlock()
		return false
	}
	a.ctrlQueue.push(ctrl)
	a.ctrlMu.Unlock()

	select {
	case a.controlReady <- struct{}{}:
	default:
	}
	return true
}

func (a *DualActor[Req, Ctrl]) SendAcquire(ctx context.Context, req Req) error {
	if a == nil || !a.initialized {
		return ErrActorNotInitialized
	}
	if ctx == nil {
		return ErrNilContext
	}
	if a.isStopping() {
		return ErrActorStopped
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	a.acqMu.Lock()
	if a.acqClosed {
		a.acqMu.Unlock()
		return ErrActorStopped
	}
	a.acqSenders.Add(1)
	a.acqMu.Unlock()
	defer a.acqSenders.Done()

	if a.isStopping() {
		return ErrActorStopped
	}

	select {
	case a.acquireCh <- req:
		return nil
	case <-a.actorDone:
		return ErrActorStopped
	case <-a.stopCh:
		return ErrActorStopped
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *DualActor[Req, Ctrl]) isStopping() bool {
	select {
	case <-a.actorDone:
		return true
	case <-a.stopCh:
		return true
	default:
		return false
	}
}

func (a *DualActor[Req, Ctrl]) beginStop() {
	a.acqMu.Lock()
	a.acqClosed = true
	a.acqMu.Unlock()
	a.stopOnce.Do(func() {
		close(a.stopCh)
	})
}

func (a *DualActor[Req, Ctrl]) Stop() {
	if a == nil || !a.initialized {
		return
	}
	a.beginStop()
}

func (a *DualActor[Req, Ctrl]) Done() <-chan struct{} {
	if a == nil || !a.initialized || a.actorDone == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return a.actorDone
}

func (a *DualActor[Req, Ctrl]) Run(ctx context.Context) error {
	if a == nil || !a.initialized {
		return ErrActorNotInitialized
	}
	if ctx == nil {
		return ErrNilContext
	}
	if !a.started.CompareAndSwap(false, true) {
		return ErrActorAlreadyStarted
	}
	defer close(a.actorDone)
	defer func() {
		a.beginStop()
		a.acqSenders.Wait()
		a.discardPendingAcquires()
		a.ctrlMu.Lock()
		a.ctrlClosed = true
		a.ctrlQueue.reset()
		a.ctrlMu.Unlock()
	}()

	for {
		stopped, err := a.step(ctx)
		if stopped {
			return err
		}
	}
}

func (a *DualActor[Req, Ctrl]) step(ctx context.Context) (bool, error) {
	a.drainControls(ctx)

	if stopped, err := a.checkShutdown(ctx); stopped {
		return true, err
	}

	select {
	case <-a.controlReady:
		a.drainControls(ctx)
		return false, nil
	case req := <-a.acquireCh:
		a.drainControls(ctx)
		if stopped, err := a.isShutdown(ctx); stopped {
			a.drainAndStopWithPending(req)
			return true, err
		}
		a.onRequest(req)
		return false, nil
	case <-a.stopCh:
		a.drainAndStop()
		return true, nil
	case <-ctx.Done():
		var exitErr error
		select {
		case <-a.stopCh:
		default:
			exitErr = ctx.Err()
		}
		a.drainAndStop()
		return true, exitErr
	}
}

func (a *DualActor[Req, Ctrl]) isShutdownPending(ctx context.Context) bool {
	select {
	case <-a.stopCh:
		return true
	case <-ctx.Done():
		return true
	default:
		return false
	}
}

func (a *DualActor[Req, Ctrl]) isShutdown(ctx context.Context) (bool, error) {
	select {
	case <-a.stopCh:
		return true, nil
	default:
	}
	select {
	case <-ctx.Done():
		select {
		case <-a.stopCh:
			return true, nil
		default:
			return true, ctx.Err()
		}
	default:
		return false, nil
	}
}

func (a *DualActor[Req, Ctrl]) checkShutdown(ctx context.Context) (bool, error) {
	stopped, err := a.isShutdown(ctx)
	if !stopped {
		return false, nil
	}
	a.drainAndStop()
	return true, err
}

func (a *DualActor[Req, Ctrl]) drainControls(ctx context.Context) {
	var batch []Ctrl
	for {
		if a.isShutdownPending(ctx) {
			return
		}
		batch = a.popControlBatch(batch)
		if len(batch) == 0 {
			return
		}
		for _, ctrl := range batch {
			a.onControl(ctrl)
		}
	}
}

func (a *DualActor[Req, Ctrl]) drainControlBatch() {
	batch := a.popControlBatch(nil)
	for _, ctrl := range batch {
		a.onControl(ctrl)
	}
}

func (a *DualActor[Req, Ctrl]) popControlBatch(dst []Ctrl) []Ctrl {
	a.ctrlMu.Lock()
	batch := a.ctrlQueue.popAll(dst)
	a.ctrlMu.Unlock()
	return batch
}

func (a *DualActor[Req, Ctrl]) drainAndStop() {
	a.beginStop()
	a.acqSenders.Wait()
	a.drainControlBatch()
	a.drainAcquireCh()
	a.closeAndDrainControls()
}

func (a *DualActor[Req, Ctrl]) drainAndStopWithPending(pending Req) {
	a.beginStop()
	a.acqSenders.Wait()
	a.drainControlBatch()
	a.onDrainRequest(pending)
	a.drainAcquireCh()
	a.closeAndDrainControls()
}

func (a *DualActor[Req, Ctrl]) drainAcquireCh() {
	for {
		select {
		case req := <-a.acquireCh:
			a.drainControlBatch()
			a.onDrainRequest(req)
		default:
			return
		}
	}
}

func (a *DualActor[Req, Ctrl]) discardPendingAcquires() {
	for {
		select {
		case <-a.acquireCh:
		default:
			return
		}
	}
}

func (a *DualActor[Req, Ctrl]) closeAndDrainControls() {
	a.ctrlMu.Lock()
	a.ctrlClosed = true
	batch := a.ctrlQueue.popAll(nil)
	a.ctrlMu.Unlock()

	for _, ctrl := range batch {
		a.onControl(ctrl)
	}
}
