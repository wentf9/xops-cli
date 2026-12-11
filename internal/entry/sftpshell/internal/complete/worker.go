package complete

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/internal/i18n"
)

const DefaultWorkerTimeout = 2 * time.Second

//xops:failclosed
type WorkerStatus uint8

const (
	StatusInvalid WorkerStatus = iota
	StatusLoading
	StatusReady
	StatusEmpty
	StatusError
)

type WorkerRequest struct {
	ReqID  uint64
	Runes  []rune
	Cursor int
}

type WorkerResult struct {
	ReqID  uint64
	Status WorkerStatus
	Result Result
	Err    error
}

type Worker struct {
	completer *Completer
	timeout   time.Duration
	reqCh     chan WorkerRequest
	resCh     chan WorkerResult

	mu        sync.Mutex
	nextID    uint64
	latestID  uint64
	curCancel context.CancelFunc
}

func NewWorker(completer *Completer, timeout time.Duration) *Worker {
	if timeout <= 0 {
		timeout = DefaultWorkerTimeout
	}
	return &Worker{
		completer: completer,
		timeout:   timeout,
		reqCh:     make(chan WorkerRequest, 1),
		resCh:     make(chan WorkerResult, 1),
	}
}

func (w *Worker) Results() <-chan WorkerResult {
	if w == nil {
		return nil
	}
	return w.resCh
}

func (w *Worker) Request(req WorkerRequest) uint64 {
	if w == nil {
		return 0
	}
	w.mu.Lock()
	if req.ReqID > w.nextID {
		w.nextID = req.ReqID
	} else {
		w.nextID++
	}
	id := w.nextID
	w.latestID = id
	cancel := w.curCancel
	w.curCancel = nil
	drainReqSlot(w.reqCh)
	drainResSlot(w.resCh)
	w.reqCh <- WorkerRequest{
		ReqID:  id,
		Runes:  slices.Clone(req.Runes),
		Cursor: req.Cursor,
	}
	w.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	return id
}

func (w *Worker) CancelCurrent() {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.nextID++
	w.latestID = w.nextID
	cancel := w.curCancel
	w.curCancel = nil
	drainReqSlot(w.reqCh)
	drainResSlot(w.resCh)
	w.mu.Unlock()

	if cancel != nil {
		cancel()
	}
}

func (w *Worker) Run(ctx context.Context) error {
	if ctx == nil {
		return i18n.E(i18n.KeySFTPNilContext)
	}
	if w == nil {
		<-ctx.Done()
		return nil
	}
	defer w.CancelCurrent()
	for {
		select {
		case <-ctx.Done():
			return nil
		case req := <-w.reqCh:
			w.executeOne(ctx, req)
		}
	}
}

func (w *Worker) executeOne(parentCtx context.Context, req WorkerRequest) {
	if parentCtx.Err() != nil {
		return
	}
	reqCtx, cancel := w.beginRequest(parentCtx, req.ReqID)
	if reqCtx == nil {
		return
	}
	defer w.finishRequest(req.ReqID, cancel)

	w.publishIfLatest(WorkerResult{
		ReqID:  req.ReqID,
		Status: StatusLoading,
	})

	if w.completer == nil {
		w.publishIfLatest(WorkerResult{
			ReqID:  req.ReqID,
			Status: StatusEmpty,
		})
		return
	}

	res := w.completer.Complete(reqCtx, req.Runes, req.Cursor)
	if parentCtx.Err() != nil {
		return
	}
	w.publishIfLatest(classifyResult(req.ReqID, res))
}

func (w *Worker) beginRequest(parentCtx context.Context, id uint64) (context.Context, context.CancelFunc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if id != w.latestID || parentCtx.Err() != nil {
		return nil, nil
	}
	reqCtx, cancel := context.WithTimeout(parentCtx, w.timeout)
	w.curCancel = cancel
	return reqCtx, cancel
}

func (w *Worker) finishRequest(id uint64, cancel context.CancelFunc) {
	w.mu.Lock()
	if w.latestID == id {
		w.curCancel = nil
	}
	w.mu.Unlock()
	cancel()
}

func (w *Worker) publishIfLatest(out WorkerResult) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if out.ReqID != w.latestID {
		return
	}
	drainResSlot(w.resCh)
	w.resCh <- out
}

func classifyResult(id uint64, res Result) WorkerResult {
	if res.Err != nil {
		return WorkerResult{
			ReqID:  id,
			Status: StatusError,
			Result: res,
			Err:    res.Err,
		}
	}
	if len(res.Candidates) == 0 {
		return WorkerResult{
			ReqID:  id,
			Status: StatusEmpty,
			Result: res,
		}
	}
	return WorkerResult{
		ReqID:  id,
		Status: StatusReady,
		Result: res,
	}
}

func drainReqSlot(ch chan WorkerRequest) {
	select {
	case <-ch:
	default:
	}
}

func drainResSlot(ch chan WorkerResult) {
	select {
	case <-ch:
	default:
	}
}
