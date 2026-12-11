package conc

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
)

type nurseryState uint8

const (
	nurseryRunning nurseryState = iota
	nurseryWaiting
	nurseryScopedCompleting
	nurseryCanceled
)

type singleUnwrapper interface {
	error
	Unwrap() error
}

type multiUnwrapper interface {
	error
	Unwrap() []error
}

//xops:opaque
type PanicError struct {
	value any
	stack []byte
}

func newPanicError(value any, stack []byte) *PanicError {
	copied := make([]byte, len(stack))
	copy(copied, stack)
	return &PanicError{
		value: value,
		stack: copied,
	}
}

func (e *PanicError) Error() string {
	if e == nil || (e.value == nil && len(e.stack) == 0) {
		return ErrTaskPanicked.Error()
	}
	if len(e.stack) == 0 {
		return fmt.Sprintf("%s: %v", ErrTaskPanicked.Error(), e.value)
	}
	return fmt.Sprintf("%s: %v\n%s", ErrTaskPanicked.Error(), e.value, string(e.stack))
}

func (e *PanicError) Unwrap() error {
	return ErrTaskPanicked
}

func (e *PanicError) Value() any {
	if e == nil {
		return nil
	}
	return e.value
}

func (e *PanicError) Stack() []byte {
	if e == nil || len(e.stack) == 0 {
		return nil
	}
	copied := make([]byte, len(e.stack))
	copy(copied, e.stack)
	return copied
}

//xops:opaque
//xops:failclosed
type Nursery struct {
	parentCtx   context.Context
	ctx         context.Context
	cancel      context.CancelCauseFunc
	wg          sync.WaitGroup
	mu          sync.Mutex
	initialized bool
	closed      bool
	state       nurseryState
	errs        []error
}

func NewNursery(parent context.Context) (*Nursery, error) {
	if parent == nil {
		return nil, ErrNilContext
	}
	ctx, cancel := context.WithCancelCause(parent)
	return &Nursery{
		parentCtx:   parent,
		ctx:         ctx,
		cancel:      cancel,
		initialized: true,
		state:       nurseryRunning,
	}, nil
}

//xops:syncclosure
func RunWait(ctx context.Context, fn func(ctx context.Context, n *Nursery) error) error {
	if ctx == nil {
		return ErrNilContext
	}
	if fn == nil {
		return ErrNilTask
	}
	n, err := NewNursery(ctx)
	if err != nil {
		return err
	}
	return n.runWaitScope(fn)
}

//xops:syncclosure
func RunScoped(ctx context.Context, fn func(ctx context.Context, n *Nursery) error) error {
	if ctx == nil {
		return ErrNilContext
	}
	if fn == nil {
		return ErrNilTask
	}
	n, err := NewNursery(ctx)
	if err != nil {
		return err
	}
	return n.runScoped(fn)
}

func (n *Nursery) runWaitScope(fn func(ctx context.Context, n *Nursery) error) error {
	completed := false
	defer func() {
		if !completed {
			_ = n.Close()
		}
	}()
	fnErr, panicked := n.invokeScope(fn)
	completed = true
	if panicked {
		return n.Close()
	}
	if fnErr != nil {
		n.recordError(fnErr)
		n.Cancel(fnErr)
		return n.Close()
	}
	return n.Wait()
}

func (n *Nursery) runScoped(fn func(ctx context.Context, n *Nursery) error) error {
	completed := false
	defer func() {
		if !completed {
			_ = n.Close()
		}
	}()
	fnErr, panicked := n.invokeScope(fn)
	completed = true
	if panicked {
		return n.Close()
	}
	if fnErr != nil {
		n.recordError(fnErr)
		n.Cancel(fnErr)
		return n.Close()
	}
	return n.closeCompleted()
}

func (n *Nursery) invokeScope(fn func(ctx context.Context, n *Nursery) error) (fnErr error, panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			panicked = true
			pErr := newPanicError(r, debug.Stack())
			n.recordError(pErr)
			n.Cancel(pErr)
		}
	}()
	fnErr = fn(n.Context(), n)
	return fnErr, false
}

func (n *Nursery) Context() context.Context {
	if n == nil || !n.initialized || n.ctx == nil {
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(ErrNurseryNotInitialized)
		return ctx
	}
	return n.ctx
}

func (n *Nursery) Go(fn func(ctx context.Context) error) error {
	if n == nil || !n.initialized {
		return ErrNurseryNotInitialized
	}
	if fn == nil {
		return ErrNilTask
	}

	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return ErrNurseryClosed
	}
	n.wg.Add(1)
	n.mu.Unlock()

	go n.runChild(fn)
	return nil
}

func (n *Nursery) runChild(fn func(ctx context.Context) error) {
	defer n.wg.Done()
	defer func() {
		if r := recover(); r != nil {
			pErr := newPanicError(r, debug.Stack())
			n.recordError(pErr)
			n.cancel(pErr)
		}
	}()

	if err := fn(n.ctx); err != nil {
		if filtered := n.filterExpectedScopeCancel(err); filtered != nil {
			n.recordError(filtered)
			n.cancel(filtered)
		}
	}
}

func (n *Nursery) filterExpectedScopeCancel(err error) error {
	if err == nil {
		return nil
	}
	if !n.isScopedCompleting() {
		return err
	}
	if n.ctx.Err() == nil {
		return err
	}
	if n.parentCtx != nil && n.parentCtx.Err() != nil {
		return err
	}
	if nonScopeCancelLeaf(context.Cause(n.ctx)) != nil {
		return err
	}
	if nonScopeCancelLeaf(err) == nil {
		return nil
	}
	return err
}

func (n *Nursery) isScopedCompleting() bool {
	n.mu.Lock()
	completing := n.state == nurseryScopedCompleting
	n.mu.Unlock()
	return completing
}

func nonScopeCancelLeaf(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[singleUnwrapper](err); ok {
		return err
	}
	if multi, ok := errors.AsType[multiUnwrapper](err); ok {
		return checkMultiScopeCancel(err, multi.Unwrap())
	}
	if errors.Is(err, context.Canceled) && err.Error() == context.Canceled.Error() {
		return nil
	}
	return err
}

func checkMultiScopeCancel(orig error, errs []error) error {
	if len(errs) == 0 || orig.Error() != errors.Join(errs...).Error() {
		return orig
	}
	for _, sub := range errs {
		if sub == nil || nonScopeCancelLeaf(sub) != nil {
			return orig
		}
	}
	return nil
}

func (n *Nursery) Cancel(cause error) {
	if n == nil || !n.initialized || n.cancel == nil {
		return
	}
	n.transitionToCanceled(false)
	n.cancel(cause)
}

func (n *Nursery) Wait() error {
	if n == nil || !n.initialized {
		return ErrNurseryNotInitialized
	}
	n.transitionToWaiting()
	n.wg.Wait()
	n.cancel(nil)
	return n.joinedErrors()
}

func (n *Nursery) Close() error {
	if n == nil || !n.initialized {
		return ErrNurseryNotInitialized
	}
	n.transitionToCanceled(true)
	n.cancel(nil)
	n.wg.Wait()
	return n.joinedErrors()
}

func (n *Nursery) closeCompleted() error {
	parentCanceled := n.parentCtx != nil && n.parentCtx.Err() != nil
	selfCanceled := n.ctx.Err() != nil

	n.mu.Lock()
	n.closed = true
	if n.state == nurseryRunning && !parentCanceled && !selfCanceled && len(n.errs) == 0 {
		n.state = nurseryScopedCompleting
	} else if n.state == nurseryRunning || n.state == nurseryWaiting {
		n.state = nurseryCanceled
	}
	n.mu.Unlock()

	n.cancel(nil)
	n.wg.Wait()
	return n.joinedErrors()
}

func (n *Nursery) transitionToWaiting() {
	n.mu.Lock()
	n.closed = true
	if n.state == nurseryRunning {
		n.state = nurseryWaiting
	}
	n.mu.Unlock()
}

func (n *Nursery) transitionToCanceled(markClosed bool) {
	n.mu.Lock()
	if markClosed {
		n.closed = true
	}
	if n.state == nurseryRunning || n.state == nurseryWaiting {
		n.state = nurseryCanceled
	}
	n.mu.Unlock()
}

func (n *Nursery) recordError(err error) {
	if err == nil {
		return
	}
	n.mu.Lock()
	n.errs = append(n.errs, err)
	if n.state == nurseryRunning || n.state == nurseryWaiting {
		n.state = nurseryCanceled
	}
	n.mu.Unlock()
}

func (n *Nursery) joinedErrors() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.errs) == 0 {
		return nil
	}
	return errors.Join(n.errs...)
}
