package conc

import "context"

//xops:opaque
//xops:failclosed
type CtxMutex struct {
	ch          chan struct{}
	initialized bool
}

func NewCtxMutex() *CtxMutex {
	return &CtxMutex{
		ch:          make(chan struct{}, 1),
		initialized: true,
	}
}

func (m *CtxMutex) Lock(ctx context.Context) error {
	if m == nil || !m.initialized || m.ch == nil {
		return ErrMutexNotInitialized
	}
	if ctx == nil {
		return ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case m.ch <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *CtxMutex) TryLock() bool {
	if m == nil || !m.initialized || m.ch == nil {
		return false
	}
	select {
	case m.ch <- struct{}{}:
		return true
	default:
		return false
	}
}

func (m *CtxMutex) Unlock() {
	if m == nil || !m.initialized || m.ch == nil {
		panic("conc: unlock of uninitialized CtxMutex")
	}
	select {
	case <-m.ch:
	default:
		panic("conc: unlock of unlocked CtxMutex")
	}
}

//xops:syncclosure
func (m *CtxMutex) WithLock(ctx context.Context, fn func() error) error {
	if m == nil || !m.initialized || m.ch == nil {
		return ErrMutexNotInitialized
	}
	if ctx == nil {
		return ErrNilContext
	}
	if fn == nil {
		return ErrNilTask
	}
	if err := m.Lock(ctx); err != nil {
		return err
	}
	defer m.Unlock()
	return fn()
}
