package main

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/internal/i18n"
)

const defaultShutdownGrace = 5 * time.Second

type shutdownEntry struct {
	stage string
	fn    func(context.Context) error
}

//xops:opaque
//xops:failclosed
type shutdownStack struct {
	mu      sync.Mutex
	entries []shutdownEntry
	timeout time.Duration
	onStage func(stage string)

	once     sync.Once
	closeErr error
	valid    bool
}

func newShutdownStack(timeout time.Duration) *shutdownStack {
	if timeout <= 0 {
		timeout = defaultShutdownGrace
	}
	return &shutdownStack{
		timeout: timeout,
		valid:   true,
	}
}

func (s *shutdownStack) Add(stage string, fn func(context.Context) error) {
	if s == nil || !s.valid || fn == nil {
		return
	}
	s.mu.Lock()
	s.entries = append(s.entries, shutdownEntry{stage: stage, fn: fn})
	s.mu.Unlock()
}

func (s *shutdownStack) AddBefore(targetStage, stage string, fn func(context.Context) error) {
	if s == nil || !s.valid || fn == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := shutdownEntry{stage: stage, fn: fn}
	for i, existing := range s.entries {
		if existing.stage == targetStage {
			s.entries = slices.Insert(s.entries, i, entry)
			return
		}
	}
	s.entries = append(s.entries, entry)
}

func (s *shutdownStack) Close(ctx context.Context) error {
	if s == nil || !s.valid {
		return nil
	}
	s.once.Do(func() {
		shutCtx, cancel := deriveShutdownContext(ctx, s.timeout)
		defer cancel()

		s.mu.Lock()
		items := slices.Clone(s.entries)
		hook := s.onStage
		s.mu.Unlock()

		var errs []error
		for i := len(items) - 1; i >= 0; i-- {
			item := items[i]
			if hook != nil {
				hook(item.stage)
			}
			if err := item.fn(shutCtx); err != nil {
				errs = append(errs, i18n.Wrap(err, i18n.KeyCmdShutdownStageFailed, i18n.BoundStr("stage", item.stage)))
			}
		}
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}

func deriveShutdownContext(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if parent == nil {
		return context.WithTimeout(context.Background(), timeout)
	}
	base := context.WithoutCancel(parent)
	if dl, ok := parent.Deadline(); ok && parent.Err() == nil {
		return context.WithDeadline(base, dl)
	}
	return context.WithTimeout(base, timeout)
}
