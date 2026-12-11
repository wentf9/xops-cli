package tuiview

import (
	"sync"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type TerminalHooks struct {
	OnEnter   func() error
	OnRelease func() error
	OnRestore func() error
}

type TerminalGuard struct {
	hooks      TerminalHooks
	errRestore error
	mu         sync.Mutex
	entered    bool
	restored   bool
}

func NewTerminalGuard(hooks TerminalHooks, errRestore error) *TerminalGuard {
	return &TerminalGuard{hooks: hooks, errRestore: errRestore}
}

func (g *TerminalGuard) Enter() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.entered {
		return nil
	}
	if g.hooks.OnEnter != nil {
		if err := g.hooks.OnEnter(); err != nil {
			return err
		}
	}
	g.entered = true
	return nil
}

func (g *TerminalGuard) Release() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.hooks.OnRelease != nil {
		return g.hooks.OnRelease()
	}
	return nil
}

func (g *TerminalGuard) Reenter() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.hooks.OnEnter != nil {
		return g.hooks.OnEnter()
	}
	return nil
}

func (g *TerminalGuard) Restore() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.restored {
		return nil
	}
	g.restored = true
	if g.hooks.OnRestore != nil {
		if err := g.hooks.OnRestore(); err != nil {
			return domi18n.WrapSentinel(g.errRestore, err)
		}
	}
	return nil
}
