package tuiview

import (
	"sync"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// TerminalHooks 提供可选的宿主终端接管/释放/恢复生命周期钩子，供组合根与无头测试观测终端状态确定性收尾。
type TerminalHooks struct {
	// OnEnter 在启动 Bubble Tea 程序前调用（可选）。
	OnEnter func() error
	// OnRelease 在 TUI 完整排空并临时让出终端给交互会话（如 SSH/SFTP）前调用（可选）。
	OnRelease func() error
	// OnRestore 在 TUI 正常退出、Ctrl+C、ctx 取消或发生错误后无条件执行（幂等确定性恢复，可选）。
	OnRestore func() error
}

// TerminalGuard 保证宿主终端接管/释放/恢复钩子在正常退出、Ctrl+C、ctx 取消或错误路径下严格有序且幂等执行。
type TerminalGuard struct {
	hooks      TerminalHooks
	errRestore error
	mu         sync.Mutex
	entered    bool
	restored   bool
}

// NewTerminalGuard 构造绑定恢复哨兵错误的终端生命周期守卫。
func NewTerminalGuard(hooks TerminalHooks, errRestore error) *TerminalGuard {
	return &TerminalGuard{hooks: hooks, errRestore: errRestore}
}

// Enter 幂等执行终端接管钩子。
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

// Release 在交互会话接管前释放终端控制权。
func (g *TerminalGuard) Release() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.hooks.OnRelease != nil {
		return g.hooks.OnRelease()
	}
	return nil
}

// Reenter 在交互会话结束后重新接管终端控制权。
func (g *TerminalGuard) Reenter() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.hooks.OnEnter != nil {
		return g.hooks.OnEnter()
	}
	return nil
}

// Restore 幂等执行终端恢复钩子，失败时以 errRestore 哨兵包装返回。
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
