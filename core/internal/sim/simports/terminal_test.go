package simports

import (
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
	"go.uber.org/goleak"
)

// 编译期接口一致性：terminalHandle 同时实现 ports.TerminalHandle 与 ports.SuspendableTerminalHandle（随定义自父包 sim 迁入）。
var (
	_ ports.TerminalHandle            = (*terminalHandle)(nil)
	_ ports.SuspendableTerminalHandle = (*terminalHandle)(nil)
)

// TestTerminalHandleExpiredSuspend 验证失效哨兵拦截：直接构造已过期 terminalHandle（不从闭包逃逸借用句柄）。
func TestTerminalHandleExpiredSuspend(t *testing.T) {
	defer goleak.VerifyNone(t)
	term := NewTerminalPort(true, 80, 24)
	expired := &terminalHandle{port: term}
	expired.expired.Store(true)
	if err := expired.Suspend(); !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("过期 terminalHandle.Suspend 须返回 ErrHandleExpired，实际: %v", err)
	}
}
