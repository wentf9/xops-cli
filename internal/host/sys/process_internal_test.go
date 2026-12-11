package sys

import (
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
)

func TestTerminalHandleResizeEventsNilAfterExpiry(t *testing.T) {
	ch := make(chan ports.TerminalSize, 1)
	term, err := NewStreamTerminal(StreamTerminalSpec{Interactive: false})
	if err != nil {
		t.Fatalf("NewStreamTerminal 失败: %v", err)
	}
	h := term.newHandle(ch)
	if h.ResizeEvents() == nil {
		t.Fatal("活跃句柄 ResizeEvents() 不应为 nil")
	}
	h.expire()
	if h.ResizeEvents() != nil {
		t.Fatal("失效句柄 ResizeEvents() 必须返回 nil")
	}
	if _, err := h.Size(); !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("失效句柄 Size() = %v, 期望 ErrHandleExpired", err)
	}
}
