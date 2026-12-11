package main

import (
	"bytes"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/host/sys/interact"
)

func TestBuildTUITerminalHooks_TogglesTTYBlocked(t *testing.T) {
	defer goleak.VerifyNone(t)

	var out bytes.Buffer
	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader(""),
		Out:         &out,
		Interactive: true,
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction: %v", err)
	}
	if !ui.CanInteract() {
		t.Fatal("初始交互适配器 CanInteract 须为 true")
	}

	hooks := buildTUITerminalHooks(ui)
	if err := hooks.OnEnter(); err != nil || ui.CanInteract() {
		t.Fatalf("OnEnter 后须屏蔽 TTY 交互: err=%v canInteract=%v", err, ui.CanInteract())
	}
	if err := hooks.OnRelease(); err != nil || !ui.CanInteract() {
		t.Fatalf("OnRelease 后须恢复 TTY 交互: err=%v canInteract=%v", err, ui.CanInteract())
	}
	if err := hooks.OnEnter(); err != nil || ui.CanInteract() {
		t.Fatalf("重入 OnEnter 后须重新屏蔽 TTY 交互: err=%v canInteract=%v", err, ui.CanInteract())
	}
	if err := hooks.OnRestore(); err != nil || !ui.CanInteract() {
		t.Fatalf("OnRestore 后须恢复 TTY 交互: err=%v canInteract=%v", err, ui.CanInteract())
	}

	nilHooks := buildTUITerminalHooks(nil)
	if err := nilHooks.OnEnter(); err != nil {
		t.Fatalf("nil Interaction OnEnter 失败: %v", err)
	}
	if err := nilHooks.OnRelease(); err != nil {
		t.Fatalf("nil Interaction OnRelease 失败: %v", err)
	}
	if err := nilHooks.OnRestore(); err != nil {
		t.Fatalf("nil Interaction OnRestore 失败: %v", err)
	}
}

func TestBuildPromptPauseBinderAndStreamColsFunc(t *testing.T) {
	defer goleak.VerifyNone(t)

	if buildPromptPauseBinder(nil) != nil {
		t.Fatal("nil Interaction 必须返回 nil binder")
	}
	var out bytes.Buffer
	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader(""),
		Out:         &out,
		Interactive: true,
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction: %v", err)
	}
	binder := buildPromptPauseBinder(ui)
	if binder == nil {
		t.Fatal("有效 Interaction 必须返回非 nil binder")
	}
	unreg := binder(func() {}, func() {})
	unreg()

	overrideCalled := false
	resolved := resolveSFTPPromptPauseBinder(func(_, _ func()) func() {
		overrideCalled = true
		return func() {}
	}, ui)
	resolved(nil, nil)()
	if !overrideCalled {
		t.Fatal("resolveSFTPPromptPauseBinder 未优先使用显式覆盖回调")
	}

	if buildStreamColsFunc(nil) != nil {
		t.Fatal("nil writer 的 buildStreamColsFunc 须返回 nil")
	}
	colsFn := buildStreamColsFunc(&out)
	if cols := colsFn(); cols != 0 {
		t.Fatalf("内存非 TTY writer 列宽探测应返回 0，实际=%d", cols)
	}
}
