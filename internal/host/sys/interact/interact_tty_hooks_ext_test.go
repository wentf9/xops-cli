package interact_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"go.uber.org/goleak"
)

func TestInteraction_SetTTYBlockedAndAskpassPermitted(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var nilUI *interact.Interaction
	nilUI.SetTTYBlocked(true)
	nilUI.RegisterPromptHooks(func() {}, func() {})()
	var zeroUI interact.Interaction
	zeroUI.SetTTYBlocked(true)
	zeroUI.RegisterPromptHooks(func() {}, func() {})()

	askpassProg := writeAskpassWrapper(t)
	var out bytes.Buffer
	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader("yes\n"),
		Out:         &out,
		Interactive: true,
		Askpass: interact.AskpassConfig{
			Env: newAskpassStubEnv(t, map[string]string{
				"SSH_ASKPASS":          askpassProg,
				"DISPLAY":              ":0",
				askpassHelperModeEnv:   "tck",
				askpassHelperSecretEnv: "askpass-while-blocked",
			}),
		},
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction 失败: %v", err)
	}
	if !ui.CanInteract() || !ui.CanApprove() {
		t.Fatal("初始交互流应允许 CanInteract 与 CanApprove")
	}

	assertBlockedStateAndAskpassBypass(t, ctx, ui)
	assertUnblockedTTYRestoresHooks(t, ctx, ui)
}

func assertBlockedStateAndAskpassBypass(t *testing.T, ctx context.Context, ui *interact.Interaction) {
	t.Helper()
	ui.SetTTYBlocked(true)
	if ui.CanInteract() || ui.CanApprove() {
		t.Fatal("SetTTYBlocked(true) 后 CanInteract 与 CanApprove 必须立即返回 false")
	}
	if !ui.CanPromptSecret() {
		t.Fatal("SetTTYBlocked(true) 且配置外部 GUI SSH_ASKPASS 时 CanPromptSecret 必须仍为 true")
	}
	tReq, err := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{Prompt: "Name:"})
	if err != nil {
		t.Fatalf("NewTextPromptRequest 失败: %v", err)
	}
	if _, err := ui.PromptText(ctx, tReq); !errors.Is(err, ports.ErrInteractionUnavailable) {
		t.Fatalf("TTY 屏蔽期间 PromptText 期望 ErrInteractionUnavailable, got=%v", err)
	}
	aReq := tck.MustApprovalPromptRequest(t, tck.NewDeterministicEntropy(205))
	if resp, err := ui.PromptApproval(ctx, aReq); resp.IsValid() || !errors.Is(err, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("TTY 屏蔽期间 PromptApproval 期望 ErrApprovalChannelUnavailable, got=(%v, %v)", resp.IsValid(), err)
	}
	assertAskpassSecretBypassesHooks(t, ctx, ui)
}

func assertAskpassSecretBypassesHooks(t *testing.T, ctx context.Context, ui *interact.Interaction) {
	t.Helper()
	var hookFired atomic.Int32
	unreg := ui.RegisterPromptHooks(
		func() { hookFired.Add(1) },
		func() { hookFired.Add(1) },
	)
	defer unreg()

	sReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Prompt:       "Password:",
		AllowAskpass: true,
	})
	if err != nil {
		t.Fatalf("NewSecretPromptRequest 失败: %v", err)
	}
	var gotSecret bool
	if err := ui.PromptSecret(ctx, sReq, func(box *secret.SecretBox) error {
		return secret.WithBytes([]byte("askpass-while-blocked"), func(want *secret.SecretBox) error {
			gotSecret = box.Equal(want)
			return nil
		})
	}); err != nil || !gotSecret {
		t.Fatalf("TTY 屏蔽期间外部 SSH_ASKPASS 采集失败: err=%v matched=%v", err, gotSecret)
	}
	if hookFired.Load() != 0 {
		t.Fatalf("外部 SSH_ASKPASS 路径必须绕开终端提示钩子, fired=%d", hookFired.Load())
	}
}

func assertUnblockedTTYRestoresHooks(t *testing.T, ctx context.Context, ui *interact.Interaction) {
	t.Helper()
	var hookFired atomic.Int32
	unreg := ui.RegisterPromptHooks(
		func() { hookFired.Add(1) },
		func() { hookFired.Add(1) },
	)
	defer unreg()

	ui.SetTTYBlocked(false)
	if !ui.CanInteract() || !ui.CanApprove() {
		t.Fatal("SetTTYBlocked(false) 后应恢复 CanInteract 与 CanApprove")
	}
	cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "Proceed?", Risk: security.RiskModerate})
	if err != nil {
		t.Fatalf("NewConfirmRequest 失败: %v", err)
	}
	v, err := ui.Confirm(ctx, cReq)
	if err != nil || v != security.VerdictAllow {
		t.Fatalf("解除屏蔽后 Confirm 期望 Allow, got=(%v, %v)", v, err)
	}
	if hookFired.Load() != 2 {
		t.Fatalf("解除屏蔽后终端提示应成对触发 onStart/onEnd, fired=%d", hookFired.Load())
	}
}

func TestInteraction_RegisterPromptHooksOrderUnregisterAndRace(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var mu sync.Mutex
	var trace []string
	record := func(ev string) {
		mu.Lock()
		trace = append(trace, ev)
		mu.Unlock()
	}

	out := &hookTraceWriter{record: func() { record("write") }}
	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader("first\nsecond\n"),
		Out:         out,
		Interactive: true,
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction 失败: %v", err)
	}

	var unreg1 func()
	unreg1 = ui.RegisterPromptHooks(
		func() {
			record("start1")
			unreg1()
			unreg1()
		},
		func() { record("end1") },
	)
	unreg2 := ui.RegisterPromptHooks(
		func() { record("start2") },
		func() { record("end2") },
	)
	defer unreg2()

	tReq, err := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{Prompt: "Line:"})
	if err != nil {
		t.Fatalf("NewTextPromptRequest 失败: %v", err)
	}
	if got, err := ui.PromptText(ctx, tReq); err != nil || got != "first" {
		t.Fatalf("首次 PromptText = (%q, %v), want (first, nil)", got, err)
	}
	if got, err := ui.PromptText(ctx, tReq); err != nil || got != "second" {
		t.Fatalf("二次 PromptText = (%q, %v), want (second, nil)", got, err)
	}

	want := []string{
		"start1", "start2", "write", "end2", "end1",
		"start2", "write", "end2",
	}
	if !slices.Equal(trace, want) {
		t.Fatalf("钩子执行时序 = %v, want %v", trace, want)
	}

	assertPromptHooksConcurrentRace(t)
}

func assertPromptHooksConcurrentRace(t *testing.T) {
	t.Helper()
	var out bytes.Buffer
	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader(strings.Repeat("ok\n", 32)),
		Out:         &out,
		Interactive: true,
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction 失败: %v", err)
	}
	tReq, err := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{Prompt: "> "})
	if err != nil {
		t.Fatalf("NewTextPromptRequest 失败: %v", err)
	}
	var started, ended atomic.Int64
	err = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			churnPromptHooks(ui, &started, &ended, 16)
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error {
			return runRepeatedPromptText(c, ui, tReq, 16)
		})
	})
	if err != nil {
		t.Fatalf("并发 RegisterPromptHooks/PromptText 失败: %v", err)
	}
	if started.Load() != ended.Load() {
		t.Fatalf("并发下 onStart/onEnd 未严格配对: start=%d end=%d", started.Load(), ended.Load())
	}
}

func churnPromptHooks(ui *interact.Interaction, started, ended *atomic.Int64, count int) {
	for range count {
		u := ui.RegisterPromptHooks(
			func() { started.Add(1) },
			func() { ended.Add(1) },
		)
		u()
	}
}

func runRepeatedPromptText(ctx context.Context, ui *interact.Interaction, req ports.TextPromptRequest, count int) error {
	for range count {
		if _, err := ui.PromptText(ctx, req); err != nil {
			return err
		}
	}
	return nil
}

type hookTraceWriter struct {
	record func()
}

func (w *hookTraceWriter) Write(p []byte) (int, error) {
	w.record()
	return len(p), nil
}

func TestInteraction_ArrowCSIStripAndCRLFAndNewTTYWithOut(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	input := "\x1b[A\x1b[Byes\x1b[C\r" + "\x1b[1;5Dmy\x1b[3~pass\x1bOD\r\n" + "after-crlf\r\n"
	var out bytes.Buffer
	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader(input),
		Out:         &out,
		Interactive: true,
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction 失败: %v", err)
	}

	cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "Continue?", Risk: security.RiskModerate})
	if err != nil {
		t.Fatalf("NewConfirmRequest 失败: %v", err)
	}
	if v, cErr := ui.Confirm(ctx, cReq); cErr != nil || v != security.VerdictAllow {
		t.Fatalf("含方向键与裸 CR 的 Confirm 期望 Allow, got=(%v, %v)", v, cErr)
	}

	sReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "Pass:"})
	if err != nil {
		t.Fatalf("NewSecretPromptRequest 失败: %v", err)
	}
	var secretOK bool
	if sErr := ui.PromptSecret(ctx, sReq, func(box *secret.SecretBox) error {
		return secret.WithBytes([]byte("mypass"), func(want *secret.SecretBox) error {
			secretOK = box.Equal(want)
			return nil
		})
	}); sErr != nil || !secretOK {
		t.Fatalf("含方向键的 PromptSecret 期望匹配 mypass, err=%v ok=%v", sErr, secretOK)
	}

	tReq, err := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{Prompt: "Tag:"})
	if err != nil {
		t.Fatalf("NewTextPromptRequest 失败: %v", err)
	}
	if got, tErr := ui.PromptText(ctx, tReq); tErr != nil || got != "after-crlf" {
		t.Fatalf("CRLF 后继 PromptText 不得读出空行: got=%q err=%v", got, tErr)
	}

	if ttyNil := interact.NewTTYInteractionWithOut(nil); ttyNil.Channel() != ports.ApprovalChannelTTY {
		t.Fatalf("NewTTYInteractionWithOut(nil).Channel() = %v, want ApprovalChannelTTY", ttyNil.Channel())
	}
	if ttyErr := interact.NewTTYInteractionWithOut(os.Stderr); ttyErr.Channel() != ports.ApprovalChannelTTY {
		t.Fatalf("NewTTYInteractionWithOut(os.Stderr).Channel() = %v, want ApprovalChannelTTY", ttyErr.Channel())
	}
}
