package clikit_test

import (
	"bytes"
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

// TestParseDiagnosticFlags_LastWins 验证 -v/-vv/-vvv/-q 选项的末次覆盖语义与累加解析。
func TestParseDiagnosticFlags_LastWins(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name        string
		flags       []string
		wantVerbose uint8
		wantQuiet   bool
	}{
		{name: "default_zero", flags: nil, wantVerbose: 0, wantQuiet: false},
		{name: "single_v", flags: []string{"-v"}, wantVerbose: 1, wantQuiet: false},
		{name: "double_v", flags: []string{"-vv"}, wantVerbose: 2, wantQuiet: false},
		{name: "triple_v", flags: []string{"-vvv"}, wantVerbose: 3, wantQuiet: false},
		{name: "quiet_flag", flags: []string{"-q"}, wantVerbose: 0, wantQuiet: true},
		{name: "v_then_q", flags: []string{"-v", "-q"}, wantVerbose: 0, wantQuiet: true},
		{name: "q_then_v", flags: []string{"-q", "-v"}, wantVerbose: 1, wantQuiet: false},
		{name: "vv_then_q_then_vvv", flags: []string{"-vv", "-q", "-vvv"}, wantVerbose: 3, wantQuiet: false},
		{name: "cap_at_three", flags: []string{"-v", "-v", "-v", "-v"}, wantVerbose: 3, wantQuiet: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertDiagFlagsCase(t, tc.flags, tc.wantVerbose, tc.wantQuiet)
		})
	}
}

func assertDiagFlagsCase(t *testing.T, flags []string, wantVerbose uint8, wantQuiet bool) {
	t.Helper()
	diag := applyFlagsToDiag(flags)
	if diag.Verbosity != wantVerbose || diag.Quiet != wantQuiet {
		t.Fatalf("flags=%v: got (verbosity=%d, quiet=%v), want (verbosity=%d, quiet=%v)",
			flags, diag.Verbosity, diag.Quiet, wantVerbose, wantQuiet)
	}
	if wantQuiet && diag.ActiveLevel() != 0 {
		t.Fatalf("quiet 状态下 ActiveLevel 必须为 0, got=%d", diag.ActiveLevel())
	}
}

func applyFlagsToDiag(flags []string) clikit.DiagnosticFlags {
	var diag clikit.DiagnosticFlags
	for _, f := range flags {
		if f == "-q" {
			diag.SetQuiet()
			continue
		}
		for i := 1; i < len(f); i++ {
			diag.ApplyShortFlag(f[i])
		}
	}
	return diag
}

// TestDiagnosticWriter_FilterAndDrain 验证 DiagnosticWriter 的级别过滤、格式化及排空。
func TestDiagnosticWriter_FilterAndDrain(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var buf bytes.Buffer
	w, err := clikit.NewDiagnosticWriter(ctx, clikit.DiagnosticWriterConfig{
		Writer:   &buf,
		MaxLevel: 2,
		Buffer:   64,
	})
	if err != nil {
		t.Fatalf("NewDiagnosticWriter 失败: %v", err)
	}

	// 发送三级事件：debug1 与 debug2 应被写入，debug3 应被过滤
	ev1, err := engine.NewDiagnosticEvent(engine.DiagnosticEventSpec{
		Level:     1,
		Scope:     "conn",
		HostLabel: "bastion",
		Message:   "connecting to 10.0.0.1:22",
	})
	if err != nil {
		t.Fatalf("NewDiagnosticEvent ev1 失败: %v", err)
	}
	ev2, err := engine.NewDiagnosticEvent(engine.DiagnosticEventSpec{
		Level:   2,
		Scope:   "kex",
		Message: "kex init sent",
	})
	if err != nil {
		t.Fatalf("NewDiagnosticEvent ev2 失败: %v", err)
	}
	ev3, err := engine.NewDiagnosticEvent(engine.DiagnosticEventSpec{
		Level:   3,
		Scope:   "cipher",
		Message: "aes256-gcm chosen",
	})
	if err != nil {
		t.Fatalf("NewDiagnosticEvent ev3 失败: %v", err)
	}

	w.Emit(ctx, ev1)
	w.Emit(ctx, ev2)
	w.Emit(ctx, ev3)

	if err := w.Close(); err != nil {
		t.Fatalf("Close 失败: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "debug1: [bastion] connecting to 10.0.0.1:22") {
		t.Fatalf("缺少 debug1 输出: %q", out)
	}
	if !strings.Contains(out, "debug2: kex init sent") {
		t.Fatalf("缺少 debug2 输出: %q", out)
	}
	if strings.Contains(out, "debug3") || strings.Contains(out, "aes256-gcm") {
		t.Fatalf("debug3 事件不应在 MaxLevel=2 下输出: %q", out)
	}
}

type slowWriter struct {
	buf     bytes.Buffer
	blockCh chan struct{}
}

func (s *slowWriter) Write(p []byte) (int, error) {
	if s.blockCh != nil {
		<-s.blockCh
		s.blockCh = nil
	}
	return s.buf.Write(p)
}

// TestDiagnosticWriter_QueueOverflowNotice 验证有界队列满载丢弃时输出可见统计提醒。
func TestDiagnosticWriter_QueueOverflowNotice(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sw := &slowWriter{blockCh: make(chan struct{})}
	d := algebraic.FromStdDuration(1 * time.Millisecond)
	w, err := clikit.NewDiagnosticWriter(ctx, clikit.DiagnosticWriterConfig{
		Writer:       sw,
		MaxLevel:     1,
		Buffer:       1,
		Backpressure: algebraic.Some(d),
	})
	if err != nil {
		t.Fatalf("NewDiagnosticWriter 失败: %v", err)
	}

	ev, err := engine.NewDiagnosticEvent(engine.DiagnosticEventSpec{
		Level:   1,
		Scope:   "flood",
		Message: "flood event",
	})
	if err != nil {
		t.Fatalf("NewDiagnosticEvent 失败: %v", err)
	}

	// 填满队列并触发退让丢弃
	for i := 0; i < 5; i++ {
		w.Emit(ctx, ev)
	}

	// 放行写入并关闭排空
	close(sw.blockCh)
	if err := w.Close(); err != nil {
		t.Fatalf("Close 失败: %v", err)
	}

	out := sw.buf.String()
	if !strings.Contains(out, "debug1: flood event") {
		t.Fatalf("预期包含基础事件输出: %q", out)
	}
	if !strings.Contains(out, "debug: dropped") {
		t.Fatalf("队列满载应记录丢弃提醒: %q", out)
	}
	if w.DroppedCount() == 0 {
		t.Fatalf("DroppedCount 必须大于 0")
	}
}

// TestDiagnosticWriter_ConcurrentProducerRace 验证多协程并发写入 DiagnosticWriter 的 -race 安全性。
func TestDiagnosticWriter_ConcurrentProducerRace(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var buf bytes.Buffer
	w, err := clikit.NewDiagnosticWriter(ctx, clikit.DiagnosticWriterConfig{
		Writer:   &buf,
		MaxLevel: 3,
		Buffer:   256,
	})
	if err != nil {
		t.Fatalf("NewDiagnosticWriter 失败: %v", err)
	}

	var sent atomic.Int64
	producerNursery, pErr := conc.NewNursery(ctx)
	if pErr != nil {
		t.Fatalf("NewNursery 失败: %v", pErr)
	}

	for p := 0; p < 8; p++ {
		pID := p
		_ = producerNursery.Go(func(pCtx context.Context) error {
			for i := 0; i < 20; i++ {
				ev, _ := engine.NewDiagnosticEvent(engine.DiagnosticEventSpec{
					Level:   1,
					Scope:   "worker",
					Message: "message",
				})
				w.Emit(pCtx, ev)
				sent.Add(1)
			}
			_ = pID
			return nil
		})
	}
	_ = producerNursery.Close()

	if err := w.Close(); err != nil {
		t.Fatalf("Close 失败: %v", err)
	}

	if sent.Load() != 160 {
		t.Fatalf("预期发送 160 个事件，实际=%d", sent.Load())
	}
}
