package tui

import (
	"context"
	"errors"
	"slices"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine"
)

type panicOnCallProbeClient struct{ calls int }

func (p *panicOnCallProbeClient) ProbeShell(context.Context, engine.ProbeShellRequest) (engine.ShellProbeResult, error) {
	p.calls++
	return algebraic.Zero[engine.ShellProbeResult](), nil
}

func TestInternal_LineBufferedLogWriterAndResetActiveStreams(t *testing.T) {
	var emitted []string
	w := &lineBufferedLogWriter{
		ctx:    context.Background(),
		target: "app-01",
		emit: func(msg tea.Msg) {
			if cm, ok := msg.(LogChunkMsg); ok {
				emitted = append(emitted, cm.Text)
			}
		},
	}
	if _, err := w.Write([]byte("part1-")); err != nil {
		t.Fatalf("Write part1: %v", err)
	}
	if len(emitted) != 0 {
		t.Fatalf("半行分片不应提前拆行发送: got=%v", emitted)
	}
	if _, err := w.Write([]byte("part2\r\nline2\ntrailing")); err != nil {
		t.Fatalf("Write part2: %v", err)
	}
	if !slices.Equal(emitted, []string{"part1-part2", "line2"}) {
		t.Fatalf("换行拼接异常: got=%v", emitted)
	}
	w.flush()
	if !slices.Equal(emitted, []string{"part1-part2", "line2", "trailing"}) {
		t.Fatalf("flush 尾行异常: got=%v", emitted)
	}

	m := NewModel(ModelOptions{})
	m.applyStreamState(StreamStateMsg{Kind: StreamKindMetrics, Target: "app-01", Active: true, Seq: 3})
	m.applyStreamState(StreamStateMsg{Kind: StreamKindLogs, Target: "app-01", Active: true, Seq: 2})
	if !m.MetricsActive() || !m.LogsActive() {
		t.Fatalf("流状态应为活跃")
	}
	m.resetActiveStreams()
	if m.MetricsActive() || m.LogsActive() || m.metrics.slot.seq != 0 || m.logs.slot.seq != 0 {
		t.Fatalf("resetActiveStreams 未清零状态: metrics=%v/%d logs=%v/%d", m.MetricsActive(), m.metrics.slot.seq, m.LogsActive(), m.logs.slot.seq)
	}
}

func TestInternal_StreamSlotApplyAndReset(t *testing.T) {
	var slot streamSlot
	if !slot.apply(StreamStateMsg{Kind: StreamKindMetrics, Target: "app-01", Active: true, Seq: 3}) {
		t.Fatalf("首次 seq=3 应被接受")
	}
	if slot.apply(StreamStateMsg{Kind: StreamKindMetrics, Target: "stale-01", Active: false, Seq: 2}) {
		t.Fatalf("陈旧 seq=2 不应覆盖活跃流槽")
	}
	if !slot.active || slot.target != "app-01" || slot.seq != 3 {
		t.Fatalf("陈旧 seq 污染了 streamSlot: %+v", slot)
	}
	slot.reset()
	if slot.active || slot.seq != 0 || slot.target != "app-01" {
		t.Fatalf("reset 应清零 active/seq 并保留 target: %+v", slot)
	}
}

func TestInternal_BatchProbeFailClosedOnPanicNilCtxAndPreCanceled(t *testing.T) {
	ctrl := &workbenchController{}
	ids := []string{"app-01", "web-02"}

	// 1. One target succeeds while sibling panics (done=false, runErr=ErrTaskPanicked) -> 1 ok, 1 failed (never 2 ok).
	resPanic := ctrl.summarizeBatchProbe(context.Background(), ids, []batchProbeOutcome{
		{done: true, err: nil},
		{done: false, err: nil},
	}, conc.ErrTaskPanicked)
	if resPanic.Succeeded != 1 || resPanic.Failed != 1 || resPanic.FirstFailed != "web-02" || !errors.Is(resPanic.Err, conc.ErrTaskPanicked) {
		t.Fatalf("部分成功+子任务 panic 汇总异常: %+v", resPanic)
	}

	// 2. Sibling canceled before panicked target -> prioritizes panicked target and ErrTaskPanicked.
	resCanceledThenPanic := ctrl.summarizeBatchProbe(context.Background(), ids, []batchProbeOutcome{
		{done: true, err: context.Canceled},
		{done: false, err: nil},
	}, conc.ErrTaskPanicked)
	if resCanceledThenPanic.Succeeded != 0 || resCanceledThenPanic.Failed != 2 || resCanceledThenPanic.FirstFailed != "web-02" || !errors.Is(resCanceledThenPanic.Err, conc.ErrTaskPanicked) {
		t.Fatalf("先取消后 panic 汇总应优先暴露 panic 目标: %+v", resCanceledThenPanic)
	}

	// 3. Nil ctx + RunWait error -> fail-closed without nil-deref.
	var nilCtx context.Context
	resNilCtx := ctrl.summarizeBatchProbe(nilCtx, ids, make([]batchProbeOutcome, len(ids)), conc.ErrNilContext)
	if resNilCtx.Succeeded != 0 || resNilCtx.Failed != 2 || resNilCtx.FirstFailed != "app-01" || !errors.Is(resNilCtx.Err, conc.ErrNilContext) {
		t.Fatalf("nil ctx 汇总异常: %+v", resNilCtx)
	}

	// 4. Pre-canceled context never invokes ProbeShell even when sem has spare capacity.
	preCanceled, cancel := context.WithCancel(context.Background())
	cancel()
	pc := &panicOnCallProbeClient{}
	sem := make(chan struct{}, 2)
	out := ctrl.probeSingleInBatch(preCanceled, pc, sem, "app-01")
	if !out.done || !errors.Is(out.err, context.Canceled) || pc.calls != 0 {
		t.Fatalf("已取消 ctx 不应调用 ProbeShell: out=%+v calls=%d", out, pc.calls)
	}
}
