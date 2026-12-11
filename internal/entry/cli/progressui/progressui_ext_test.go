package progressui_test

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/progressui"
)

func mustProgressEvent(t *testing.T, opHex string, doneBytes, totalBytes, rate uint64, stage string) *events.TransferProgressEvent {
	t.Helper()
	tr, err := security.ParseTraceID("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("ParseTraceID: %v", err)
	}
	op, err := security.ParseOperationID(opHex)
	if err != nil {
		t.Fatalf("ParseOperationID: %v", err)
	}
	meta, err := events.NewEventMeta(events.EventMetaSpec{
		TraceID: tr, OperationID: algebraic.Some(op), OccurredAt: time.Unix(1700000000, 0).UTC(), Seq: 1,
	})
	if err != nil {
		t.Fatalf("NewEventMeta: %v", err)
	}
	ev, err := events.NewTransferProgressEvent(events.TransferProgressSpec{
		Meta:             meta,
		TransferID:       op,
		Direction:        fsm.TransferDirectionUpload,
		BytesTransferred: doneBytes,
		TotalBytes:       totalBytes,
		RateBytesPerSec:  rate,
		Elapsed:          algebraic.FromStdDuration(time.Second),
		Stage:            stage,
	})
	if err != nil {
		t.Fatalf("NewTransferProgressEvent: %v", err)
	}
	return ev
}

func TestRenderer_SuppressionModes(t *testing.T) {
	defer goleak.VerifyNone(t)

	ev := mustProgressEvent(t, "fedcba9876543210", 512, 1024, 256, "transfer")
	cases := []struct {
		name string
		cfg  progressui.Config
	}{
		{"non_tty", progressui.Config{IsTTY: false, Enabled: true}},
		{"quiet", progressui.Config{IsTTY: true, Enabled: true, Quiet: true}},
		{"json", progressui.Config{IsTTY: true, Enabled: true, JSON: true}},
		{"disabled", progressui.Config{IsTTY: true, Enabled: false}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			cfg := tc.cfg
			cfg.Out = &stderr
			r := progressui.New(cfg)
			if r.Active() {
				t.Fatalf("mode %s should be inactive", tc.name)
			}
			r.HandleEvent(ev)
			r.Finish()
			if stderr.Len() != 0 {
				t.Fatalf("mode %s wrote unexpected bytes to stderr: %q", tc.name, stderr.String())
			}
		})
	}
	rNil := progressui.New(progressui.Config{Out: nil, IsTTY: true, Enabled: true})
	if rNil.Active() {
		t.Fatal("nil Out must be inactive")
	}
	rNil.HandleEvent(ev)
	rNil.Finish()
}

func TestRenderer_Throttle80msFinalFrameAndClear(t *testing.T) {
	defer goleak.VerifyNone(t)

	var stderr bytes.Buffer
	now := time.Unix(1700000000, 0)
	r := progressui.New(progressui.Config{
		Out:     &stderr,
		IsTTY:   true,
		Enabled: true,
		Label:   "web:/srv/app.bin\x1b[31m",
		Clock:   func() time.Time { return now },
	})
	if !r.Active() {
		t.Fatal("expected active renderer")
	}
	r.HandleProgress(mustProgressEvent(t, "fedcba9876543210", 100, 1000, 500, "transfer"))
	if !strings.Contains(stderr.String(), " 10%") {
		t.Fatalf("首帧应立即渲染 10%%: %q", stderr.String())
	}
	afterFirst := stderr.Len()

	now = now.Add(40 * time.Millisecond)
	r.HandleProgress(mustProgressEvent(t, "fedcba9876543210", 400, 1000, 500, "transfer"))
	if stderr.Len() != afterFirst {
		t.Fatalf("40ms 间隔应被 80ms 节流跳过: %q", stderr.String())
	}

	now = now.Add(45 * time.Millisecond)
	r.HandleProgress(mustProgressEvent(t, "fedcba9876543210", 600, 1000, 500, "transfer"))
	if !strings.Contains(stderr.String(), " 60%") {
		t.Fatalf("85ms 间隔应刷新 60%%: %q", stderr.String())
	}

	now = now.Add(10 * time.Millisecond)
	r.HandleProgress(mustProgressEvent(t, "fedcba9876543210", 1000, 1000, 500, "committed"))
	if !strings.Contains(stderr.String(), "100%") {
		t.Fatalf("100%% 完成帧必须立即渲染: %q", stderr.String())
	}
	r.Finish()
	if !strings.HasSuffix(stderr.String(), "\r\x1b[K") {
		t.Fatalf("Finish() 必须以 \\r\\x1b[K 清行退场: %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "\x1b[31m") {
		t.Fatalf("标签中的 ANSI 注入必须被净化: %q", stderr.String())
	}
}

func TestRenderer_ZeroTotalGracefulAndFlush(t *testing.T) {
	defer goleak.VerifyNone(t)

	var stderr bytes.Buffer
	now := time.Unix(1700000000, 0)
	r := progressui.New(progressui.Config{
		Out:     &stderr,
		IsTTY:   true,
		Enabled: true,
		Clock:   func() time.Time { return now },
	})
	r.HandleProgress(mustProgressEvent(t, "fedcba9876543210", 2048, 0, 1024, "transfer"))
	now = now.Add(10 * time.Millisecond)
	r.HandleProgress(mustProgressEvent(t, "fedcba9876543210", 4096, 0, 1024, "transfer"))
	r.Finish()
	out := stderr.String()
	if !strings.Contains(out, "2.0KiB") || !strings.Contains(out, "4.0KiB") || !strings.Contains(out, "<=>") {
		t.Fatalf("未知总大小应优雅渲染并保证末帧刷新: %q", out)
	}
	if !strings.HasSuffix(out, "\r\x1b[K") {
		t.Fatalf("Finish() 必须清行: %q", out)
	}
}

func TestRenderer_RunWithStreamsRaceAndBatchAggregation(t *testing.T) {
	defer goleak.VerifyNone(t)

	tr, _ := security.ParseTraceID("0123456789abcdef0123456789abcdef")
	op1, _ := security.ParseOperationID("1111111111111111")
	op2, _ := security.ParseOperationID("2222222222222222")
	s1, err := events.NewOperationStream(events.OperationStreamConfig{TraceID: tr, OperationID: op1, OperationBuffer: 16})
	if err != nil {
		t.Fatalf("NewOperationStream 1: %v", err)
	}
	s2, err := events.NewOperationStream(events.OperationStreamConfig{TraceID: tr, OperationID: op2, OperationBuffer: 16})
	if err != nil {
		t.Fatalf("NewOperationStream 2: %v", err)
	}

	var mu sync.Mutex
	var stderr bytes.Buffer
	syncOut := &lockedWriter{mu: &mu, w: &stderr}
	r := progressui.New(progressui.Config{
		Out:         syncOut,
		IsTTY:       true,
		Enabled:     true,
		MinInterval: time.Millisecond,
	})
	err = r.RunWithStreams(context.Background(), []*events.OperationStream{s1, s2}, func(ctx context.Context) error {
		return conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
			for _, pair := range []struct {
				s     *events.OperationStream
				opHex string
			}{{s1, "1111111111111111"}, {s2, "2222222222222222"}} {
				p := pair
				if gErr := n.Go(func(c context.Context) error {
					_ = p.s.Emit(c, mustProgressEvent(t, p.opHex, 500, 1000, 200, "transfer"))
					_ = p.s.Emit(c, mustProgressEvent(t, p.opHex, 1000, 1000, 200, "committed"))
					return nil
				}); gErr != nil {
					return gErr
				}
			}
			return nil
		})
	})
	if err != nil {
		t.Fatalf("RunWithStreams failed: %v", err)
	}
	mu.Lock()
	out := stderr.String()
	mu.Unlock()
	if !strings.Contains(out, "100%") || !strings.HasSuffix(out, "\r\x1b[K") {
		t.Fatalf("批量聚合进度条应渲染 100%% 并清行: %q", out)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (lw *lockedWriter) Write(p []byte) (int, error) {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	return lw.w.Write(p)
}

func TestRenderer_80ColPreservesSpeedAndIECUnits(t *testing.T) {
	defer goleak.VerifyNone(t)

	const (
		total556MiB = 58300826
		half278MiB  = 29150413
		rate1792MiB = 187904819
	)
	now := time.Unix(1700000000, 0)
	longLabel := "win:C:/Users/wentf/AppData/Local/Temp/xops-live-payload.bin"

	var doneOut bytes.Buffer
	r := progressui.New(progressui.Config{
		Out:     &doneOut,
		IsTTY:   true,
		Enabled: true,
		Label:   longLabel,
		Width:   80,
		Clock:   func() time.Time { return now },
	})
	r.HandleProgress(mustProgressEvent(t, "fedcba9876543210", total556MiB, total556MiB, rate1792MiB, "committed"))
	line := stripErasePrefix(doneOut.String())
	assertLineWidthLE(t, "single_80col_done", line, 79)
	assertContainsAll(t, "single_80col_done", line, "100%", "55.6MiB/55.6MiB", "179.2MiB/s", "[", "]")

	var midOut bytes.Buffer
	rMid := progressui.New(progressui.Config{
		Out:     &midOut,
		IsTTY:   true,
		Enabled: true,
		Label:   longLabel,
		Width:   80,
		Clock:   func() time.Time { return now },
	})
	rMid.HandleProgress(mustProgressEvent(t, "fedcba9876543210", half278MiB, total556MiB, rate1792MiB, "transfer"))
	midLine := stripErasePrefix(midOut.String())
	assertLineWidthLE(t, "single_80col_mid", midLine, 79)
	assertContainsAll(t, "single_80col_mid", midLine, "50%", "27.8MiB/55.6MiB", "179.2MiB/s", "ETA ", "[", "]")

	var narrowOut bytes.Buffer
	rNarrow := progressui.New(progressui.Config{
		Out:     &narrowOut,
		IsTTY:   true,
		Enabled: true,
		Label:   longLabel,
		Width:   40,
		Clock:   func() time.Time { return now },
	})
	rNarrow.HandleProgress(mustProgressEvent(t, "fedcba9876543210", total556MiB, total556MiB, rate1792MiB, "committed"))
	narrowLine := stripErasePrefix(narrowOut.String())
	assertLineWidthLE(t, "single_40col_done", narrowLine, 39)
	assertContainsAll(t, "single_40col_done", narrowLine, "100%", "55.6MiB/55.6MiB", "179.2MiB/s")
}
