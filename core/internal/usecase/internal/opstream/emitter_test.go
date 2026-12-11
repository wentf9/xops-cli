package opstream_test

import (
	"context"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/opstream"
)

func TestOpstream_NilGuardsIDAlignmentAndPanicCode(t *testing.T) {
	clk := sim.NewSimClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	tid1, _ := security.ParseTraceID("trace-stream")
	op1, _ := security.ParseOperationID("op-stream")
	tid2, _ := security.ParseTraceID("trace-caller")
	op2, _ := security.ParseOperationID("op-caller")
	st, err := events.NewOperationStream(events.OperationStreamConfig{TraceID: tid1, OperationID: op1, OperationBuffer: 8})
	if err != nil {
		t.Fatalf("NewOperationStream: %v", err)
	}
	defer opstream.CloseStream(st)

	if opstream.New(opstream.EmitterSpec{Stream: nil, Clock: clk}) != nil {
		t.Fatal("nil stream must return nil emitter")
	}
	if opstream.New(opstream.EmitterSpec{Stream: st, Clock: nil}) != nil {
		t.Fatal("nil clock must return nil emitter")
	}

	em := opstream.New(opstream.EmitterSpec{
		Stream: st, Clock: clk, TraceID: tid2, OperationID: op2, Capability: security.CapabilityExecute,
	})
	ctx := context.Background()
	em.EmitStarted(ctx, security.CapabilityExecute, "test", "run", algebraic.None[plan.PlanDigest](), "start")
	em.EmitPanicked(ctx, security.CapabilityExecute, clk.Now(), nil, "boom")
	opstream.CloseStream(st)

	evs := drainOpStream(ctx, st)
	if len(evs) != 2 {
		t.Fatalf("events len = %d, want 2", len(evs))
	}
	if !evs[0].Meta().TraceID().Equal(tid1) {
		t.Fatalf("emitter must align TraceID to stream binding: got %s want %s", evs[0].Meta().TraceID(), tid1)
	}
	comp, ok := evs[1].(*events.OperationCompletedEvent)
	if !ok || comp.Succeeded() || comp.Code() != opstream.CodeOperationPanicked {
		t.Fatalf("panicked event = %#v, want code=%q", evs[1], opstream.CodeOperationPanicked)
	}
}

func TestOpstream_NormalizeCompletedFields(t *testing.T) {
	okOut, err := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	if err != nil {
		t.Fatalf("NewOutcomeCompleted: %v", err)
	}
	opt, ok, code := opstream.NormalizeCompletedFields(okOut, false, "audit_post_write_failed")
	if opt.IsSome() || ok || code != "audit_post_write_failed" {
		t.Fatalf("post-write failure must strip exit-0 outcome: (%v, %v, %q)", opt, ok, code)
	}
	if got := opstream.SanitizeEventCode("bad code\n", "fallback"); got != "fallback" {
		t.Fatalf("SanitizeEventCode = %q, want fallback", got)
	}
}

func drainOpStream(ctx context.Context, st *events.OperationStream) []events.Event {
	var out []events.Event
	for {
		ev, ok, err := st.Next(ctx)
		if err != nil || !ok {
			return out
		}
		out = append(out, ev)
	}
}
