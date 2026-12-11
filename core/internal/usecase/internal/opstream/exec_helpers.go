package opstream

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/ports"
)

func ApplyOptionalTimeout(ctx context.Context, durOpt algebraic.Option[algebraic.Duration]) (context.Context, context.CancelFunc) {
	if d, ok := durOpt.Get(); ok && d.IsPositive() {
		return context.WithTimeout(ctx, d.Std())
	}
	return ctx, func() {}
}

func FilterSendEnv(targetHop plan.HopSpec, env ports.EnvPort) map[string]string {
	if filter := targetHop.Transport().SendEnv(); !filter.IsUnset() && env != nil {
		return filter.Filter(env.Environ())
	}
	return nil
}

func NotStartedOutcome(phase execution.StartPhase, code string, err error) execution.ExecutionOutcome {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	out, _ := execution.NewOutcomeNotStarted(phase, code, msg)
	return out
}

func ClassifyPostStartOutcome(ctx context.Context, out execution.ExecutionOutcome, waitErr error) execution.ExecutionOutcome {
	if out != nil && out.IsValid() {
		return out
	}
	phase, code, msg := execution.ExecPhaseTransportLost, "transport_lost", "remote session ended without terminal outcome"
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(waitErr, context.DeadlineExceeded) {
		phase, code = execution.ExecPhaseTimedOut, "timed_out"
	} else if ctx.Err() != nil || errors.Is(waitErr, context.Canceled) {
		phase, code = execution.ExecPhaseCanceled, "canceled"
	}
	if waitErr != nil {
		msg = waitErr.Error()
	}
	unk, _ := execution.NewOutcomeUnknown(phase, code, msg)
	return unk
}

func EmitDiagnostic(ctx context.Context, sink ports.DiagnosticSink, level uint8, scope, hostLabel, msg string) {
	if sink == nil || ctx == nil || msg == "" {
		return
	}
	var traceOpt algebraic.Option[security.TraceID]
	if tid, ok := trace.TraceIDFromContext(ctx); ok && tid.IsValid() {
		traceOpt = algebraic.Some(tid)
	}
	ports.EmitDiagnostic(ctx, sink, level, scope, traceOpt, hostLabel, msg)
}
