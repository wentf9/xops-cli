package autoplan

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/ports"
)

func PlanHasForwardX11(connPlan plan.SealedConnectionPlan) bool {
	if !connPlan.IsValid() {
		return false
	}
	for _, hop := range connPlan.Hops().Slice() {
		if hop.Transport().ForwardX11() || hop.Transport().ForwardX11Trusted() {
			return true
		}
	}
	return false
}

func RejectExplicitForwardX11(cliOpts option.OptionLayer) error {
	if cliOpts.ForwardX11().OrElse(false) {
		return domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyUCAutoForwardX11Disallowed)
	}
	return nil
}

func ClipInheritedForwardX11Option(cliOpts option.OptionLayer) option.OptionLayer {
	return cliOpts.Compose(option.UnsetOptionLayer().WithForwardX11(false).WithForwardX11Trusted(false))
}

func EmitForwardX11ClippedDiag(ctx context.Context, sink ports.DiagnosticSink, hostLabel, scopeAction string) {
	if sink == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var tid algebraic.Option[security.TraceID]
	if id, ok := trace.TraceIDFromContext(ctx); ok && id.IsValid() {
		tid = algebraic.Some(id)
	}
	msg := "inherited ForwardX11 clipped to disabled"
	if scopeAction != "" {
		msg = "inherited ForwardX11 clipped to disabled for " + scopeAction
	}
	if rec, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{
		Level:     1,
		Scope:     "automation",
		TraceID:   tid,
		HostLabel: hostLabel,
		Message:   msg,
	}); err == nil {
		sink.Emit(ctx, rec)
	}
}
