package invresolve

import (
	"context"
	"time"

	"github.com/wentf9/xops-cli/core/internal/usecase/internal/opstream"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	DefaultDNSResolveBudget = resolver.DefaultDNSResolveBudget
)

type DNSBudget = resolver.DNSBudget

func NewDNSBudget(clk ports.Clock, budget time.Duration) *DNSBudget {
	return resolver.NewDNSBudget(clk, budget)
}

func EmitDiag(ctx context.Context, sink ports.DiagnosticSink, level uint8, scope, hostLabel, msg string) {
	if ctx == nil {
		ctx = context.Background()
	}
	opstream.EmitDiagnostic(ctx, sink, level, scope, hostLabel, msg)
}
