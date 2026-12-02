package invresolve

import (
	"context"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	// DefaultDNSResolveBudget 与 MaxCNAMEHops 复用于 core/internal/usecase/resolver 单源常量。
	DefaultDNSResolveBudget = resolver.DefaultDNSResolveBudget
	MaxCNAMEHops            = resolver.MaxCNAMEHops
)

// DNSBudget 复用统一解析层 core/internal/usecase/resolver.DNSBudget。
type DNSBudget = resolver.DNSBudget

// NewDNSBudget 构造共享 DNS 预算器。
func NewDNSBudget(clk ports.Clock, budget time.Duration) *DNSBudget {
	return resolver.NewDNSBudget(clk, budget)
}

// EmitDiag 在无锁路径向可选 ports.DiagnosticSink 发射单条脱敏规范英文诊断记录（ADR-019 C3）；
// sink 为 nil 时零开销直接返回，绝不传递任何明文凭据。
func EmitDiag(ctx context.Context, sink ports.DiagnosticSink, level uint8, scope, hostLabel, msg string) {
	if sink == nil || msg == "" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	traceOpt := algebraic.None[security.TraceID]()
	if tid, ok := trace.TraceIDFromContext(ctx); ok {
		traceOpt = algebraic.Some(tid)
	}
	rec, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{
		Level:     level,
		Scope:     scope,
		TraceID:   traceOpt,
		HostLabel: hostLabel,
		Message:   msg,
	})
	if err != nil {
		return
	}
	sink.Emit(ctx, rec)
}
