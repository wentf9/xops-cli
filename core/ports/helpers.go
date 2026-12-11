package ports

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const (
	MCPDefaultMaxMessageBytes    int64 = 4 << 20
	MCPMaxMessageBytes           int64 = 32 << 20
	MCPDefaultHTTPChunkSize      int64 = 1 << 20
	MCPMinHTTPChunkSize          int64 = 4 << 10
	MCPMaxHTTPChunkSize          int64 = int64(fsm.MaxTransferChunkBytes)
	MCPDefaultMaxHTTPSessions    int   = 64
	MCPDefaultMaxAuthConcurrency int   = 64
	MCPMaxAuthConcurrency        int   = 4096
	MCPDefaultMaxStdioRequests   int   = 32
	MCPMaxStdioRequests          int   = 256
)

func ParseOptionalRevision(raw string) (algebraic.Option[Revision], error) {
	if strings.TrimSpace(raw) == "" {
		return algebraic.None[Revision](), nil
	}
	rev, err := ParseRevision(raw)
	if err != nil {
		return algebraic.None[Revision](), err
	}
	return algebraic.Some(rev), nil
}

func EmitDiagnostic(
	ctx context.Context,
	sink DiagnosticSink,
	level uint8,
	scope string,
	traceOpt algebraic.Option[security.TraceID],
	hostLabel, msg string,
) {
	if sink == nil || ctx == nil || msg == "" {
		return
	}
	rec, err := NewDiagnosticRecord(DiagnosticRecordSpec{
		Level: level, Scope: scope, TraceID: traceOpt, HostLabel: hostLabel, Message: msg,
	})
	if err == nil {
		sink.Emit(ctx, rec)
	}
}
