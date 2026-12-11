// Package trace 提供只读请求追踪标识（TraceID、OpID）与连接租约防重入上下文标记。
package trace

import (
	"context"
	"errors"
	"io"

	"github.com/wentf9/xops-cli/core/domain/security"
)

const (
	randomIDBytes = 16
	maxTokenLen   = 128
)

var ErrInvalidLeaseScope = errors.New("trace: invalid LeaseScope")

var ErrNilContext = errors.New("trace: context must not be nil")

var ErrReentrantLease = errors.New("trace: active lease scope already present in context; reentrant lease acquisition is forbidden")

type traceCtxKey struct{}

type traceRecord struct {
	traceID TraceID
	opID    OpID
}

type TraceID = security.TraceID

type OpID = security.OperationID

func TraceIDFromBytes(raw [16]byte) TraceID { return security.TraceIDFromBytes(raw) }

func NewTraceIDFrom(entropy io.Reader) (TraceID, error) { return security.NewTraceIDFrom(entropy) }

func ParseTraceID(raw string) (TraceID, error) { return security.ParseTraceID(raw) }

func OpIDFromBytes(raw [16]byte) OpID { return security.OperationIDFromBytes(raw) }

func NewOpIDFrom(entropy io.Reader) (OpID, error) { return security.NewOperationIDFrom(entropy) }

func ParseOpID(raw string) (OpID, error) { return security.ParseOperationID(raw) }

func WithTrace(ctx context.Context, traceID TraceID, opID OpID) (context.Context, error) {
	if ctx == nil {
		return nil, ErrNilContext
	}
	effectiveTraceID := traceID
	if !effectiveTraceID.IsValid() {
		if parentTID, ok := TraceIDFromContext(ctx); ok {
			effectiveTraceID = parentTID
		}
	}
	if !effectiveTraceID.IsValid() && !opID.IsValid() {
		return nil, security.ErrInvalidTraceID
	}
	return context.WithValue(ctx, traceCtxKey{}, traceRecord{
		traceID: effectiveTraceID,
		opID:    opID,
	}), nil
}

func TraceFromContext(ctx context.Context) (tid TraceID, oid OpID, ok bool) {
	if ctx == nil {
		return tid, oid, false
	}
	rec, found := ctx.Value(traceCtxKey{}).(traceRecord)
	if !found || (!rec.traceID.IsValid() && !rec.opID.IsValid()) {
		return tid, oid, false
	}
	return rec.traceID, rec.opID, true
}

func TraceIDFromContext(ctx context.Context) (tid TraceID, ok bool) {
	got, _, found := TraceFromContext(ctx)
	if !found || !got.IsValid() {
		return tid, false
	}
	return got, true
}

func OpIDFromContext(ctx context.Context) (oid OpID, ok bool) {
	_, got, found := TraceFromContext(ctx)
	if !found || !got.IsValid() {
		return oid, false
	}
	return got, true
}

func isValidToken(raw string) bool {
	if len(raw) == 0 || len(raw) > maxTokenLen {
		return false
	}
	for i := range len(raw) {
		if raw[i] < 0x21 || raw[i] > 0x7E {
			return false
		}
	}
	return true
}
