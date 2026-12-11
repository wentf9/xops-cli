package clikit

import (
	"context"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
)

const defaultOpTraceStreamBuffer = 64

type OperationTrace struct {
	OperationID security.OperationID
	TraceID     security.TraceID
}

func (t OperationTrace) IsValid() bool {
	return t.OperationID.IsValid() && t.TraceID.IsValid()
}

//xops:syncclosure
func RunWithOperationStream(
	ctx context.Context,
	streams OperationStreamClient,
	enable bool,
	fn func(ctx context.Context, stream *events.OperationStream) error,
) (OperationTrace, error) {
	if !enable || streams == nil {
		return OperationTrace{}, fn(ctx, nil)
	}
	stream, err := streams.NewOperationStream(ctx, defaultOpTraceStreamBuffer)
	if err != nil || stream == nil {
		return OperationTrace{}, fn(ctx, nil)
	}
	var callErr error
	waitErr := conc.RunWait(ctx, func(waitCtx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(drainCtx context.Context) error {
			return drainOperationStream(drainCtx, stream)
		}); gErr != nil {
			stream.Close()
			return gErr
		}
		defer stream.Close()
		callErr = fn(waitCtx, stream)
		return nil
	})
	if callErr == nil && waitErr != nil {
		callErr = waitErr
	}
	if stream.Stats().Published == 0 {
		return OperationTrace{}, callErr
	}
	return OperationTrace{
		OperationID: stream.OperationID(),
		TraceID:     stream.TraceID(),
	}, callErr
}

func drainOperationStream(ctx context.Context, stream *events.OperationStream) error {
	for {
		_, hasNext, nextErr := stream.Next(ctx)
		if !hasNext || nextErr != nil {
			return nil
		}
	}
}
