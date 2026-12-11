package progressui

import (
	"context"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/events"
)

type NamedStream struct {
	Label  string
	Stream *events.OperationStream
}

func (r *Renderer) DrainStream(ctx context.Context, stream *events.OperationStream) error {
	return r.drainStreamWithNode(ctx, stream, "")
}

func (r *Renderer) drainStreamWithNode(ctx context.Context, stream *events.OperationStream, nodeLabel string) error {
	if stream == nil {
		return nil
	}
	for {
		ev, ok, err := stream.Next(ctx)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		r.handleEventWithNode(ev, nodeLabel)
	}
}

func (r *Renderer) AttachStream(ctx context.Context, stream *events.OperationStream) error {
	defer r.Finish()
	return r.DrainStream(ctx, stream)
}

//xops:syncclosure
func (r *Renderer) RunWithStream(ctx context.Context, stream *events.OperationStream, fn func(context.Context) error) error {
	if stream == nil {
		return r.RunWithStreams(ctx, nil, fn)
	}
	return r.RunWithStreams(ctx, []*events.OperationStream{stream}, fn)
}

//xops:syncclosure
func (r *Renderer) RunWithStreams(ctx context.Context, streams []*events.OperationStream, fn func(context.Context) error) error {
	named := make([]NamedStream, 0, len(streams))
	for _, s := range streams {
		if s != nil {
			named = append(named, NamedStream{Stream: s})
		}
	}
	return r.RunWithNamedStreams(ctx, named, fn)
}

//xops:syncclosure
func (r *Renderer) RunWithNamedStreams(ctx context.Context, streams []NamedStream, fn func(context.Context) error) error {
	defer r.Finish()
	if !r.Active() || len(streams) == 0 {
		return fn(ctx)
	}
	rawStreams := make([]*events.OperationStream, 0, len(streams))
	for _, ns := range streams {
		if ns.Stream != nil {
			rawStreams = append(rawStreams, ns.Stream)
		}
	}
	if len(rawStreams) == 0 {
		return fn(ctx)
	}
	var fnErr error
	drainCtx := context.WithoutCancel(ctx)
	waitErr := conc.RunWait(drainCtx, func(_ context.Context, n *conc.Nursery) error {
		for _, ns := range streams {
			if ns.Stream == nil {
				continue
			}
			st, lbl := ns.Stream, ns.Label
			if err := n.Go(func(c context.Context) error {
				_ = r.drainStreamWithNode(c, st, lbl)
				return nil
			}); err != nil {
				return err
			}
		}
		defer closeStreams(rawStreams)
		fnErr = fn(ctx)
		return nil
	})
	if fnErr != nil {
		return fnErr
	}
	return waitErr
}

func closeStreams(streams []*events.OperationStream) {
	for _, s := range streams {
		if s != nil {
			s.Close()
		}
	}
}
