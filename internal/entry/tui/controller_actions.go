package tui

import (
	"context"
	"errors"
	"sync/atomic"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
)

type profileListClient interface {
	ListProfiles(ctx context.Context, req engine.InventoryQueryRequest) ([]inventory.Profile, engine.Revision, error)
}

type workbenchController struct {
	cfg        Config
	proj       ProjectionSource
	prog       *tea.Program
	metricsSeq uint64
	logsSeq    uint64
	invLoadSeq atomic.Uint64
}

type streamSlots struct {
	metrics *conc.Nursery
	logs    *conc.Nursery
	ops     *conc.Nursery
}

func (s *streamSlots) stopAll() {
	stopNurserySlot(&s.metrics)
	stopNurserySlot(&s.logs)
	stopNurserySlot(&s.ops)
}

func stopNurserySlot(slot **conc.Nursery) {
	if *slot != nil {
		_ = (*slot).Close()
		*slot = nil
	}
}

func (c *workbenchController) run(ctx context.Context, actionCh <-chan actionRequest) error {
	var slots streamSlots
	defer func() {
		slots.stopAll()
		drainActionPassphrases(actionCh)
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		case req := <-actionCh:
			c.handleAction(ctx, req, &slots)
		}
	}
}

func (c *workbenchController) handleAction(ctx context.Context, req actionRequest, slots *streamSlots) {
	switch req.kind {
	case actionRefreshInventory:
		c.refreshInventory(ctx)
	case actionStopStreams:
		stopNurserySlot(&slots.metrics)
		stopNurserySlot(&slots.logs)
		c.metricsSeq++
		c.logsSeq++
		sendMsg(ctx, c.prog, StreamStateMsg{Kind: StreamKindMetrics, Active: false, Seq: c.metricsSeq})
		sendMsg(ctx, c.prog, StreamStateMsg{Kind: StreamKindLogs, Active: false, Seq: c.logsSeq})
	case actionStartMetrics:
		c.metricsSeq++
		seq := c.metricsSeq
		c.replaceStreamSlot(ctx, &slots.metrics, func(wCtx context.Context) error {
			return c.runMetricsStream(wCtx, req.target, req.sortBy, seq)
		})
	case actionStartLogs:
		c.logsSeq++
		seq := c.logsSeq
		c.replaceStreamSlot(ctx, &slots.logs, func(wCtx context.Context) error {
			return c.runLogsStream(wCtx, req.target, req.logTarget, seq)
		})
	default:
		c.handleManagedOpAction(ctx, req, slots)
	}
}

func (c *workbenchController) replaceStreamSlot(ctx context.Context, slot **conc.Nursery, fn func(context.Context) error) {
	if c.cfg.Observability == nil {
		return
	}
	stopNurserySlot(slot)
	n, err := conc.NewNursery(ctx)
	if err != nil {
		return
	}
	if err := n.Go(fn); err != nil {
		_ = n.Close()
		return
	}
	*slot = n
}

func (c *workbenchController) refreshInventory(ctx context.Context) {
	if c.cfg.Inventory == nil && c.cfg.InventorySnap == nil && c.cfg.Engine == nil {
		return
	}
	sendMsg(ctx, c.prog, c.loadInventoryMsg(ctx))
}

func (c *workbenchController) loadInventoryMsg(ctx context.Context) InventoryLoadedMsg {
	if c.cfg.Inventory == nil && c.cfg.InventorySnap == nil && c.cfg.Engine == nil {
		return InventoryLoadedMsg{}
	}
	loadSeq := c.invLoadSeq.Add(1)
	if c.cfg.Engine != nil && c.cfg.Engine.IsHalted() {
		var msg HaltedStateMsg
		if info, ok := c.cfg.Engine.HaltInfo(); ok {
			msg.Err = info.Cause()
			msg.Reason = info.Reason()
		}
		sendMsg(ctx, c.prog, msg)
	}
	q := engine.InventoryQueryRequest{}
	if c.cfg.InventorySnap != nil {
		snap, err := c.cfg.InventorySnap.GetInventorySnapshot(ctx, q)
		if err != nil {
			return c.buildInventoryErrMsg(ctx, loadSeq, err)
		}
		defIdent := ""
		if id, hasDef := snap.Graph().DefaultIdentity().Get(); hasDef {
			defIdent = id.String()
		}
		return InventoryLoadedMsg{
			Revision:        snap.Revision().String(),
			DefaultIdentity: defIdent,
			Hosts:           BuildHostItems(snap),
			Profiles:        BuildProfileItems(snap),
			Options:         tuiform.BuildInventoryOptions(snap),
			LoadSeq:         loadSeq,
		}
	}
	if c.cfg.Inventory == nil {
		return InventoryLoadedMsg{LoadSeq: loadSeq}
	}
	return c.loadInventoryFallbackMsg(ctx, loadSeq, q)
}

func (c *workbenchController) loadInventoryFallbackMsg(ctx context.Context, loadSeq uint64, q engine.InventoryQueryRequest) InventoryLoadedMsg {
	hosts, rev, err := c.cfg.Inventory.ListHosts(ctx, q)
	if err != nil {
		return c.buildInventoryErrMsg(ctx, loadSeq, err)
	}
	idents, _, err := c.cfg.Inventory.ListIdentities(ctx, q)
	if err != nil {
		return c.buildInventoryErrMsg(ctx, loadSeq, err)
	}
	nodes, nodeRev, err := c.cfg.Inventory.ListNodes(ctx, q)
	if err != nil {
		return c.buildInventoryErrMsg(ctx, loadSeq, err)
	}
	var profiles []inventory.Profile
	if pl, ok := c.cfg.Inventory.(profileListClient); ok {
		var pErr error
		profiles, _, pErr = pl.ListProfiles(ctx, q)
		if pErr != nil {
			return c.buildInventoryErrMsg(ctx, loadSeq, pErr)
		}
	}
	if nodeRev.IsValid() {
		rev = nodeRev
	}
	return InventoryLoadedMsg{
		Revision: rev.String(),
		Hosts:    BuildHostItemsFromEntities(hosts, idents, nodes),
		Profiles: BuildProfileItemsFromEntities(idents, profiles),
		Options:  tuiform.BuildInventoryOptionsFromEntities(hosts, idents, profiles, nodes),
		LoadSeq:  loadSeq,
	}
}

func (c *workbenchController) buildInventoryErrMsg(ctx context.Context, loadSeq uint64, err error) InventoryLoadedMsg {
	if errors.Is(err, engine.ErrEngineHalted) {
		sendMsg(ctx, c.prog, HaltedStateMsg{Err: err})
	}
	return InventoryLoadedMsg{LoadSeq: loadSeq, Err: err}
}

func (c *workbenchController) runMetricsStream(ctx context.Context, target string, sortBy engine.ProcessSortBy, seq uint64) error {
	sendMsg(ctx, c.prog, StreamStateMsg{Kind: StreamKindMetrics, Target: target, Active: true, Seq: seq})
	topN := c.cfg.MetricsTopProcesses
	if topN <= 0 {
		topN = defaultTopProcesses
	}
	batchSamples := c.cfg.MetricsMaxSamples
	if batchSamples <= 0 {
		batchSamples = metricsBatchMaxSamples
	}
	var finalErr error
	for ctx.Err() == nil {
		frames, bErr := c.runMetricsBatch(ctx, target, sortBy, topN, batchSamples)
		if bErr != nil {
			finalErr = bErr
			break
		}
		if frames == 0 {
			break
		}
	}
	if errors.Is(finalErr, context.Canceled) {
		finalErr = nil
	}
	sendMsg(ctx, c.prog, StreamStateMsg{Kind: StreamKindMetrics, Target: target, Active: false, Seq: seq, Err: finalErr})
	return nil
}

func (c *workbenchController) runMetricsBatch(
	ctx context.Context,
	target string,
	sortBy engine.ProcessSortBy,
	topN, maxSamples int,
) (int, error) {
	stream, err := c.openAndAttachOpStream(ctx)
	if err != nil {
		return 0, err
	}
	var frames int
	runErr := conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		defer closeStreamIfNonNil(stream)
		if stream != nil && c.proj == nil {
			if gErr := n.Go(func(pCtx context.Context) error { return watchOperationStream(pCtx, stream, c.prog) }); gErr != nil {
				return gErr
			}
		}
		_, sErr := c.cfg.Observability.StreamMetrics(wCtx, engine.MetricsStreamRequest{
			RemoteCall: engine.RemoteCall{
				TargetInput: engine.TargetInput{
					TargetSpec:      target,
					CLIOptions:      c.cfg.CLIOptions,
					AllowDNSResolve: true,
					AllowAdHocRules: true,
				},
				CallOptions: engine.CallOptions{OperationStream: stream},
			},
			Interval:     c.cfg.MetricsInterval,
			MaxSamples:   maxSamples,
			TopProcesses: topN,
			SortBy:       algebraic.Some(sortBy),
			OnFrame: func(frame engine.HostMetricsFrame) {
				frames++
				sendMsg(wCtx, c.prog, MetricsFrameMsg{Target: target, Frame: frame})
			},
		})
		return sErr
	})
	return frames, runErr
}

func (c *workbenchController) runLogsStream(
	ctx context.Context,
	target string,
	explicitTarget algebraic.Option[engine.LogTarget],
	seq uint64,
) error {
	sendMsg(ctx, c.prog, StreamStateMsg{Kind: StreamKindLogs, Target: target, Active: true, Seq: seq})
	logTarget, ok := explicitTarget.Get()
	if !ok {
		var err error
		logTarget, err = resolveDefaultLogTarget(c.cfg)
		if err != nil {
			sendMsg(ctx, c.prog, StreamStateMsg{Kind: StreamKindLogs, Target: target, Active: false, Seq: seq, Err: err})
			return nil
		}
	}
	stream, err := c.openAndAttachOpStream(ctx)
	if err != nil {
		sendMsg(ctx, c.prog, StreamStateMsg{Kind: StreamKindLogs, Target: target, Active: false, Seq: seq, Err: err})
		return nil
	}
	tailLines := c.cfg.LogTailLines
	if tailLines <= 0 {
		tailLines = defaultLogTailLines
	}
	runErr := c.execLogStreamInNursery(ctx, stream, target, logTarget, tailLines)
	if errors.Is(runErr, context.Canceled) {
		runErr = nil
	}
	sendMsg(ctx, c.prog, StreamStateMsg{Kind: StreamKindLogs, Target: target, Active: false, Seq: seq, Err: runErr})
	return nil
}

func (c *workbenchController) execLogStreamInNursery(
	ctx context.Context,
	stream *events.OperationStream,
	target string,
	logTarget engine.LogTarget,
	tailLines int,
) error {
	return conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		defer closeStreamIfNonNil(stream)
		req := engine.LogStreamRequest{
			RemoteCall: engine.RemoteCall{
				TargetInput: engine.TargetInput{
					TargetSpec:      target,
					CLIOptions:      c.cfg.CLIOptions,
					AllowDNSResolve: true,
					AllowAdHocRules: true,
				},
				CallOptions: engine.CallOptions{OperationStream: stream},
			},
			Target:    logTarget,
			TailLines: tailLines,
			Follow:    true,
		}
		if stream == nil {
			writer := &lineBufferedLogWriter{ctx: wCtx, prog: c.prog, target: target}
			defer writer.flush()
			req.Output = writer
		} else if c.proj == nil {
			if gErr := n.Go(func(pCtx context.Context) error { return watchOperationStream(pCtx, stream, c.prog) }); gErr != nil {
				return gErr
			}
		}
		_, sErr := c.cfg.Observability.StreamLogs(wCtx, req)
		return sErr
	})
}

func (c *workbenchController) openAndAttachOpStream(ctx context.Context) (*events.OperationStream, error) {
	if c.cfg.Engine == nil {
		return nil, nil
	}
	buf := c.cfg.MaxStreamBuffer
	if buf <= 0 {
		buf = defaultStreamBuffer
	}
	stream, err := c.cfg.Engine.NewOperationStream(ctx, buf)
	if err != nil || stream == nil {
		return nil, err
	}
	if c.proj != nil {
		if aErr := c.proj.AttachOperationStream(stream); aErr != nil {
			stream.Close()
			return nil, aErr
		}
	}
	return stream, nil
}
