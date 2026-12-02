package tui

import (
	"context"
	"errors"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
)

// workbenchController 集中管理按需触发的资产刷新、远端指标/日志流以及受管异步控制操作子作用域，
// 分别用独立 Nursery 监督 metrics、logs 与 ops 槽位，确保重选目标或退出时旧流与在途操作 100% 取消并排空。
type workbenchController struct {
	cfg        Config
	proj       ProjectionSource
	prog       *tea.Program
	metricsSeq uint64
	logsSeq    uint64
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

// replaceStreamSlot 先取消并排空同类别旧流，再在新的受监督 Nursery 内启动新流，防止多路孤儿流堆积。
func (c *workbenchController) replaceStreamSlot(ctx context.Context, slot **conc.Nursery, fn func(context.Context) error) {
	if c.cfg.Engine == nil {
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
	if c.cfg.Engine == nil {
		return
	}
	if c.cfg.Engine.IsHalted() {
		var msg HaltedStateMsg
		if info, ok := c.cfg.Engine.HaltInfo(); ok {
			msg.Err = info.Cause()
			msg.Reason = info.Reason()
		}
		sendMsg(ctx, c.prog, msg)
	}
	q := engine.InventoryQueryRequest{}
	if sc, ok := c.cfg.Engine.(InventorySnapshotClient); ok {
		snap, err := sc.GetInventorySnapshot(ctx, q)
		if err != nil {
			c.reportInventoryErr(ctx, err)
			return
		}
		items := BuildHostItems(snap)
		merged, warn := c.appendOpenSSHVirtualHosts(ctx, items)
		sendMsg(ctx, c.prog, InventoryLoadedMsg{
			Revision: snap.Revision().String(),
			Hosts:    merged,
			Warning:  warn,
		})
		return
	}
	c.refreshInventoryFallback(ctx, q)
}

func (c *workbenchController) refreshInventoryFallback(ctx context.Context, q engine.InventoryQueryRequest) {
	hosts, rev, err := c.cfg.Engine.ListHosts(ctx, q)
	if err != nil {
		c.reportInventoryErr(ctx, err)
		return
	}
	idents, _, err := c.cfg.Engine.ListIdentities(ctx, q)
	if err != nil {
		c.reportInventoryErr(ctx, err)
		return
	}
	nodes, nodeRev, err := c.cfg.Engine.ListNodes(ctx, q)
	if err != nil {
		c.reportInventoryErr(ctx, err)
		return
	}
	if nodeRev.IsValid() {
		rev = nodeRev
	}
	items := BuildHostItemsFromEntities(hosts, idents, nodes)
	merged, warn := c.appendOpenSSHVirtualHosts(ctx, items)
	sendMsg(ctx, c.prog, InventoryLoadedMsg{
		Revision: rev.String(),
		Hosts:    merged,
		Warning:  warn,
	})
}

func (c *workbenchController) appendOpenSSHVirtualHosts(ctx context.Context, managed []HostItem) ([]HostItem, error) {
	vc, ok := c.cfg.Engine.(OpenSSHVirtualHostClient)
	if !ok {
		return managed, nil
	}
	vhs, err := vc.ListOpenSSHVirtualHosts(ctx)
	if err != nil {
		// ~/.ssh/config 损坏或不可读时仅发出非致命降级告警，完整保留全部托管节点可见。
		return managed, err
	}
	return MergeHostItems(managed, BuildOpenSSHVirtualHostItems(vhs, managed)), nil
}

func (c *workbenchController) reportInventoryErr(ctx context.Context, err error) {
	if errors.Is(err, engine.ErrEngineHalted) {
		sendMsg(ctx, c.prog, HaltedStateMsg{Err: err})
	}
	sendMsg(ctx, c.prog, InventoryLoadedMsg{Err: err})
}

// runMetricsStream 以有界最大连续批次（默认 MaxSamples=10000）驱动实时指标流。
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
		_, sErr := c.cfg.Engine.StreamMetrics(wCtx, engine.MetricsStreamRequest{
			RemoteCall: engine.RemoteCall{
				TargetInput: engine.TargetInput{
					TargetSpec:          target,
					CLIOptions:          c.cfg.CLIOptions,
					AllowDNSResolve:     true,
					AllowFullAdHocTier4: true,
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

// runLogsStream 启动远端日志跟随流：支持显式手动路径或 Docker 容器目标，未指定时回退 DefaultLogTarget。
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
					TargetSpec:          target,
					CLIOptions:          c.cfg.CLIOptions,
					AllowDNSResolve:     true,
					AllowFullAdHocTier4: true,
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
		_, sErr := c.cfg.Engine.StreamLogs(wCtx, req)
		return sErr
	})
}

func (c *workbenchController) openAndAttachOpStream(ctx context.Context) (*events.OperationStream, error) {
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
