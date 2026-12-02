package tui

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (m *Model) applyInventoryLoaded(msg InventoryLoadedMsg) {
	if msg.Err != nil {
		m.lastErr = i18n.Wrap(msg.Err, i18n.KeyTUIInventoryErr)
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusInventoryFailed)
		return
	}
	m.inventoryRev = msg.Revision
	m.hosts = slices.Clone(msg.Hosts)
	m.pruneSelectedNodes()
	m.lastErr = msg.Warning
	if !m.initialTargetApplied && m.initialTarget != "" {
		if filtered := m.filteredHosts(); len(filtered) > 0 {
			if idx := findInitialHostIndex(filtered, m.initialTarget); idx >= 0 {
				m.selectedHost = idx
				m.initialTargetApplied = true
			}
		}
	}
	m.clampHostSelection()
	m.statusMsg = i18n.NewMessage(
		i18n.KeyTUIStatusInventoryLoaded,
		i18n.Int("count", len(m.hosts)),
		i18n.BoundStr("rev", tuiview.PickStr(m.inventoryRev, "-")),
	)
}

func findInitialHostIndex(hosts []HostItem, target string) int {
	matchers := []func(HostItem) bool{
		func(h HostItem) bool { return h.NodeID == target },
		func(h HostItem) bool { return slices.Contains(h.Aliases, target) },
		func(h HostItem) bool { return h.HostID == target },
		func(h HostItem) bool { return slices.Contains(h.HostAliases, target) },
		func(h HostItem) bool { return h.Endpoint == target || h.TargetSpec == target },
		func(h HostItem) bool { return endpointHostMatches(h.Endpoint, target) },
	}
	for _, match := range matchers {
		if idx := slices.IndexFunc(hosts, match); idx >= 0 {
			return idx
		}
	}
	return -1
}

// endpointHostMatches 将裸 IP/主机名（或方括号无端口 IPv6）与 `host:port` 端点的主机部分比对。
func endpointHostMatches(endpoint, target string) bool {
	if endpoint == "" || target == "" {
		return false
	}
	host, ok := splitEndpointHost(endpoint)
	if !ok {
		return false
	}
	bare := strings.TrimSpace(target)
	if strings.HasPrefix(bare, "[") && strings.HasSuffix(bare, "]") {
		bare = bare[1 : len(bare)-1]
	}
	return bare != "" && strings.EqualFold(host, bare)
}

func splitEndpointHost(endpoint string) (string, bool) {
	if strings.HasPrefix(endpoint, "[") {
		closeIdx := strings.IndexByte(endpoint, ']')
		if closeIdx <= 1 || closeIdx+2 >= len(endpoint) || endpoint[closeIdx+1] != ':' {
			return "", false
		}
		return endpoint[1:closeIdx], true
	}
	colon := strings.LastIndexByte(endpoint, ':')
	if colon <= 0 || colon+1 >= len(endpoint) || strings.IndexByte(endpoint[:colon], ':') >= 0 {
		return "", false
	}
	return endpoint[:colon], true
}

func (m *Model) applyProjectionSnapshot(snap engine.ProjectionSnapshot) {
	m.applyProjectionView(ProjectionViewFromSnapshot(snap))
}

// applyProjectionView 原子替换最新 Projection 快照视图并与直连流状态无损合并。
func (m *Model) applyProjectionView(view ProjectionView) {
	if !view.Valid || view.Version < m.projVersion {
		return
	}
	m.projVersion = view.Version
	m.projSnap = tuiview.NormalizeProjectionView(view, m.logLimit())
	m.activeStreams = view.ActiveStreams
	m.gateHalted = m.gateHalted || view.GateHalted
	m.hasUnknownOut = m.hasUnknownOut || view.HasUnknownOutcome
	m.totalEvents = m.projSnap.TotalEvents + m.directEvents
	m.droppedEvents = max(m.droppedEvents, m.projSnap.DroppedEvents+m.directDropped)
	m.rebuildMergedViews()
}

func (m *Model) applyProjectedEvent(msg EventProjectedMsg) {
	m.directEvents++
	m.directDropped += msg.Dropped
	m.totalEvents = m.projSnap.TotalEvents + m.directEvents
	m.droppedEvents = max(m.droppedEvents, m.projSnap.DroppedEvents+m.directDropped)
	m.gateHalted = m.gateHalted || msg.GateHalted
	m.hasUnknownOut = m.hasUnknownOut || msg.UnknownOut
	if msg.Operation != nil {
		tuiview.UpsertDirectOp(&m.directOpsByID, &m.directOpOrder, *msg.Operation, defaultMaxOperations)
	}
	if msg.Metric != nil {
		tuiview.UpsertDirectMetric(&m.directMetricByID, *msg.Metric, defaultMaxMetrics)
	}
	if msg.Log != nil {
		m.directLogs = tuiview.AppendNormalizedLogEntry(m.directLogs, *msg.Log, m.logLimit())
	}
	if msg.Diagnostic != nil {
		m.directDiags = tuiview.AppendBoundedSlice(m.directDiags, *msg.Diagnostic, defaultMaxSystemItems)
	}
	if msg.Pool != nil {
		m.directPool = tuiview.AppendBoundedSlice(m.directPool, *msg.Pool, defaultMaxSystemItems)
	}
	m.rebuildMergedViews()
}

func (m *Model) rebuildMergedViews() {
	m.operations = tuiview.MergeOperationSlices(m.projSnap.Operations, m.directOpOrder, m.directOpsByID)
	m.metrics = tuiview.MergeMetricSlices(m.projSnap.Metrics, m.directMetricByID)
	m.logs = tuiview.MergeBoundedSlices(m.projSnap.Logs, m.directLogs, m.logLimit())
	m.diagnostics = tuiview.MergeBoundedSlices(m.projSnap.Diagnostics, m.directDiags, defaultMaxSystemItems)
	m.poolEvents = tuiview.MergeBoundedSlices(m.projSnap.PoolEvents, m.directPool, defaultMaxSystemItems)
}

func (m *Model) appendLogChunk(msg LogChunkMsg) {
	streamKind := msg.Stream
	if !streamKind.IsValid() {
		streamKind = events.OutputStreamStdout
	}
	entry := engine.LogEntry{
		NodeID:     msg.Target,
		Stream:     streamKind,
		Data:       msg.Text,
		Truncated:  msg.Truncated,
		OccurredAt: msg.OccurredAt,
	}
	m.directLogs = tuiview.AppendNormalizedLogEntry(m.directLogs, entry, m.logLimit())
	m.rebuildMergedViews()
}

func (m Model) logLimit() int {
	if m.maxLogs <= 0 {
		return defaultMaxLogLines
	}
	return m.maxLogs
}

func (m *Model) applyStreamState(msg StreamStateMsg) {
	if !msg.Kind.IsValid() {
		return
	}
	switch msg.Kind {
	case StreamKindMetrics:
		if !applyStreamSlotState(&m.metricsSeq, &m.metricsActive, &m.metricsTarget, msg) {
			return
		}
	case StreamKindLogs:
		if !applyStreamSlotState(&m.logsSeq, &m.logsActive, &m.logsTarget, msg) {
			return
		}
	default:
		return
	}
	kindParam := i18n.Msg("kind", i18n.NewMessage(msg.Kind.LabelKey()))
	if msg.Err != nil {
		m.lastErr = i18n.Wrap(msg.Err, i18n.KeyTUIStreamErr, kindParam, i18n.BoundStr("target", msg.Target))
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusStreamErr, kindParam)
		return
	}
	if msg.Active {
		m.lastErr = nil
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusStreamActive, kindParam, i18n.BoundStr("target", msg.Target))
		return
	}
	m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusStreamIdle, kindParam)
}

func applyStreamSlotState(curSeq *uint64, active *bool, target *string, msg StreamStateMsg) bool {
	if msg.Seq > 0 && msg.Seq < *curSeq {
		return false
	}
	if msg.Seq > *curSeq {
		*curSeq = msg.Seq
	}
	*active = msg.Active
	if msg.Target != "" {
		*target = msg.Target
	}
	return true
}

func (m *Model) applyTakeoverResult(msg TakeoverResultMsg) {
	m.pendingTakeover = algebraic.None[TakeoverRequest]()
	if msg.Err != nil {
		m.lastErr = i18n.Wrap(msg.Err, i18n.KeyTUITakeoverErr, i18n.BoundStr("target", msg.Target))
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusTakeoverErr)
		return
	}
	m.lastErr = nil
	m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusTakeoverDone, i18n.BoundStr("target", msg.Target))
}

func (m Model) filteredHosts() []HostItem {
	return tuiform.FilterHosts(m.hosts, m.filterQuery)
}

func (m Model) filteredLogs() []engine.LogEntry {
	return tuiform.FilterLogs(m.logs, m.filterQuery)
}

func (m Model) displayedLogs() []engine.LogEntry {
	if !m.logFilterOnly {
		return m.logs
	}
	return m.filteredLogs()
}

func (m *Model) pruneSelectedNodes() {
	if len(m.selectedNodes) == 0 {
		return
	}
	present := make(map[string]bool, len(m.hosts))
	for _, h := range m.hosts {
		if h.CanMutate() {
			present[h.NodeID] = true
		}
	}
	for id := range m.selectedNodes {
		if !present[id] {
			delete(m.selectedNodes, id)
		}
	}
}
