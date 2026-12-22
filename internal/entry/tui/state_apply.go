package tui

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (m *Model) applyInventoryLoaded(msg InventoryLoadedMsg) {
	if msg.LoadSeq > 0 && msg.LoadSeq < m.hosts.loadSeq {
		return
	}
	if msg.LoadSeq > m.hosts.loadSeq {
		m.hosts.loadSeq = msg.LoadSeq
	}
	if msg.Err != nil {
		m.chrome.lastErr = i18n.Wrap(msg.Err, i18n.KeyTUIInventoryErr)
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusInventoryFailed)
		return
	}
	if msg.LoadSeq > 0 {
		m.hosts.rev = tuiform.SelectNextInventoryRev(m.hosts.rev, msg.Revision, false)
	} else {
		m.hosts.rev = msg.Revision
	}
	m.hosts.defaultIdentity = msg.DefaultIdentity
	m.hosts.items = slices.Clone(msg.Hosts)
	m.hosts.profiles = slices.Clone(msg.Profiles)
	m.hosts.options = tuiform.MergeInventoryOptions(msg.Options, msg.Profiles, msg.Hosts)
	m.pruneSelectedNodes()
	m.chrome.lastErr = nil
	if !m.hosts.initialTargetApplied && m.hosts.initialTarget != "" {
		if filtered := m.filteredHosts(); len(filtered) > 0 {
			if idx := tuiform.FindInitialHostIndex(filtered, m.hosts.initialTarget); idx >= 0 {
				m.hosts.selected = idx
				m.hosts.initialTargetApplied = true
			}
		}
	}
	m.clampHostSelection()
	m.chrome.statusMsg = i18n.NewMessage(
		i18n.KeyTUIStatusInventoryLoaded,
		i18n.Int("count", len(m.hosts.items)),
	)
}

func (m *Model) applyProjectionSnapshot(snap engine.ProjectionSnapshot) {
	m.applyProjectionView(ProjectionViewFromSnapshot(snap))
}

func (m *Model) applyProjectionView(view ProjectionView) {
	if !view.Valid || view.Version < m.telemetry.projVersion {
		return
	}
	m.telemetry.projVersion = view.Version
	m.telemetry.projSnap = tuiview.NormalizeProjectionView(view, m.logLimit())
	m.telemetry.activeStreams = view.ActiveStreams
	m.safety.gateHalted = m.safety.gateHalted || view.GateHalted
	m.safety.hasUnknownOut = m.safety.hasUnknownOut || view.HasUnknownOutcome
	m.telemetry.totalEvents = m.telemetry.projSnap.TotalEvents + m.telemetry.directEvents
	m.telemetry.droppedEvents = max(m.telemetry.droppedEvents, m.telemetry.projSnap.DroppedEvents+m.telemetry.directDropped)
	m.rebuildMergedViews()
}

func (m *Model) applyProjectedEvent(msg EventProjectedMsg) {
	m.telemetry.directEvents++
	m.telemetry.directDropped += msg.Dropped
	m.telemetry.totalEvents = m.telemetry.projSnap.TotalEvents + m.telemetry.directEvents
	m.telemetry.droppedEvents = max(m.telemetry.droppedEvents, m.telemetry.projSnap.DroppedEvents+m.telemetry.directDropped)
	m.safety.gateHalted = m.safety.gateHalted || msg.GateHalted
	m.safety.hasUnknownOut = m.safety.hasUnknownOut || msg.UnknownOut
	if msg.Operation != nil {
		tuiview.UpsertDirectOp(&m.telemetry.directOpsByID, &m.telemetry.directOpOrder, *msg.Operation, defaultMaxOperations)
	}
	if msg.Metric != nil {
		tuiview.UpsertDirectMetric(&m.telemetry.directMetricByID, *msg.Metric, defaultMaxMetrics)
	}
	if msg.Log != nil {
		m.telemetry.directLogs = tuiview.AppendNormalizedLogEntry(m.telemetry.directLogs, *msg.Log, m.logLimit())
	}
	if msg.Diagnostic != nil {
		m.telemetry.directDiags = tuiview.AppendBoundedSlice(m.telemetry.directDiags, *msg.Diagnostic, defaultMaxSystemItems)
	}
	if msg.Pool != nil {
		m.telemetry.directPool = tuiview.AppendBoundedSlice(m.telemetry.directPool, *msg.Pool, defaultMaxSystemItems)
	}
	m.rebuildMergedViews()
}

func (m *Model) rebuildMergedViews() {
	m.telemetry.operations = tuiview.MergeOperationSlices(m.telemetry.projSnap.Operations, m.telemetry.directOpOrder, m.telemetry.directOpsByID)
	m.telemetry.metrics = tuiview.MergeMetricSlices(m.telemetry.projSnap.Metrics, m.telemetry.directMetricByID)
	m.telemetry.logs = tuiview.MergeBoundedSlices(m.telemetry.projSnap.Logs, m.telemetry.directLogs, m.logLimit())
	m.telemetry.diagnostics = tuiview.MergeBoundedSlices(m.telemetry.projSnap.Diagnostics, m.telemetry.directDiags, defaultMaxSystemItems)
	m.telemetry.poolEvents = tuiview.MergeBoundedSlices(m.telemetry.projSnap.PoolEvents, m.telemetry.directPool, defaultMaxSystemItems)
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
	m.telemetry.directLogs = tuiview.AppendNormalizedLogEntry(m.telemetry.directLogs, entry, m.logLimit())
	m.rebuildMergedViews()
}

func (m Model) logLimit() int {
	if m.telemetry.maxLogs <= 0 {
		return defaultMaxLogLines
	}
	return m.telemetry.maxLogs
}

func (m *Model) applyStreamState(msg StreamStateMsg) {
	if !msg.Kind.IsValid() {
		return
	}
	switch msg.Kind {
	case StreamKindMetrics:
		if !m.metrics.slot.apply(msg) {
			return
		}
	case StreamKindLogs:
		if !m.logs.slot.apply(msg) {
			return
		}
	default:
		return
	}
	kindParam := i18n.Msg("kind", i18n.NewMessage(msg.Kind.LabelKey()))
	if msg.Err != nil {
		m.chrome.lastErr = i18n.Wrap(msg.Err, i18n.KeyTUIStreamErr, kindParam, i18n.BoundStr("target", msg.Target))
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusStreamErr, kindParam)
		return
	}
	if msg.Active {
		m.chrome.lastErr = nil
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusStreamActive, kindParam, i18n.BoundStr("target", msg.Target))
		return
	}
	m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusStreamIdle, kindParam)
}

func (m *Model) applyTakeoverResult(msg TakeoverResultMsg) {
	m.session.pendingTakeover = algebraic.None[TakeoverRequest]()
	if msg.Err != nil {
		m.chrome.lastErr = i18n.Wrap(msg.Err, i18n.KeyTUITakeoverErr, i18n.BoundStr("target", msg.Target))
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusTakeoverErr)
		return
	}
	m.chrome.lastErr = nil
	m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusTakeoverDone, i18n.BoundStr("target", msg.Target))
}

func (m Model) filteredHosts() []HostItem {
	return tuiform.FilterHosts(m.hosts.items, m.chrome.filterBar.Query())
}

func (m Model) filteredLogs() []engine.LogEntry {
	return tuiform.FilterLogs(m.telemetry.logs, m.chrome.filterBar.Query())
}

func (m Model) displayedLogs() []engine.LogEntry {
	if !m.logs.filterOnly {
		return m.telemetry.logs
	}
	return m.filteredLogs()
}

func (m *Model) pruneSelectedNodes() {
	tuiform.PruneSelectionMap(m.hosts.selectedNodes, m.hosts.items)
}
