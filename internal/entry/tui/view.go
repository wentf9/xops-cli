package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
)

func (m Model) View() tea.View {
	v := tuiview.RenderWorkbench(m.loc(), m.viewSnapshot())
	if m.chrome.onViewRender != nil {
		m.chrome.onViewRender(v.Content)
	}
	return v
}

func (m Model) viewSnapshot() tuiview.Snapshot {
	tabs := []ViewKind{ViewHosts, ViewMetrics, ViewLogs, ViewOperations, ViewHelp}
	tabSpecs := make([]tuiview.TabSpec, 0, len(tabs))
	for i, vk := range tabs {
		tabSpecs = append(tabSpecs, tuiview.TabSpec{
			Index:    i + 1,
			IsHelp:   vk == ViewHelp,
			Active:   vk == m.chrome.activeView,
			LabelKey: vk.LabelKey(),
		})
	}
	dispLogs := m.displayedLogs()
	filterQuery := m.chrome.filterBar.Query()
	matchCount := 0
	if q := strings.TrimSpace(filterQuery); q != "" {
		matchCount = len(tuiview.MatchingLogIndices(dispLogs, q))
	}
	return tuiview.Snapshot{
		Width:              m.chrome.width,
		Height:             m.chrome.height,
		AltScreen:          m.chrome.altScreen,
		Section:            sectionForView(m.chrome.activeView),
		ActiveViewLabelKey: m.chrome.activeView.LabelKey(),
		Tabs:               tabSpecs,
		Theme:              m.chrome.theme,
		TotalEvents:        m.telemetry.totalEvents,
		DroppedEvents:      m.telemetry.droppedEvents,
		ActiveStreams:      m.telemetry.activeStreams,
		GateHalted:         m.safety.gateHalted,
		HaltErr:            m.safety.haltErr,
		HaltReason:         m.safety.haltReason,
		HasUnknownOut:      m.safety.hasUnknownOut,
		FilterActive:       m.chrome.filterBar.Active(),
		FilterQuery:        filterQuery,
		FilterBar:          &m.chrome.filterBar,
		InventoryRev:       m.hosts.rev,
		DefaultIdentity:    m.hosts.defaultIdentity,
		TotalHosts:         len(m.hosts.items),
		AllHosts:           m.hosts.items,
		FilteredHosts:      m.filteredHosts(),
		SelectedHost:       m.hosts.selected,
		SelectedNodeIDs:    m.hosts.selectedNodes,
		MetricsActive:      m.metrics.slot.active,
		MetricsPaused:      m.metrics.paused,
		MetricsTarget:      m.metrics.slot.target,
		MetricsSort:        m.metrics.sort,
		MetricsSortAsc:     m.metrics.sortAsc,
		ProcessSort:        m.metrics.processSort,
		LatestFrame:        m.metrics.latestFrame,
		Metrics:            m.telemetry.metrics,
		LogsActive:         m.logs.slot.active,
		LogsTarget:         m.logs.slot.target,
		LogSourceLabel:     m.logs.sourceLabel,
		LogFilterOnly:      m.logs.filterOnly,
		LogHighlight:       m.logs.highlight,
		LogMatchCount:      matchCount,
		LogMatchCursor:     m.logs.matchCursor,
		FilteredLogs:       dispLogs,
		LogScroll:          m.logs.scroll,
		Operations:         m.telemetry.operations,
		Diagnostics:        m.telemetry.diagnostics,
		PoolEvents:         m.telemetry.poolEvents,
		StatusMsg:          m.chrome.statusMsg,
		LastErr:            m.chrome.lastErr,
		VaultModal:         &m.modals.vault,
		NodeForm:           &m.modals.nodeForm,
		ConfirmModal:       &m.modals.confirm,
		BatchTagModal:      &m.modals.batchTag,
		ProfileBatchModal:  &m.modals.profileBatch,
		LogSourceModal:     &m.modals.logSource,
	}
}

func sectionForView(v ViewKind) tuiview.SectionKind {
	switch v {
	case ViewHosts:
		return tuiview.SectionHosts
	case ViewMetrics:
		return tuiview.SectionMetrics
	case ViewLogs:
		return tuiview.SectionLogs
	case ViewOperations:
		return tuiview.SectionOperations
	case ViewHelp:
		return tuiview.SectionHelp
	default:
		return tuiview.SectionInvalid
	}
}
