package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
)

// View 实现 Bubble Tea v2 声明式视图渲染（tea.View），按当前激活语种实时本地化全部界面元素并控制 AltScreen 与窗口标题。
func (m Model) View() tea.View {
	return tuiview.RenderWorkbench(m.loc(), m.viewSnapshot())
}

func (m Model) viewSnapshot() tuiview.Snapshot {
	tabs := []ViewKind{ViewHosts, ViewMetrics, ViewLogs, ViewOperations, ViewHelp}
	tabSpecs := make([]tuiview.TabSpec, 0, len(tabs))
	for i, vk := range tabs {
		tabSpecs = append(tabSpecs, tuiview.TabSpec{
			Index:    i + 1,
			IsHelp:   vk == ViewHelp,
			Active:   vk == m.activeView,
			LabelKey: vk.LabelKey(),
		})
	}
	dispLogs := m.displayedLogs()
	matchCount := 0
	if q := strings.TrimSpace(m.filterQuery); q != "" {
		matchCount = len(tuiview.MatchingLogIndices(dispLogs, q))
	}
	return tuiview.Snapshot{
		Width:              m.width,
		Height:             m.height,
		AltScreen:          m.altScreen,
		Section:            sectionForView(m.activeView),
		ActiveViewLabelKey: m.activeView.LabelKey(),
		Tabs:               tabSpecs,
		Theme:              m.theme,
		TotalEvents:        m.totalEvents,
		DroppedEvents:      m.droppedEvents,
		ActiveStreams:      m.activeStreams,
		GateHalted:         m.gateHalted,
		HaltErr:            m.haltErr,
		HaltReason:         m.haltReason,
		HasUnknownOut:      m.hasUnknownOut,
		FilterActive:       m.filterActive,
		FilterQuery:        m.filterQuery,
		InventoryRev:       m.inventoryRev,
		DefaultIdentity:    m.defaultIdentity,
		TotalHosts:         len(m.hosts),
		FilteredHosts:      m.filteredHosts(),
		SelectedHost:       m.selectedHost,
		SelectedNodeIDs:    m.selectedNodes,
		MetricsActive:      m.metricsActive,
		MetricsPaused:      m.metricsPaused,
		MetricsTarget:      m.metricsTarget,
		MetricsSort:        m.metricsSort,
		MetricsSortAsc:     m.metricsSortAsc,
		ProcessSort:        m.processSort,
		LatestFrame:        m.latestFrame,
		Metrics:            m.metrics,
		LogsActive:         m.logsActive,
		LogsTarget:         m.logsTarget,
		LogSourceLabel:     m.logSourceLabel,
		LogFilterOnly:      m.logFilterOnly,
		LogHighlight:       m.logHighlight,
		LogMatchCount:      matchCount,
		LogMatchCursor:     m.logMatchCursor,
		FilteredLogs:       dispLogs,
		LogScroll:          m.logScroll,
		Operations:         m.operations,
		Diagnostics:        m.diagnostics,
		PoolEvents:         m.poolEvents,
		StatusMsg:          m.statusMsg,
		LastErr:            m.lastErr,
		VaultModal:         &m.vaultModal,
		NodeForm:           &m.nodeForm,
		ConfirmModal:       &m.confirmModal,
		BatchTagModal:      &m.batchTagModal,
		LogSourceModal:     &m.logSourceModal,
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
