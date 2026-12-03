// Package tuiview 提供 TUI 工作台的纯声明式视图渲染、事件投影、状态合并与终端生命周期守卫。
//
// 核心约束：
//   - 归属 LayerEntry，仅依赖 charm.land/bubbletea/v2、charm.land/lipgloss/v2、core 公开包与 internal/i18n；
//   - 全部渲染函数均为无副作用纯函数，通过只读 Snapshot DTO 接收状态。
package tuiview

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuitheme"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// TabSpec 描述顶栏单个视图标签的展示元信息。
type TabSpec struct {
	Index    int
	IsHelp   bool
	Active   bool
	LabelKey domi18n.MessageID
}

// SectionKind 标识当前需要渲染的主体视图区域类型。
type SectionKind uint8

const (
	// SectionInvalid 表示无效或未初始化的主体区域。
	SectionInvalid SectionKind = iota
	// SectionHosts 表示主机/节点清单视图。
	SectionHosts
	// SectionMetrics 表示主机指标监控视图。
	SectionMetrics
	// SectionLogs 表示实时远端日志视图。
	SectionLogs
	// SectionOperations 表示操作、诊断与连接池视图。
	SectionOperations
	// SectionHelp 表示快捷键帮助视图。
	SectionHelp
)

// Snapshot 是供纯视图渲染器消费的不可变工作台状态快照 DTO。
type Snapshot struct {
	Width              int
	Height             int
	AltScreen          bool
	Section            SectionKind
	ActiveViewLabelKey domi18n.MessageID
	Tabs               []TabSpec
	Theme              tuitheme.Theme
	TotalEvents        uint64
	DroppedEvents      uint64
	ActiveStreams      int
	GateHalted         bool
	HaltErr            error
	HaltReason         string
	HasUnknownOut      bool
	FilterActive       bool
	FilterQuery        string
	InventoryRev       string
	DefaultIdentity    string
	TotalHosts         int
	FilteredHosts      []tuiform.HostItem
	SelectedHost       int
	SelectedNodeIDs    map[string]bool
	MetricsActive      bool
	MetricsPaused      bool
	MetricsTarget      string
	MetricsSort        MetricsSortKey
	MetricsSortAsc     bool
	ProcessSort        engine.ProcessSortBy
	LatestFrame        algebraic.Option[engine.HostMetricsFrame]
	Metrics            []engine.MetricPoint
	LogsActive         bool
	LogsTarget         string
	LogSourceLabel     string
	LogFilterOnly      bool
	LogHighlight       bool
	LogMatchCount      int
	LogMatchCursor     int
	FilteredLogs       []engine.LogEntry
	LogScroll          int
	Operations         []engine.OperationView
	Diagnostics        []engine.DiagnosticRecord
	PoolEvents         []engine.PoolRecord
	StatusMsg          domi18n.Message
	LastErr            error
	VaultModal         *tuiform.MaskedInputModal
	NodeForm           *tuiform.NodeForm
	ConfirmModal       *tuiform.ConfirmModal
	BatchTagModal      *tuiform.BatchTagModal
	LogSourceModal     *tuiform.LogSourceModal
}

// RenderWorkbench 按当前激活语种纯函数渲染完整 Bubble Tea v2 工作台视图（含 AltScreen 与窗口标题）。
func RenderWorkbench(loc *i18n.Localizer, snap Snapshot) tea.View {
	var b strings.Builder
	b.WriteString(renderHeader(loc, snap))
	b.WriteByte('\n')
	if banners := renderSafetyBanners(loc, snap); banners != "" {
		b.WriteString(banners)
		b.WriteByte('\n')
	}
	if snap.FilterActive || snap.FilterQuery != "" {
		b.WriteString(renderFilterBar(loc, snap))
		b.WriteByte('\n')
	}
	if modalText, hasModal := renderActiveModal(loc, snap); hasModal {
		b.WriteString(modalText)
	} else {
		b.WriteString(renderBody(loc, snap))
	}
	b.WriteByte('\n')
	b.WriteString(renderFooter(loc, snap))

	view := tea.NewView(b.String())
	view.AltScreen = snap.AltScreen
	view.WindowTitle = loc.T(i18n.KeyTUIWindowTitle, i18n.Str("view", loc.T(snap.ActiveViewLabelKey)))
	return view
}

func renderHeader(loc *i18n.Localizer, snap Snapshot) string {
	parts := make([]string, 0, len(snap.Tabs)+2)
	parts = append(parts, snap.Theme.Title.Render(loc.T(i18n.KeyTUIBrand)))
	for _, tab := range snap.Tabs {
		viewName := loc.T(tab.LabelKey)
		label := fmt.Sprintf("%d:%s", tab.Index, viewName)
		if tab.IsHelp {
			label = "?:" + viewName
		}
		if tab.Active {
			parts = append(parts, snap.Theme.TabActive.Render(label))
		} else {
			parts = append(parts, snap.Theme.TabIdle.Render(label))
		}
	}
	meta := loc.T(
		i18n.KeyTUIHeaderMeta,
		i18n.Uint64("events", snap.TotalEvents),
		i18n.Uint64("dropped", snap.DroppedEvents),
		i18n.Int("streams", snap.ActiveStreams),
	)
	parts = append(parts, snap.Theme.Muted.Render(meta))
	return strings.Join(parts, " ")
}

func renderSafetyBanners(loc *i18n.Localizer, snap Snapshot) string {
	var lines []string
	if snap.GateHalted {
		reason := resolveHaltReason(loc, snap.HaltErr, snap.HaltReason)
		lines = append(lines, snap.Theme.BannerErr.Render(loc.T(i18n.KeyTUIBannerHalted, i18n.BoundStr("reason", reason))))
	}
	if snap.HasUnknownOut {
		lines = append(lines, snap.Theme.BannerWrn.Render(loc.T(i18n.KeyTUIBannerUnknownOutcome)))
	}
	return strings.Join(lines, "\n")
}

func resolveHaltReason(loc *i18n.Localizer, haltErr error, haltReason string) string {
	if haltErr != nil {
		if rendered := strings.TrimSpace(loc.RenderError(haltErr)); rendered != "" {
			return rendered
		}
	}
	if trimmed := strings.TrimSpace(haltReason); trimmed != "" {
		return trimmed
	}
	return loc.T(i18n.KeyTUIBannerHaltedDefaultReason)
}

func renderFilterBar(loc *i18n.Localizer, snap Snapshot) string {
	if snap.FilterActive {
		return loc.T(i18n.KeyTUIFilterEditing, i18n.BoundStr("query", snap.FilterQuery))
	}
	return loc.T(i18n.KeyTUIFilterLabel, i18n.BoundStr("query", snap.FilterQuery))
}

func renderBody(loc *i18n.Localizer, snap Snapshot) string {
	switch snap.Section {
	case SectionHosts:
		return renderHostsView(loc, snap)
	case SectionMetrics:
		return renderMetricsView(loc, snap)
	case SectionLogs:
		return renderLogsView(loc, snap)
	case SectionOperations:
		return renderOperationsView(loc, snap)
	case SectionHelp:
		return renderHelpView(loc, snap)
	default:
		return loc.T(i18n.KeyTUIViewInvalid)
	}
}

func renderFooter(loc *i18n.Localizer, snap Snapshot) string {
	status := loc.Render(snap.StatusMsg)
	if snap.LastErr != nil {
		status = loc.T(i18n.KeyTUIFooterErrPrefix, i18n.BoundStr("err", loc.RenderError(snap.LastErr)))
	}
	help := loc.T(i18n.KeyTUIFooterHelp)
	return snap.Theme.Footer.Render(status) + "  " + snap.Theme.Muted.Render(help)
}
