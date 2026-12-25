// Package tuiview 提供 TUI 工作台的声明式视图渲染、事件投影、状态合并与终端生命周期守卫。
package tuiview

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuitheme"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const filterCursorMarker = "__XOPS_FILTER_SLOT__"

type cursorHint struct {
	x     int
	y     int
	valid bool
}

type TabSpec struct {
	Index    int
	IsHelp   bool
	Active   bool
	LabelKey domi18n.MessageID
}

type SectionKind uint8

const (
	SectionInvalid SectionKind = iota
	SectionHosts
	SectionMetrics
	SectionLogs
	SectionOperations
	SectionHelp
)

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
	FilterBar          *tuiform.FilterBar
	InventoryRev       string
	DefaultIdentity    string
	TotalHosts         int
	AllHosts           []tuiform.HostItem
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
	ProfileBatchModal  *tuiform.ProfileBatchModal
	LogSourceModal     *tuiform.LogSourceModal
}

func RenderWorkbench(loc *i18n.Localizer, snap Snapshot) tea.View {
	var b strings.Builder
	curRow := 0

	header := renderHeader(loc, snap)
	b.WriteString(header)
	b.WriteByte('\n')
	curRow += countLines(header)

	if banners := renderSafetyBanners(loc, snap); banners != "" {
		b.WriteString(banners)
		b.WriteByte('\n')
		curRow += countLines(banners)
	}

	var filterCursor cursorHint
	if snap.FilterActive || effectiveFilterQuery(snap) != "" {
		filterLine, fc := renderFilterBarWithCursor(loc, snap, curRow)
		b.WriteString(filterLine)
		b.WriteByte('\n')
		filterCursor = fc
		curRow += countLines(filterLine)
	}

	var activeCursor cursorHint
	if modalText, modalCursor, hasModal := renderActiveModal(loc, snap, curRow); hasModal {
		b.WriteString(modalText)
		activeCursor = modalCursor
	} else {
		b.WriteString(renderBody(loc, snap))
		activeCursor = filterCursor
	}
	b.WriteByte('\n')
	b.WriteString(renderFooter(loc, snap))

	content := b.String()
	view := tea.NewView(content)
	view.AltScreen = snap.AltScreen
	view.WindowTitle = loc.T(i18n.KeyTUIWindowTitle, i18n.Str("view", loc.T(snap.ActiveViewLabelKey)))
	view.Cursor = finalizeCursor(activeCursor, countLines(content), snap)
	return view
}

func countLines(s string) int {
	return strings.Count(s, "\n") + 1
}

func effectiveFilterQuery(snap Snapshot) string {
	if snap.FilterBar != nil {
		if q := snap.FilterBar.Query(); q != "" {
			return q
		}
	}
	return snap.FilterQuery
}

// finalizeCursor 适配 Bubble Tea v2 屏幕坐标：非 AltScreen 超高时渲染器从顶部裁切行，须将 Y 上移 totalLines-Height 并在越界时返回 nil。
func finalizeCursor(hint cursorHint, totalLines int, snap Snapshot) *tea.Cursor {
	if !hint.valid {
		return nil
	}
	x, y := hint.x, hint.y
	if !snap.AltScreen && snap.Height > 0 && totalLines > snap.Height {
		y -= totalLines - snap.Height
	}
	if y < 0 || (snap.Height > 0 && y >= snap.Height) {
		return nil
	}
	if x < 0 {
		x = 0
	}
	if snap.Width > 0 && x >= snap.Width {
		x = snap.Width - 1
	}
	return tea.NewCursor(x, y)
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

func renderFilterBarWithCursor(loc *i18n.Localizer, snap Snapshot, row int) (string, cursorHint) {
	if !snap.FilterActive {
		return loc.T(i18n.KeyTUIFilterLabel, i18n.BoundStr("query", effectiveFilterQuery(snap))), cursorHint{}
	}
	rendered := loc.T(i18n.KeyTUIFilterEditing, i18n.Str("query", filterCursorMarker))
	prefix, suffix, ok := strings.Cut(rendered, filterCursorMarker)
	if !ok {
		prefix = loc.T(i18n.KeyTUIFilterEditing, i18n.BoundStr("query", ""))
		suffix = ""
	}
	prefixCols := termkit.StringWidth(prefix)
	availCols := lineInputAvailCols(snap.Width, prefixCols+termkit.StringWidth(suffix))
	visible, cursorCol := filterViewport(snap, availCols)
	line := prefix + visible + suffix
	if !ok {
		line = loc.T(i18n.KeyTUIFilterEditing, i18n.BoundStr("query", visible))
	}
	return line, cursorHint{x: prefixCols + cursorCol, y: row, valid: true}
}

func filterViewport(snap Snapshot, availCols int) (string, int) {
	if snap.FilterBar != nil && (snap.FilterBar.Active() || snap.FilterBar.Query() != "" || snap.FilterQuery == "") {
		return snap.FilterBar.Viewport(availCols)
	}
	lb := termkit.NewLineBuf(0)
	lb.SetText(snap.FilterQuery)
	return lb.VisibleWindow(availCols)
}

func lineInputAvailCols(totalWidth, fixedCols int) int {
	if totalWidth <= 0 {
		return 0
	}
	return max(totalWidth-fixedCols, 1)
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

func snapshotHasActiveModal(snap Snapshot) bool {
	return (snap.VaultModal != nil && snap.VaultModal.Active()) ||
		(snap.NodeForm != nil && snap.NodeForm.Active()) ||
		(snap.ConfirmModal != nil && snap.ConfirmModal.Active()) ||
		(snap.BatchTagModal != nil && snap.BatchTagModal.Active()) ||
		(snap.ProfileBatchModal != nil && snap.ProfileBatchModal.Active()) ||
		(snap.LogSourceModal != nil && snap.LogSourceModal.Active())
}

func renderFooter(loc *i18n.Localizer, snap Snapshot) string {
	status := loc.Render(snap.StatusMsg)
	if snap.LastErr != nil {
		status = loc.T(i18n.KeyTUIFooterErrPrefix, i18n.BoundStr("err", loc.RenderError(snap.LastErr)))
	}
	help := loc.T(i18n.KeyTUIFooterHelp)
	if snap.Section == SectionHosts && len(snap.SelectedNodeIDs) > 0 && !snap.FilterActive && !snapshotHasActiveModal(snap) {
		help = loc.T(i18n.KeyTUIFooterBatchHelp, i18n.Int("count", len(snap.SelectedNodeIDs)))
	}
	if snap.Width > 0 && termkit.StringWidth(status)+2+termkit.StringWidth(help) > snap.Width {
		return snap.Theme.Footer.Render(TruncateColsEllipsis(status, snap.Width)) +
			"\n" + snap.Theme.Muted.Render(TruncateColsEllipsis(help, snap.Width))
	}
	return snap.Theme.Footer.Render(status) + "  " + snap.Theme.Muted.Render(help)
}
