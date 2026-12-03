package tui

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuitheme"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// Model 实现 Bubble Tea v2 的纯函数 Elm 状态机（tea.Model）：
// 所有副作用均通过有界 actionCh 交由 core/conc.Nursery 监督执行，绝不在 Update 中启动不可取消的慢 Cmd；
// 所有可展示状态均保持结构化延迟渲染（statusMsg 为 domi18n.Message、lastErr/haltErr 为 error），
// 按大写 L 切换语种后下一帧 View() 即可 100% 重绘。
type Model struct {
	width, height        int
	altScreen            bool
	requestColorProbe    bool
	activeView           ViewKind
	catalog              *i18n.Catalog
	locale               domi18n.Locale
	onLocaleChange       func(domi18n.Locale)
	filterActive         bool
	filterQuery          string
	statusMsg            domi18n.Message
	lastErr              error
	quitting             bool
	canTakeover          bool
	pendingTakeover      algebraic.Option[TakeoverRequest]
	initialTarget        string
	initialTargetApplied bool
	metricsSort          tuiview.MetricsSortKey
	metricsSortAsc       bool
	metricsPaused        bool
	processSort          engine.ProcessSortBy
	maxLogs              int
	theme                tuitheme.Theme
	actions              chan<- actionRequest
	inventoryRev         string
	defaultIdentity      string
	hosts                []HostItem
	selectedHost         int
	selectedNodes        map[string]bool
	logScroll            int
	logSourceLabel       string
	logFilterOnly        bool
	logHighlight         bool
	logMatchCursor       int
	metricsActive        bool
	metricsTarget        string
	metricsSeq           uint64
	logsActive           bool
	logsTarget           string
	logsSeq              uint64
	latestFrame          algebraic.Option[engine.HostMetricsFrame]
	gateHalted           bool
	haltErr              error
	haltReason           string
	hasUnknownOut        bool
	projVersion          uint64
	projSnap             ProjectionView
	directEvents         uint64
	directDropped        uint64
	totalEvents          uint64
	droppedEvents        uint64
	activeStreams        int
	operations           []engine.OperationView
	metrics              []engine.MetricPoint
	logs                 []engine.LogEntry
	diagnostics          []engine.DiagnosticRecord
	poolEvents           []engine.PoolRecord
	directOpsByID        map[string]engine.OperationView
	directOpOrder        []string
	directMetricByID     map[string]engine.MetricPoint
	directLogs           []engine.LogEntry
	directDiags          []engine.DiagnosticRecord
	directPool           []engine.PoolRecord
	vaultModal           tuiform.MaskedInputModal
	nodeForm             tuiform.NodeForm
	confirmModal         tuiform.ConfirmModal
	batchTagModal        tuiform.BatchTagModal
	logSourceModal       tuiform.LogSourceModal
}

// ModelOptions 控制纯 Model 构造的初始视图、窗口尺寸、双语词库与可选异步动作派发通道。
type ModelOptions struct {
	InitialView       ViewKind
	InitialWidth      int
	InitialHeight     int
	DisableAltScreen  bool
	RequestColorProbe bool
	InitialTarget     string
	MaxLogLines       int
	CanTakeover       bool
	Catalog           *i18n.Catalog
	Locale            domi18n.Locale
	OnLocaleChange    func(domi18n.Locale)
}

// NewModel 构造纯 Elm 架构工作台模型，供 Run 与无头单元测试直接复用。
func NewModel(opts ModelOptions) Model {
	return newModelWithActions(opts, nil)
}

func newModelWithActions(opts ModelOptions, actions chan<- actionRequest) Model {
	view := opts.InitialView
	if !view.IsValid() {
		view = ViewHosts
	}
	w, h := opts.InitialWidth, opts.InitialHeight
	if w <= 0 {
		w = defaultWindowWidth
	}
	if h <= 0 {
		h = defaultWindowHeight
	}
	maxLogs := opts.MaxLogLines
	if maxLogs <= 0 {
		maxLogs = defaultMaxLogLines
	}
	return Model{
		width:             w,
		height:            h,
		altScreen:         !opts.DisableAltScreen,
		requestColorProbe: opts.RequestColorProbe,
		activeView:        view,
		catalog:           resolveCatalog(opts.Catalog),
		locale:            resolveLocale(opts.Locale),
		onLocaleChange:    opts.OnLocaleChange,
		canTakeover:       opts.CanTakeover,
		initialTarget:     strings.TrimSpace(opts.InitialTarget),
		metricsSort:       tuiview.MetricsSortCPU,
		processSort:       engine.ProcessSortCPU,
		maxLogs:           maxLogs,
		theme:             tuitheme.NewDefaultTheme(),
		actions:           actions,
		selectedNodes:     make(map[string]bool),
		logSourceLabel:    defaultRemoteLogPath,
		logFilterOnly:     true,
		logHighlight:      true,
		statusMsg:         i18n.NewMessage(i18n.KeyTUIStatusReady),
		directOpsByID:     make(map[string]engine.OperationView),
		directMetricByID:  make(map[string]engine.MetricPoint),
	}
}

// Init 实现 tea.Model；仅在启用真实交互终端时请求背景明暗检测，其余异步工作交由受 Nursery 监督的控制器。
func (m Model) Init() tea.Cmd {
	if m.requestColorProbe {
		return tea.RequestBackgroundColor
	}
	return nil
}

// Locale 返回工作台当前激活的界面语言标识（零值模型安全回退 LocaleEn）。
func (m Model) Locale() domi18n.Locale { return resolveLocale(m.locale) }

// loc 返回绑定当前只读词库与激活语种的不可变 Localizer；未配置词库时安全返回失败关闭的零值 Localizer。
func (m Model) loc() *i18n.Localizer { return m.catalog.For(resolveLocale(m.locale)) }

// ActiveView / FilterQuery / GateHalted / HasUnknownOutcome / PendingTakeover 等提供只读状态访问器。
func (m Model) ActiveView() ViewKind                                { return m.activeView }
func (m Model) FilterQuery() string                                 { return m.filterQuery }
func (m Model) DefaultIdentity() string                             { return m.defaultIdentity }
func (m Model) GateHalted() bool                                    { return m.gateHalted }
func (m Model) HasUnknownOutcome() bool                             { return m.hasUnknownOut }
func (m Model) MetricsActive() bool                                 { return m.metricsActive }
func (m Model) MetricsPaused() bool                                 { return m.metricsPaused }
func (m Model) MetricsSort() MetricsSortKey                         { return m.metricsSort }
func (m Model) MetricsSortAsc() bool                                { return m.metricsSortAsc }
func (m Model) LogsActive() bool                                    { return m.logsActive }
func (m Model) LogFilterOnly() bool                                 { return m.logFilterOnly }
func (m Model) LogHighlight() bool                                  { return m.logHighlight }
func (m Model) IsDarkTheme() bool                                   { return m.theme.IsDark }
func (m Model) PendingTakeover() (TakeoverRequest, bool)            { return m.pendingTakeover.Get() }
func (m Model) LatestMetricsFrame() (engine.HostMetricsFrame, bool) { return m.latestFrame.Get() }
func (m Model) DroppedEvents() uint64                               { return m.droppedEvents }
func (m Model) Operations() []engine.OperationView                  { return slices.Clone(m.operations) }
func (m Model) Metrics() []engine.MetricPoint                       { return slices.Clone(m.metrics) }
func (m Model) Logs() []engine.LogEntry                             { return slices.Clone(m.logs) }
func (m Model) Diagnostics() []engine.DiagnosticRecord              { return slices.Clone(m.diagnostics) }
func (m Model) PoolEvents() []engine.PoolRecord                     { return slices.Clone(m.poolEvents) }
func (m Model) VaultModalActive() bool                              { return m.vaultModal.Active() }
func (m Model) VaultModalByteLen() int                              { return m.vaultModal.ByteLen() }
func (m Model) NodeFormActive() bool                                { return m.nodeForm.Active() }
func (m Model) ConfirmModalActive() bool                            { return m.confirmModal.Active() }
func (m Model) BatchTagModalActive() bool                           { return m.batchTagModal.Active() }
func (m Model) LogSourceModalActive() bool                          { return m.logSourceModal.Active() }

// SelectedNodeIDs 返回当前多选托管节点 ID 的有序切片副本。
func (m Model) SelectedNodeIDs() []string {
	if len(m.selectedNodes) == 0 {
		return nil
	}
	out := make([]string, 0, len(m.selectedNodes))
	for id := range m.selectedNodes {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// SelectedTarget 返回当前光标选中主机的可解析目标规格（节点返回 NodeID，独立主机返回 Endpoint）；列表为空时回退至 InitialTarget。
func (m Model) SelectedTarget() string {
	if item, ok := m.selectedHostItem(); ok {
		return item.EffectiveTarget()
	}
	return m.initialTarget
}

func (m Model) selectedHostItem() (HostItem, bool) {
	filtered := m.filteredHosts()
	if len(filtered) > 0 && m.selectedHost >= 0 && m.selectedHost < len(filtered) {
		return filtered[m.selectedHost], true
	}
	return HostItem{}, false
}

// resetActiveStreams 在一轮 TUI 运行退出（如切入交互接管）时清零瞬时流活跃标志、序号与任何掩码口令缓冲。
func (m *Model) resetActiveStreams() {
	m.metricsActive = false
	m.logsActive = false
	m.metricsSeq = 0
	m.logsSeq = 0
	m.vaultModal.Close()
}
