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
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type Model struct {
	chrome    chromeState
	session   sessionState
	hosts     hostsState
	metrics   metricsState
	logs      logsState
	safety    safetyState
	telemetry telemetryState
	modals    modalState
}

type ModelOptions struct {
	InitialView       ViewKind
	InitialWidth      int
	InitialHeight     int
	DisableAltScreen  bool
	RequestColorProbe bool
	ColorProfile      algebraic.Option[termstyle.Profile]
	InitialTarget     string
	MaxLogLines       int
	CanTakeover       bool
	Catalog           *i18n.Catalog
	Locale            domi18n.Locale
	OnLocaleChange    func(domi18n.Locale)
	OnViewRender      func(string)
}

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
	colorProfile := tuiview.ResolveColorProfile(opts.ColorProfile)
	return Model{
		chrome: chromeState{
			width:             w,
			height:            h,
			altScreen:         !opts.DisableAltScreen,
			requestColorProbe: opts.RequestColorProbe && colorProfile.Enabled(),
			colorProfile:      colorProfile,
			theme:             tuitheme.NewThemeWithProfile(true, colorProfile),
			activeView:        view,
			catalog:           tuiview.ResolveCatalog(opts.Catalog),
			locale:            tuiview.ResolveLocale(opts.Locale),
			onLocaleChange:    opts.OnLocaleChange,
			onViewRender:      opts.OnViewRender,
			filterBar:         tuiform.NewFilterBar(),
			statusMsg:         i18n.NewMessage(i18n.KeyTUIStatusReady),
		},
		session: sessionState{
			actions:     actions,
			canTakeover: opts.CanTakeover,
		},
		hosts: hostsState{
			selectedNodes: make(map[string]bool),
			initialTarget: strings.TrimSpace(opts.InitialTarget),
		},
		metrics: metricsState{
			sort:        tuiview.MetricsSortCPU,
			processSort: engine.ProcessSortCPU,
		},
		logs: logsState{
			sourceLabel: defaultRemoteLogPath,
			filterOnly:  true,
			highlight:   true,
		},
		telemetry: telemetryState{
			maxLogs:          maxLogs,
			directOpsByID:    make(map[string]engine.OperationView),
			directMetricByID: make(map[string]engine.MetricPoint),
		},
	}
}

func (m Model) Init() tea.Cmd {
	if m.chrome.requestColorProbe && m.chrome.colorProfile.Enabled() {
		return tea.RequestBackgroundColor
	}
	return nil
}

func (m Model) Locale() domi18n.Locale { return tuiview.ResolveLocale(m.chrome.locale) }

func (m Model) loc() *i18n.Localizer {
	return m.chrome.catalog.For(tuiview.ResolveLocale(m.chrome.locale))
}

func (m Model) ActiveView() ViewKind                     { return m.chrome.activeView }
func (m Model) FilterActive() bool                       { return m.chrome.filterBar.Active() }
func (m Model) FilterQuery() string                      { return m.chrome.filterBar.Query() }
func (m Model) DefaultIdentity() string                  { return m.hosts.defaultIdentity }
func (m Model) GateHalted() bool                         { return m.safety.gateHalted }
func (m Model) HasUnknownOutcome() bool                  { return m.safety.hasUnknownOut }
func (m Model) MetricsActive() bool                      { return m.metrics.slot.active }
func (m Model) MetricsPaused() bool                      { return m.metrics.paused }
func (m Model) MetricsSort() MetricsSortKey              { return m.metrics.sort }
func (m Model) MetricsSortAsc() bool                     { return m.metrics.sortAsc }
func (m Model) LogsActive() bool                         { return m.logs.slot.active }
func (m Model) LogFilterOnly() bool                      { return m.logs.filterOnly }
func (m Model) LogHighlight() bool                       { return m.logs.highlight }
func (m Model) IsDarkTheme() bool                        { return m.chrome.theme.IsDark }
func (m Model) ColorProfile() termstyle.Profile          { return m.chrome.colorProfile }
func (m Model) PendingTakeover() (TakeoverRequest, bool) { return m.session.pendingTakeover.Get() }
func (m Model) LatestMetricsFrame() (engine.HostMetricsFrame, bool) {
	return m.metrics.latestFrame.Get()
}
func (m Model) DroppedEvents() uint64                  { return m.telemetry.droppedEvents }
func (m Model) Operations() []engine.OperationView     { return slices.Clone(m.telemetry.operations) }
func (m Model) Metrics() []engine.MetricPoint          { return slices.Clone(m.telemetry.metrics) }
func (m Model) Logs() []engine.LogEntry                { return slices.Clone(m.telemetry.logs) }
func (m Model) Diagnostics() []engine.DiagnosticRecord { return slices.Clone(m.telemetry.diagnostics) }
func (m Model) PoolEvents() []engine.PoolRecord        { return slices.Clone(m.telemetry.poolEvents) }
func (m Model) VaultModalActive() bool                 { return m.modals.vault.Active() }
func (m Model) VaultModalByteLen() int                 { return m.modals.vault.ByteLen() }
func (m Model) NodeFormActive() bool                   { return m.modals.nodeForm.Active() }
func (m Model) NodeFormPickerActive() bool             { return m.modals.nodeForm.PickerActive() }
func (m Model) ConfirmModalActive() bool               { return m.modals.confirm.Active() }
func (m Model) BatchTagModalActive() bool              { return m.modals.batchTag.Active() }
func (m Model) ProfileBatchModalActive() bool          { return m.modals.profileBatch.Active() }
func (m Model) LogSourceModalActive() bool             { return m.modals.logSource.Active() }

func (m Model) SelectedNodeIDs() []string {
	if len(m.hosts.selectedNodes) == 0 {
		return nil
	}
	out := make([]string, 0, len(m.hosts.selectedNodes))
	for id := range m.hosts.selectedNodes {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

func (m Model) SelectedTarget() string {
	if item, ok := m.selectedHostItem(); ok {
		return item.EffectiveTarget()
	}
	return m.hosts.initialTarget
}

func (m Model) selectedHostItem() (HostItem, bool) {
	filtered := m.filteredHosts()
	if len(filtered) > 0 && m.hosts.selected >= 0 && m.hosts.selected < len(filtered) {
		return filtered[m.hosts.selected], true
	}
	return HostItem{}, false
}

func (m *Model) resetActiveStreams() {
	m.metrics.slot.reset()
	m.logs.slot.reset()
	m.modals.vault.Close()
}
