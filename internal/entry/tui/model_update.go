package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuitheme"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// Update 实现 tea.Model，按纯消息驱动方式更新工作台状态并按需派发非阻塞后台动作。
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case tea.WindowSizeMsg:
		if v.Width > 0 && v.Height > 0 {
			m.width, m.height = v.Width, v.Height
		}
		return m, nil
	case tea.BackgroundColorMsg:
		m.theme = tuitheme.NewTheme(v.IsDark())
		return m, nil
	case tea.KeyPressMsg:
		return m.handleKeyPress(v)
	case InventoryLoadedMsg:
		m.applyInventoryLoaded(v)
	case ProjectionUpdatedMsg:
		m.applyProjectionSnapshot(v.Snapshot)
	case ProjectionViewMsg:
		m.applyProjectionView(v.View)
	case EventProjectedMsg:
		m.applyProjectedEvent(v)
	case MetricsFrameMsg:
		m.applyMetricsFrame(v)
	case LogChunkMsg:
		m.appendLogChunk(v)
	case StreamStateMsg:
		m.applyStreamState(v)
	case SystemBusDroppedMsg:
		m.directDropped += v.Delta
		m.droppedEvents = max(m.projSnap.DroppedEvents+m.directDropped, v.Total)
	case HaltedStateMsg:
		m.applyHaltedState(v)
	case TakeoverResultMsg:
		m.applyTakeoverResult(v)
	case VaultOpResultMsg:
		m.applyVaultOpResult(v)
	case NodeMutationResultMsg:
		m.applyNodeMutationResult(v)
	case ProbeResultMsg:
		m.applyProbeResult(v)
	case BatchTagResultMsg:
		m.applyBatchTagResult(v)
	case DockerContainersMsg:
		m.applyDockerContainers(v)
	}
	return m, nil
}

func (m *Model) applyMetricsFrame(v MetricsFrameMsg) {
	if m.metricsPaused {
		return
	}
	m.metricsTarget, m.latestFrame = v.Target, algebraic.Some(v.Frame)
	m.statusMsg = i18n.NewMessage(
		i18n.KeyTUIStatusMetricsUpdated,
		i18n.BoundStr("target", v.Target),
		tuiview.SafeFloatParam("cpu", v.Frame.CPUPercent, 1),
		tuiview.SafeFloatParam("mem", v.Frame.MemPercent, 1),
	)
}

// applyHaltedState 单调锁存安全门控熔断态；同时携带结构化 Err 与文本 Reason 时保留规范化后的 Reason。
func (m *Model) applyHaltedState(msg HaltedStateMsg) {
	m.gateHalted = true
	reason := strings.TrimSpace(msg.Reason)
	if msg.Err != nil {
		m.haltErr = msg.Err
		m.haltReason = reason
	} else if reason != "" {
		m.haltErr = nil
		m.haltReason = reason
	}
	m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusGateHalted)
}

func (m Model) handleKeyPress(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if msg.String() == "ctrl+c" {
		m.vaultModal.Close()
		m.quitting = true
		return m, tea.Quit
	}
	if m.hasActiveModal() {
		return m.handleModalKey(msg)
	}
	if m.filterActive {
		return m.handleFilterKey(msg)
	}
	switch msg.String() {
	case "q":
		m.vaultModal.Close()
		m.quitting = true
		return m, tea.Quit
	case "tab":
		m.activeView = m.activeView.Next()
	case "shift+tab":
		m.activeView = m.activeView.Prev()
	case "1":
		m.activeView = ViewHosts
	case "2":
		m.activeView = ViewMetrics
	case "3":
		m.activeView = ViewLogs
	case "4":
		m.activeView = ViewOperations
	case "?":
		m.activeView = ViewHelp
	case "/":
		m.filterActive = true
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusFilterMode)
	default:
		return m.handleActionOrNavKey(msg.String())
	}
	return m, nil
}

func (m Model) handleFilterKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	nextQuery, active, outcome := tuiform.StepFilterKey(m.filterQuery, msg)
	m.filterQuery = nextQuery
	m.filterActive = active
	m.logMatchCursor = 0
	switch outcome {
	case tuiform.FilterKeyCanceled:
		m.selectedHost = 0
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusFilterCleared)
	case tuiform.FilterKeyApplied:
		m.clampHostSelection()
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusFilterApplied, i18n.BoundStr("query", m.filterQuery))
	default:
		m.clampHostSelection()
	}
	return m, nil
}

func (m Model) handleActionOrNavKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "up", "k":
		m.moveCursor(-1)
	case "down", "j":
		m.moveCursor(1)
	case "pgup":
		m.moveCursor(-max(m.height-10, 5))
	case "pgdown":
		m.moveCursor(max(m.height-10, 5))
	case "home":
		m.jumpTop()
	case "G", "end":
		m.jumpBottom()
	case "r":
		m.dispatchAction(actionRequest{kind: actionRefreshInventory})
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusRefreshingInventory)
	case "m":
		return m.triggerMetricsStream()
	case "l":
		return m.handleLogsKey()
	case "x":
		m.dispatchAction(actionRequest{kind: actionStopStreams})
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusStoppingStreams)
	case "s":
		m.toggleProcessSort()
	case "L":
		m.toggleLocale()
	case "ctrl+l":
		m.triggerVaultLock()
	case "ctrl+u":
		m.vaultModal.Open("")
	case "enter":
		return m.triggerTakeover()
	default:
		return m.handleViewSpecificKey(key)
	}
	return m, nil
}

// toggleLocale 在英文与简体中文间热切换界面语种，同步触发 OnLocaleChange 并保留既有错误态以便实时重译。
func (m *Model) toggleLocale() {
	m.locale = resolveLocale(m.locale).Next()
	if m.onLocaleChange != nil {
		m.onLocaleChange(m.locale)
	}
	m.statusMsg = i18n.NewMessage(
		i18n.KeyTUIStatusLanguageSwitched,
		i18n.Msg("lang", i18n.NewMessage(tuiview.LocaleNameKey(m.locale))),
	)
}

func (m Model) triggerMetricsStream() (tea.Model, tea.Cmd) {
	target := m.SelectedTarget()
	if target == "" {
		m.lastErr = i18n.E(i18n.KeyTUINoHostForMetrics)
		return m, nil
	}
	m.activeView = ViewMetrics
	m.metricsTarget = target
	m.metricsPaused = false
	m.dispatchAction(actionRequest{kind: actionStartMetrics, target: target, sortBy: m.metricsSort.EngineSortBy()})
	m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusStartingMetrics, i18n.BoundStr("target", target))
	return m, nil
}

func (m Model) triggerLogStream() (tea.Model, tea.Cmd) {
	target := m.SelectedTarget()
	if target == "" {
		m.lastErr = i18n.E(i18n.KeyTUINoHostForLogs)
		return m, nil
	}
	m.activeView = ViewLogs
	m.logsTarget = target
	m.dispatchAction(actionRequest{kind: actionStartLogs, target: target})
	m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusStartingLogs, i18n.BoundStr("target", target))
	return m, nil
}

func (m *Model) toggleProcessSort() {
	m.metricsSort = m.metricsSort.Next()
	m.processSort = m.metricsSort.EngineSortBy()
	m.statusMsg = i18n.NewMessage(
		i18n.KeyTUIStatusProcessSort,
		i18n.Msg("sort", i18n.NewMessage(m.metricsSort.LabelKey())),
	)
	if m.metricsActive && m.metricsTarget != "" {
		m.dispatchAction(actionRequest{kind: actionStartMetrics, target: m.metricsTarget, sortBy: m.processSort})
	}
}

func (m Model) triggerTakeover() (tea.Model, tea.Cmd) {
	if m.activeView != ViewHosts || !m.canTakeover {
		return m, nil
	}
	nodeID, target := "", m.initialTarget
	if item, ok := m.selectedHostItem(); ok {
		nodeID, target = item.NodeID, item.EffectiveTarget()
	} else {
		nodeID = target
	}
	if target == "" {
		m.lastErr = i18n.E(i18n.KeyTUINoHostForTakeover)
		return m, nil
	}
	m.pendingTakeover = algebraic.Some(TakeoverRequest{NodeID: nodeID, TargetSpec: target})
	m.quitting = true
	return m, tea.Quit
}

func (m *Model) dispatchAction(req actionRequest) {
	_ = m.dispatchActionChecked(req)
}

func (m *Model) dispatchActionChecked(req actionRequest) error {
	if m.actions == nil {
		clear(req.passphrase)
		return i18n.E(i18n.KeyTUIActionQueueBusy)
	}
	select {
	case m.actions <- req:
		return nil
	default:
		clear(req.passphrase)
		err := i18n.E(i18n.KeyTUIActionQueueBusy)
		m.lastErr = err
		return err
	}
}

func (m Model) maxLogScroll() int {
	maxRows := max(m.height-9, 5)
	return max(len(m.displayedLogs())-maxRows, 0)
}

func (m *Model) moveCursor(delta int) {
	if m.activeView == ViewHosts {
		m.selectedHost = tuiform.ClampIndex(m.selectedHost+delta, len(m.filteredHosts()))
		return
	}
	if m.activeView == ViewLogs {
		m.logScroll = min(max(m.logScroll+delta, 0), m.maxLogScroll())
	}
}

func (m *Model) jumpTop() {
	switch m.activeView {
	case ViewHosts:
		m.selectedHost = 0
	case ViewLogs:
		m.logScroll = 0
	}
}

func (m *Model) jumpBottom() {
	switch m.activeView {
	case ViewHosts:
		if n := len(m.filteredHosts()); n > 0 {
			m.selectedHost = n - 1
		}
	case ViewLogs:
		m.logScroll = m.maxLogScroll()
	}
}

func (m *Model) clampHostSelection() {
	m.selectedHost = tuiform.ClampIndex(m.selectedHost, len(m.filteredHosts()))
}
