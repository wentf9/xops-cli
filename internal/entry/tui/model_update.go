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

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case tea.WindowSizeMsg:
		if v.Width > 0 && v.Height > 0 {
			m.chrome.width, m.chrome.height = v.Width, v.Height
		}
		return m, nil
	case tea.BackgroundColorMsg:
		m.chrome.theme = tuitheme.NewThemeWithProfile(v.IsDark(), m.chrome.colorProfile)
		return m, nil
	case tea.KeyPressMsg:
		return m.handleKeyPress(v)
	case tea.PasteMsg:
		return m.handlePaste(v)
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
		m.telemetry.directDropped += v.Delta
		m.telemetry.droppedEvents = max(m.telemetry.projSnap.DroppedEvents+m.telemetry.directDropped, v.Total)
	case HaltedStateMsg:
		m.applyHaltedState(v)
	case TakeoverResultMsg:
		m.applyTakeoverResult(v)
	case VaultOpResultMsg:
		m.applyVaultOpResult(v)
	case NodeMutationResultMsg:
		m.applyNodeMutationResult(v)
	case BatchDeleteResultMsg:
		m.applyBatchDeleteResult(v)
	case ProbeResultMsg:
		m.applyProbeResult(v)
	case BatchProbeResultMsg:
		m.applyBatchProbeResult(v)
	case BatchTagResultMsg:
		m.applyBatchTagResult(v)
	case ProfileBatchResultMsg:
		m.applyProfileBatchResult(v)
	case DockerContainersMsg:
		m.applyDockerContainers(v)
	}
	return m, nil
}

func (m *Model) applyMetricsFrame(v MetricsFrameMsg) {
	if m.metrics.paused {
		return
	}
	m.metrics.slot.target, m.metrics.latestFrame = v.Target, algebraic.Some(v.Frame)
	m.chrome.statusMsg = i18n.NewMessage(
		i18n.KeyTUIStatusMetricsUpdated,
		i18n.BoundStr("target", v.Target),
		tuiview.SafeFloatParam("cpu", v.Frame.CPUPercent, 1),
		tuiview.SafeFloatParam("mem", v.Frame.MemPercent, 1),
	)
}

func (m *Model) applyHaltedState(msg HaltedStateMsg) {
	m.safety.gateHalted = true
	reason := strings.TrimSpace(msg.Reason)
	if msg.Err != nil {
		m.safety.haltErr = msg.Err
		m.safety.haltReason = reason
	} else if reason != "" {
		m.safety.haltErr = nil
		m.safety.haltReason = reason
	}
	m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusGateHalted)
}

func (m Model) handleKeyPress(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if msg.String() == "ctrl+c" {
		m.modals.vault.Close()
		m.modals.nodeForm.Close()
		m.session.quitting = true
		return m, tea.Quit
	}
	if m.hasActiveModal() {
		return m.handleModalKey(msg)
	}
	if m.chrome.filterBar.Active() {
		return m.handleFilterKey(msg)
	}
	switch msg.String() {
	case "q":
		m.modals.vault.Close()
		m.modals.nodeForm.Close()
		m.session.quitting = true
		return m, tea.Quit
	case "tab":
		m.chrome.activeView = m.chrome.activeView.Next()
	case "shift+tab":
		m.chrome.activeView = m.chrome.activeView.Prev()
	case "1":
		m.chrome.activeView = ViewHosts
	case "2":
		m.chrome.activeView = ViewMetrics
	case "3":
		m.chrome.activeView = ViewLogs
	case "4":
		m.chrome.activeView = ViewOperations
	case "?":
		m.toggleHelpView()
	case "/":
		m.chrome.filterBar.Activate()
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusFilterMode)
	default:
		return m.handleActionOrNavKey(msg.String())
	}
	return m, nil
}

func (m Model) handlePaste(msg tea.PasteMsg) (tea.Model, tea.Cmd) {
	if msg.Content == "" {
		return m, nil
	}
	if m.hasActiveModal() {
		m.handleModalPaste(msg.Content)
		return m, nil
	}
	if m.chrome.filterBar.Active() && m.chrome.filterBar.HandlePaste(msg.Content) {
		m.logs.matchCursor = 0
		m.clampHostSelection()
	}
	return m, nil
}

func (m Model) handleFilterKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	outcome := m.chrome.filterBar.HandleKey(msg)
	m.logs.matchCursor = 0
	switch outcome {
	case tuiform.FilterKeyCanceled:
		m.hosts.selected = 0
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusFilterCleared)
	case tuiform.FilterKeyApplied:
		m.clampHostSelection()
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusFilterApplied, i18n.BoundStr("query", m.chrome.filterBar.Query()))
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
		m.moveCursor(-max(m.chrome.height-10, 5))
	case "pgdown":
		m.moveCursor(max(m.chrome.height-10, 5))
	case "home":
		m.jumpTop()
	case "G", "end":
		m.jumpBottom()
	case "r":
		m.dispatchAction(actionRequest{kind: actionRefreshInventory})
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusRefreshingInventory)
	case "m":
		return m.triggerMetricsStream()
	case "l":
		return m.handleLogsKey()
	case "x":
		m.dispatchAction(actionRequest{kind: actionStopStreams})
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusStoppingStreams)
	case "s":
		m.toggleProcessSort()
	case "L":
		m.toggleLocale()
	case "ctrl+l":
		m.triggerVaultLock()
	case "ctrl+u":
		m.modals.vault.Open("")
	case "enter":
		return m.triggerTakeover()
	default:
		return m.handleViewSpecificKey(key)
	}
	return m, nil
}

func (m *Model) toggleLocale() {
	m.chrome.locale = tuiview.ResolveLocale(m.chrome.locale).Next()
	if m.chrome.onLocaleChange != nil {
		m.chrome.onLocaleChange(m.chrome.locale)
	}
	m.chrome.statusMsg = i18n.NewMessage(
		i18n.KeyTUIStatusLanguageSwitched,
		i18n.Msg("lang", i18n.NewMessage(tuiview.LocaleNameKey(m.chrome.locale))),
	)
}

func (m Model) triggerMetricsStream() (tea.Model, tea.Cmd) {
	target := m.SelectedTarget()
	if target == "" {
		m.chrome.lastErr = i18n.E(i18n.KeyTUINoHostForMetrics)
		return m, nil
	}
	m.chrome.activeView = ViewMetrics
	m.metrics.slot.target = target
	m.metrics.paused = false
	m.dispatchAction(actionRequest{kind: actionStartMetrics, target: target, sortBy: m.metrics.sort.EngineSortBy()})
	m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusStartingMetrics, i18n.BoundStr("target", target))
	return m, nil
}

func (m Model) triggerLogStream() (tea.Model, tea.Cmd) {
	target := m.SelectedTarget()
	if target == "" {
		m.chrome.lastErr = i18n.E(i18n.KeyTUINoHostForLogs)
		return m, nil
	}
	m.chrome.activeView = ViewLogs
	m.logs.slot.target = target
	m.dispatchAction(actionRequest{kind: actionStartLogs, target: target})
	m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusStartingLogs, i18n.BoundStr("target", target))
	return m, nil
}

func (m *Model) toggleProcessSort() {
	m.metrics.sort = m.metrics.sort.Next()
	m.metrics.processSort = m.metrics.sort.EngineSortBy()
	m.chrome.statusMsg = i18n.NewMessage(
		i18n.KeyTUIStatusProcessSort,
		i18n.Msg("sort", i18n.NewMessage(m.metrics.sort.LabelKey())),
	)
	if m.metrics.slot.active && m.metrics.slot.target != "" {
		m.dispatchAction(actionRequest{kind: actionStartMetrics, target: m.metrics.slot.target, sortBy: m.metrics.processSort})
	}
}

func (m Model) triggerTakeover() (tea.Model, tea.Cmd) {
	if m.chrome.activeView != ViewHosts || !m.session.canTakeover {
		return m, nil
	}
	nodeID, target := "", m.hosts.initialTarget
	if item, ok := m.selectedHostItem(); ok {
		nodeID, target = item.NodeID, item.EffectiveTarget()
	} else {
		nodeID = target
	}
	if target == "" {
		m.chrome.lastErr = i18n.E(i18n.KeyTUINoHostForTakeover)
		return m, nil
	}
	m.session.pendingTakeover = algebraic.Some(TakeoverRequest{NodeID: nodeID, TargetSpec: target})
	m.session.quitting = true
	return m, tea.Quit
}

func (m *Model) dispatchAction(req actionRequest) {
	_ = m.dispatchActionChecked(req)
}

func (m *Model) dispatchActionChecked(req actionRequest) error {
	if m.session.actions == nil {
		clear(req.passphrase)
		clear(req.secretBytes)
		return i18n.E(i18n.KeyTUIActionQueueBusy)
	}
	select {
	case m.session.actions <- req:
		return nil
	default:
		clear(req.passphrase)
		clear(req.secretBytes)
		err := i18n.E(i18n.KeyTUIActionQueueBusy)
		m.chrome.lastErr = err
		return err
	}
}

func (m Model) maxLogScroll() int {
	maxRows := max(m.chrome.height-9, 5)
	return max(len(m.displayedLogs())-maxRows, 0)
}

func (m *Model) moveCursor(delta int) {
	if m.chrome.activeView == ViewHosts {
		m.hosts.selected = tuiform.ClampIndex(m.hosts.selected+delta, len(m.filteredHosts()))
		return
	}
	if m.chrome.activeView == ViewLogs {
		m.logs.scroll = min(max(m.logs.scroll+delta, 0), m.maxLogScroll())
	}
}

func (m *Model) jumpTop() {
	switch m.chrome.activeView {
	case ViewHosts:
		m.hosts.selected = 0
	case ViewLogs:
		m.logs.scroll = 0
	}
}

func (m *Model) jumpBottom() {
	switch m.chrome.activeView {
	case ViewHosts:
		if n := len(m.filteredHosts()); n > 0 {
			m.hosts.selected = n - 1
		}
	case ViewLogs:
		m.logs.scroll = m.maxLogScroll()
	}
}

func (m *Model) clampHostSelection() {
	m.hosts.selected = tuiform.ClampIndex(m.hosts.selected, len(m.filteredHosts()))
}
