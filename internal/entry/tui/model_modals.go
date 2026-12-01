package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (m Model) hasActiveModal() bool {
	return m.vaultModal.Active() ||
		m.nodeForm.Active() ||
		m.confirmModal.Active() ||
		m.batchTagModal.Active() ||
		m.logSourceModal.Active()
}

func (m Model) handleModalKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch {
	case m.vaultModal.Active():
		m.stepVaultModal(msg)
	case m.nodeForm.Active():
		m.stepNodeForm(msg)
	case m.confirmModal.Active():
		m.stepConfirmModal(msg)
	case m.batchTagModal.Active():
		m.stepBatchTagModal(msg)
	case m.logSourceModal.Active():
		m.stepLogSourceModal(msg)
	}
	return m, nil
}

func (m *Model) stepVaultModal(msg tea.KeyPressMsg) {
	outcome, payload := m.vaultModal.HandleKey(msg)
	switch outcome {
	case tuiform.ModalSubmitted:
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusVaultUnlocking)
		if err := m.dispatchActionChecked(actionRequest{kind: actionVaultUnlockPassphrase, store: m.vaultModal.Store(), passphrase: payload}); err != nil {
			m.vaultModal.SetResult(err)
		}
	case tuiform.ModalSubmitKeyFile:
		clear(payload)
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusVaultUnlocking)
		if err := m.dispatchActionChecked(actionRequest{kind: actionVaultUnlockKeyFile, store: m.vaultModal.Store()}); err != nil {
			m.vaultModal.SetResult(err)
		}
	default:
		clear(payload)
	}
}

func (m *Model) stepNodeForm(msg tea.KeyPressMsg) {
	switch m.nodeForm.HandleKey(msg) {
	case tuiform.ModalSubmitted:
		bundle, err := m.nodeForm.BuildBundle()
		if err != nil {
			m.nodeForm.MarkValidationErr(err)
			m.lastErr = err
			return
		}
		target := bundle.Node.ID().String()
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusSavingNode, i18n.BoundStr("target", target))
		if err := m.dispatchActionChecked(actionRequest{kind: actionUpsertNodeBundle, target: target, bundle: &bundle, expectedRev: m.inventoryRev}); err != nil {
			m.nodeForm.SetSaveResult(err)
		}
	case tuiform.ModalProbeRequested:
		target := m.nodeForm.ProbeTarget()
		if target == "" {
			err := i18n.E(i18n.KeyTUIErrNodeFormField, i18n.Str("field", "endpoint"))
			m.nodeForm.SetProbeResult(i18n.NewMessage(i18n.KeyTUIStatusReady), err)
			return
		}
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusProbing, i18n.BoundStr("target", target))
		if err := m.dispatchActionChecked(actionRequest{kind: actionProbeShell, target: target}); err != nil {
			m.nodeForm.SetProbeResult(i18n.NewMessage(i18n.KeyTUIStatusReady), err)
		}
	}
}

func (m *Model) stepConfirmModal(msg tea.KeyPressMsg) {
	if m.confirmModal.HandleKey(msg) != tuiform.ModalSubmitted {
		return
	}
	target := m.confirmModal.NodeID()
	m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusDeletingNode, i18n.BoundStr("target", target))
	if err := m.dispatchActionChecked(actionRequest{kind: actionDeleteNode, target: target, expectedRev: m.inventoryRev}); err != nil {
		m.confirmModal.SetResult(err)
	}
}

func (m *Model) stepBatchTagModal(msg tea.KeyPressMsg) {
	if m.batchTagModal.HandleKey(msg) != tuiform.ModalSubmitted {
		return
	}
	addTags, removeTags, err := m.batchTagModal.ParseChanges()
	if err != nil {
		m.lastErr = err
		return
	}
	ids := m.batchTagModal.NodeIDs()
	m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusBatchTagging, i18n.Int("count", len(ids)))
	if err := m.dispatchActionChecked(actionRequest{kind: actionBatchTag, nodeIDs: ids, addTags: addTags, removeTags: removeTags}); err != nil {
		m.batchTagModal.SetResult(err)
	}
}

func (m *Model) stepLogSourceModal(msg tea.KeyPressMsg) {
	switch m.logSourceModal.HandleKey(msg) {
	case tuiform.ModalReloadDocker:
		m.dispatchAction(actionRequest{kind: actionListDockerContainers, target: m.logSourceModal.Target()})
	case tuiform.ModalSubmitted:
		logTarget, label, err := m.logSourceModal.BuildTarget()
		if err != nil {
			m.lastErr = err
			return
		}
		hostTarget := m.logSourceModal.Target()
		m.logSourceModal.Close()
		m.activeView = ViewLogs
		m.logsTarget = hostTarget
		m.logSourceLabel = label
		m.dispatchAction(actionRequest{kind: actionStartLogs, target: hostTarget, logTarget: algebraic.Some(logTarget)})
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusStartingLogs, i18n.BoundStr("target", hostTarget))
	}
}

func (m Model) handleLogsKey() (tea.Model, tea.Cmd) {
	if m.activeView == ViewLogs {
		return m.openLogSourceModal(tuiform.LogSourceManualPath)
	}
	return m.triggerLogStream()
}

func (m Model) openLogSourceModal(mode tuiform.LogSourceMode) (tea.Model, tea.Cmd) {
	target := tuiview.PickStr(m.logsTarget, m.SelectedTarget())
	if target == "" {
		m.lastErr = i18n.E(i18n.KeyTUINoHostForLogs)
		return m, nil
	}
	defaultPath := defaultRemoteLogPath
	if strings.HasPrefix(m.logSourceLabel, "/") {
		defaultPath = m.logSourceLabel
	}
	m.logSourceModal.Open(target, defaultPath, mode)
	if mode == tuiform.LogSourceDockerContainer {
		m.logSourceModal.MarkDockerLoading()
		m.dispatchAction(actionRequest{kind: actionListDockerContainers, target: target})
	}
	return m, nil
}

func (m Model) handleViewSpecificKey(key string) (tea.Model, tea.Cmd) {
	switch m.activeView {
	case ViewHosts:
		m.handleHostsKey(key)
	case ViewMetrics:
		m.handleMetricsKey(key)
	case ViewLogs:
		return m.handleLogsViewKey(key)
	}
	return m, nil
}

func (m *Model) handleHostsKey(key string) {
	switch key {
	case "n":
		m.nodeForm.OpenCreate()
	case "e":
		m.openManagedHostModal(false)
	case "d":
		m.openManagedHostModal(true)
	case "ctrl+t":
		m.triggerHostProbe()
	case "space", " ":
		m.toggleCurrentNodeSelection()
	case "a":
		m.toggleSelectAllVisibleNodes()
	case "v":
		m.invertVisibleNodeSelection()
	case "g":
		m.openBatchTagModal()
	case "esc":
		if len(m.selectedNodes) > 0 {
			clear(m.selectedNodes)
			m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusSelectionUpdated, i18n.Int("count", 0))
		}
	}
}

func (m *Model) handleMetricsKey(key string) {
	switch key {
	case "p", "space", " ":
		m.metricsPaused = !m.metricsPaused
		if m.metricsPaused {
			m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusMetricsPaused)
		} else {
			m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusMetricsResumed)
		}
	case "o":
		m.metricsSortAsc = !m.metricsSortAsc
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusProcessSortOrder, i18n.Msg("order", i18n.NewMessage(tuiview.SortOrderKey(m.metricsSortAsc))))
	}
}

func (m Model) handleLogsViewKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "g":
		m.jumpTop()
	case "c":
		return m.openLogSourceModal(tuiform.LogSourceDockerContainer)
	case "f":
		m.logFilterOnly = !m.logFilterOnly
		m.logMatchCursor = 0
		m.logScroll = 0
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusLogsFilterToggled, i18n.Msg("state", i18n.NewMessage(tuiview.ToggleStateKey(m.logFilterOnly))))
	case "h":
		m.logHighlight = !m.logHighlight
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusLogsHighlightToggled, i18n.Msg("state", i18n.NewMessage(tuiview.ToggleStateKey(m.logHighlight))))
	case "n":
		m.stepLogSearchMatch(1)
	case "N":
		m.stepLogSearchMatch(-1)
	}
	return m, nil
}
