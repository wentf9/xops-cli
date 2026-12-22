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
	return m.modals.vault.Active() || m.modals.nodeForm.Active() || m.modals.confirm.Active() ||
		m.modals.batchTag.Active() || m.modals.profileBatch.Active() || m.modals.logSource.Active()
}

func (m Model) handleModalKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch {
	case m.modals.vault.Active():
		m.stepVaultModal(msg)
	case m.modals.nodeForm.Active():
		m.stepNodeForm(msg)
	case m.modals.confirm.Active():
		m.stepConfirmModal(msg)
	case m.modals.batchTag.Active():
		m.stepBatchTagModal(msg)
	case m.modals.profileBatch.Active():
		m.stepProfileBatchModal(msg)
	case m.modals.logSource.Active():
		m.stepLogSourceModal(msg)
	}
	return m, nil
}

func (m *Model) handleModalPaste(content string) {
	switch {
	case m.modals.vault.Active():
		m.modals.vault.HandlePaste(content)
	case m.modals.nodeForm.Active():
		m.modals.nodeForm.HandlePaste(content)
	case m.modals.confirm.Active():
		return
	case m.modals.batchTag.Active():
		m.modals.batchTag.HandlePaste(content)
	case m.modals.profileBatch.Active():
		m.modals.profileBatch.HandlePaste(content)
	case m.modals.logSource.Active():
		m.modals.logSource.HandlePaste(content)
	}
}

func (m *Model) stepVaultModal(msg tea.KeyPressMsg) {
	outcome, payload := m.modals.vault.HandleKey(msg)
	switch outcome {
	case tuiform.ModalSubmitted:
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusVaultUnlocking)
		req := actionRequest{
			kind:       actionVaultUnlockPassphrase,
			store:      m.modals.vault.Store(),
			passphrase: payload,
		}
		if err := m.dispatchActionChecked(req); err != nil {
			m.modals.vault.SetResult(err)
		}
	case tuiform.ModalSubmitKeyFile:
		clear(payload)
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusVaultUnlocking)
		if err := m.dispatchActionChecked(actionRequest{kind: actionVaultUnlockKeyFile, store: m.modals.vault.Store()}); err != nil {
			m.modals.vault.SetResult(err)
		}
	default:
		clear(payload)
	}
}

func (m *Model) stepNodeForm(msg tea.KeyPressMsg) {
	switch m.modals.nodeForm.HandleKey(msg) {
	case tuiform.ModalSubmitted:
		bundle, secretBytes, err := m.modals.nodeForm.BuildBundleWithSecret()
		if err != nil {
			clear(secretBytes)
			m.modals.nodeForm.MarkValidationErr(err)
			m.chrome.lastErr = err
			return
		}
		target := bundle.Node.ID().String()
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusSavingNode, i18n.BoundStr("target", target))
		req := actionRequest{
			kind:           actionUpsertNodeBundle,
			target:         target,
			enrollPassword: bundle.EnrollPassword,
			secretBytes:    secretBytes,
			bundle:         &bundle,
			expectedRev:    m.hosts.rev,
			formSeq:        m.modals.nodeForm.Seq(),
		}
		if err := m.dispatchActionChecked(req); err != nil {
			m.modals.nodeForm.SetSaveResult(err)
		}
	case tuiform.ModalProbeRequested:
		target := m.modals.nodeForm.ProbeTarget()
		if target == "" {
			err := i18n.E(i18n.KeyTUIErrNodeFormField, i18n.Str("field", "endpoint"))
			m.modals.nodeForm.SetProbeResult(i18n.NewMessage(i18n.KeyTUIStatusReady), err)
			return
		}
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusProbing, i18n.BoundStr("target", target))
		if err := m.dispatchActionChecked(actionRequest{kind: actionProbeShell, target: target}); err != nil {
			m.modals.nodeForm.SetProbeResult(i18n.NewMessage(i18n.KeyTUIStatusReady), err)
		}
	}
}

func (m *Model) stepConfirmModal(msg tea.KeyPressMsg) {
	if m.modals.confirm.HandleKey(msg) != tuiform.ModalSubmitted {
		return
	}
	if m.modals.confirm.IsBatch() {
		ids := m.modals.confirm.NodeIDs()
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusBatchDeleting, i18n.Int("count", len(ids)))
		if err := m.dispatchActionChecked(actionRequest{kind: actionBatchDeleteNodes, nodeIDs: ids, expectedRev: m.hosts.rev}); err != nil {
			m.modals.confirm.SetResult(err)
		}
		return
	}
	target := m.modals.confirm.NodeID()
	kind := actionDeleteNode
	m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusDeletingNode, i18n.BoundStr("target", target))
	if m.modals.confirm.IsHost() {
		kind = actionDeleteHost
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusDeletingHost, i18n.BoundStr("target", target))
	}
	if err := m.dispatchActionChecked(actionRequest{kind: kind, target: target, expectedRev: m.hosts.rev}); err != nil {
		m.modals.confirm.SetResult(err)
	}
}

func (m *Model) stepBatchTagModal(msg tea.KeyPressMsg) {
	if m.modals.batchTag.HandleKey(msg) != tuiform.ModalSubmitted {
		return
	}
	addTags, removeTags, err := m.modals.batchTag.ParseChanges()
	if err != nil {
		m.chrome.lastErr = err
		return
	}
	ids := m.modals.batchTag.NodeIDs()
	m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusBatchTagging, i18n.Int("count", len(ids)))
	if err := m.dispatchActionChecked(actionRequest{kind: actionBatchTag, nodeIDs: ids, addTags: addTags, removeTags: removeTags}); err != nil {
		m.modals.batchTag.SetResult(err)
	}
}

func (m *Model) stepProfileBatchModal(msg tea.KeyPressMsg) {
	if m.modals.profileBatch.HandleKey(msg) != tuiform.ModalSubmitted {
		return
	}
	profiles, err := m.modals.profileBatch.ParseProfiles()
	if err != nil {
		m.chrome.lastErr = err
		return
	}
	ids := m.modals.profileBatch.NodeIDs()
	isDetach := m.modals.profileBatch.IsDetach()
	kind := actionBatchAttachProfile
	clearIdent := m.modals.profileBatch.ClearIdentity()
	if isDetach {
		kind = actionBatchDetachProfile
		clearIdent = false
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusProfileBatchDetaching, i18n.Int("count", len(ids)))
	} else {
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusProfileBatchApplying, i18n.Int("count", len(ids)))
	}
	req := actionRequest{
		kind: kind, nodeIDs: ids, profileIDs: profiles,
		clearIdentity: clearIdent, expectedRev: m.hosts.rev,
	}
	if err := m.dispatchActionChecked(req); err != nil {
		m.modals.profileBatch.SetResult(err)
	}
}

func (m *Model) stepLogSourceModal(msg tea.KeyPressMsg) {
	switch m.modals.logSource.HandleKey(msg) {
	case tuiform.ModalReloadDocker:
		m.dispatchAction(actionRequest{kind: actionListDockerContainers, target: m.modals.logSource.Target()})
	case tuiform.ModalSubmitted:
		logTarget, label, err := m.modals.logSource.BuildTarget()
		if err != nil {
			m.chrome.lastErr = err
			return
		}
		hostTarget := m.modals.logSource.Target()
		m.modals.logSource.Close()
		m.chrome.activeView = ViewLogs
		m.logs.slot.target = hostTarget
		m.logs.sourceLabel = label
		m.dispatchAction(actionRequest{kind: actionStartLogs, target: hostTarget, logTarget: algebraic.Some(logTarget)})
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusStartingLogs, i18n.BoundStr("target", hostTarget))
	}
}

func (m Model) handleLogsKey() (tea.Model, tea.Cmd) {
	if m.chrome.activeView == ViewLogs {
		return m.openLogSourceModal(tuiform.LogSourceManualPath)
	}
	return m.triggerLogStream()
}

func (m Model) openLogSourceModal(mode tuiform.LogSourceMode) (tea.Model, tea.Cmd) {
	target := tuiview.PickStr(m.logs.slot.target, m.SelectedTarget())
	if target == "" {
		m.chrome.lastErr = i18n.E(i18n.KeyTUINoHostForLogs)
		return m, nil
	}
	defaultPath := defaultRemoteLogPath
	if strings.HasPrefix(m.logs.sourceLabel, "/") {
		defaultPath = m.logs.sourceLabel
	}
	m.modals.logSource.Open(target, defaultPath, mode)
	if mode == tuiform.LogSourceDockerContainer {
		m.modals.logSource.MarkDockerLoading()
		m.dispatchAction(actionRequest{kind: actionListDockerContainers, target: target})
	}
	return m, nil
}

func (m Model) handleViewSpecificKey(key string) (tea.Model, tea.Cmd) {
	switch m.chrome.activeView {
	case ViewHosts:
		m.handleHostsKey(key)
	case ViewMetrics:
		m.handleMetricsKey(key)
	case ViewLogs:
		return m.handleLogsViewKey(key)
	case ViewHelp:
		if key == "esc" {
			m.toggleHelpView()
		}
	}
	return m, nil
}

func (m *Model) toggleHelpView() {
	if m.chrome.activeView == ViewHelp {
		m.chrome.activeView = ViewHosts
		if m.chrome.prevView.IsValid() && m.chrome.prevView != ViewHelp {
			m.chrome.activeView = m.chrome.prevView
		}
		return
	}
	m.chrome.prevView, m.chrome.activeView = m.chrome.activeView, ViewHelp
}

func (m *Model) handleHostsKey(key string) {
	switch key {
	case "n":
		m.modals.nodeForm.OpenCreateWithOptions(m.hosts.options)
	case "e":
		m.openEditOrBindModal()
	case "d":
		m.openDeleteModal()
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
	case "P":
		m.openProfileBatchModal()
	case "esc":
		if len(m.hosts.selectedNodes) > 0 {
			clear(m.hosts.selectedNodes)
			m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusSelectionUpdated, i18n.Int("count", 0))
		}
	}
}

func (m *Model) handleMetricsKey(key string) {
	switch key {
	case "p", "space", " ":
		m.metrics.paused = !m.metrics.paused
		if m.metrics.paused {
			m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusMetricsPaused)
		} else {
			m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusMetricsResumed)
		}
	case "o":
		m.metrics.sortAsc = !m.metrics.sortAsc
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusProcessSortOrder, i18n.Msg("order", i18n.NewMessage(tuiview.SortOrderKey(m.metrics.sortAsc))))
	}
}

func (m Model) handleLogsViewKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "g":
		m.jumpTop()
	case "c":
		return m.openLogSourceModal(tuiform.LogSourceDockerContainer)
	case "f":
		m.logs.filterOnly = !m.logs.filterOnly
		m.logs.matchCursor = 0
		m.logs.scroll = 0
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusLogsFilterToggled, i18n.Msg("state", i18n.NewMessage(tuiview.ToggleStateKey(m.logs.filterOnly))))
	case "h":
		m.logs.highlight = !m.logs.highlight
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusLogsHighlightToggled, i18n.Msg("state", i18n.NewMessage(tuiview.ToggleStateKey(m.logs.highlight))))
	case "n":
		m.stepLogSearchMatch(1)
	case "N":
		m.stepLogSearchMatch(-1)
	}
	return m, nil
}
