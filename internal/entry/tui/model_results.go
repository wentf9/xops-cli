package tui

import (
	"strings"

	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (m *Model) openManagedHostModal(isDelete bool) {
	item, ok := m.selectedHostItem()
	if !ok {
		m.lastErr = i18n.E(i18n.KeyTUIErrNoManagedNodeSelected)
		return
	}
	if !item.CanMutate() {
		m.lastErr = i18n.E(i18n.KeyTUIErrNodeReadOnly, i18n.BoundStr("target", item.NodeID), i18n.BoundStr("origin", item.Origin))
		return
	}
	m.lastErr = nil
	if isDelete {
		m.confirmModal.Open(item.NodeID)
		return
	}
	m.nodeForm.OpenEdit(item)
}

func (m *Model) triggerHostProbe() {
	target := m.SelectedTarget()
	if target == "" {
		m.lastErr = i18n.E(i18n.KeyTUIErrNoManagedNodeSelected)
		return
	}
	m.lastErr = nil
	m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusProbing, i18n.BoundStr("target", target))
	m.dispatchAction(actionRequest{kind: actionProbeShell, target: target})
}

func (m *Model) toggleCurrentNodeSelection() {
	item, ok := m.selectedHostItem()
	if !ok || !item.CanMutate() {
		m.lastErr = i18n.E(i18n.KeyTUIErrNoManagedNodeSelected)
		return
	}
	m.ensureSelectedNodesMap()
	if m.selectedNodes[item.NodeID] {
		delete(m.selectedNodes, item.NodeID)
	} else {
		m.selectedNodes[item.NodeID] = true
	}
	m.lastErr = nil
	m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusSelectionUpdated, i18n.Int("count", len(m.selectedNodes)))
}

func (m *Model) toggleSelectAllVisibleNodes() {
	m.ensureSelectedNodesMap()
	visible := m.filteredHosts()
	allSelected, managedCount := true, 0
	for _, h := range visible {
		if !h.CanMutate() {
			continue
		}
		managedCount++
		if !m.selectedNodes[h.NodeID] {
			allSelected = false
		}
	}
	if managedCount == 0 {
		return
	}
	for _, h := range visible {
		if !h.CanMutate() {
			continue
		}
		if allSelected {
			delete(m.selectedNodes, h.NodeID)
		} else {
			m.selectedNodes[h.NodeID] = true
		}
	}
	m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusSelectionUpdated, i18n.Int("count", len(m.selectedNodes)))
}

func (m *Model) invertVisibleNodeSelection() {
	m.ensureSelectedNodesMap()
	for _, h := range m.filteredHosts() {
		if !h.CanMutate() {
			continue
		}
		if m.selectedNodes[h.NodeID] {
			delete(m.selectedNodes, h.NodeID)
		} else {
			m.selectedNodes[h.NodeID] = true
		}
	}
	m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusSelectionUpdated, i18n.Int("count", len(m.selectedNodes)))
}

func (m *Model) openBatchTagModal() {
	ids := m.SelectedNodeIDs()
	if len(ids) == 0 {
		item, ok := m.selectedHostItem()
		if !ok || !item.CanMutate() {
			m.lastErr = i18n.E(i18n.KeyTUIErrNoManagedNodeSelected)
			return
		}
		ids = []string{item.NodeID}
	}
	m.lastErr = nil
	m.batchTagModal.Open(ids)
}

func (m *Model) triggerVaultLock() {
	m.lastErr = nil
	m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusVaultLocking)
	m.dispatchAction(actionRequest{kind: actionVaultLock})
}

func (m *Model) stepLogSearchMatch(delta int) {
	q := strings.TrimSpace(m.filterQuery)
	if q == "" {
		return
	}
	matches := tuiview.MatchingLogIndices(m.displayedLogs(), q)
	if len(matches) == 0 {
		m.logMatchCursor = 0
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusLogsNoMatch, i18n.BoundStr("query", q))
		return
	}
	idx := m.logMatchCursor - 1
	if m.logMatchCursor <= 0 {
		idx = 0
		if delta < 0 {
			idx = len(matches) - 1
		}
	} else {
		idx = (idx + delta + len(matches)) % len(matches)
	}
	m.logMatchCursor = idx + 1
	m.logScroll = matches[idx]
	m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusLogsMatchNav, i18n.Int("current", m.logMatchCursor), i18n.Int("total", len(matches)))
}

func (m *Model) applyVaultOpResult(msg VaultOpResultMsg) {
	if msg.Op == VaultOpUnlock {
		m.vaultModal.SetResult(msg.Err)
	}
	if msg.Err != nil {
		key := i18n.KeyTUIErrVaultLock
		if msg.Op == VaultOpUnlock {
			key = i18n.KeyTUIErrVaultUnlock
		}
		m.lastErr = i18n.Wrap(msg.Err, key)
		return
	}
	m.lastErr = nil
	if msg.Op == VaultOpUnlock {
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusVaultUnlocked)
		return
	}
	m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusVaultLocked)
}

func (m *Model) applyNodeMutationResult(msg NodeMutationResultMsg) {
	if msg.Kind == NodeMutationSave {
		m.nodeForm.SetSaveResult(msg.Err)
	} else {
		m.confirmModal.SetResult(msg.Err)
	}
	if msg.Err != nil {
		key := i18n.KeyTUIErrNodeSave
		if msg.Kind == NodeMutationDelete {
			key = i18n.KeyTUIErrNodeDelete
		}
		m.lastErr = i18n.Wrap(msg.Err, key, i18n.BoundStr("target", msg.Target))
		return
	}
	m.lastErr = nil
	if msg.Revision != "" {
		m.inventoryRev = msg.Revision
	}
	if msg.Kind == NodeMutationDelete {
		delete(m.selectedNodes, msg.Target)
		m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusNodeDeleted, i18n.BoundStr("target", msg.Target), i18n.BoundStr("rev", tuiview.PickStr(msg.Revision, "-")))
		return
	}
	m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusNodeSaved, i18n.BoundStr("target", msg.Target), i18n.BoundStr("rev", tuiview.PickStr(msg.Revision, "-")))
}

func (m *Model) applyProbeResult(msg ProbeResultMsg) {
	if msg.Err != nil {
		wrapped := i18n.Wrap(msg.Err, i18n.KeyTUIErrProbe, i18n.BoundStr("target", msg.Target))
		if m.nodeForm.Active() {
			m.nodeForm.SetProbeResult(i18n.NewMessage(i18n.KeyTUIStatusReady), wrapped)
		}
		m.lastErr = wrapped
		return
	}
	okMsg := i18n.NewMessage(
		i18n.KeyTUIStatusProbeOK,
		i18n.BoundStr("target", msg.Target),
		i18n.BoundStr("dialect", msg.Result.Dialect().String()),
		i18n.BoundStr("interp", msg.Result.Interpreter().String()),
		i18n.BoundStr("os", tuiview.PickStr(msg.Result.OSFamily(), "-")),
	)
	if m.nodeForm.Active() {
		m.nodeForm.SetProbeResult(okMsg, nil)
	}
	m.lastErr = nil
	m.statusMsg = okMsg
}

func (m *Model) applyBatchTagResult(msg BatchTagResultMsg) {
	m.batchTagModal.SetResult(msg.Err)
	if msg.Err != nil {
		m.lastErr = i18n.Wrap(msg.Err, i18n.KeyTUIErrBatchTag)
	} else {
		m.lastErr = nil
		clear(m.selectedNodes)
	}
	m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusBatchTagDone, i18n.Int("ok", msg.Succeeded), i18n.Int("failed", msg.Failed))
}

func (m *Model) applyDockerContainers(msg DockerContainersMsg) {
	if msg.Err != nil {
		wrapped := i18n.Wrap(msg.Err, i18n.KeyTUIErrDockerList, i18n.BoundStr("target", msg.Target))
		m.logSourceModal.SetDockerResult(nil, wrapped)
		m.lastErr = wrapped
		return
	}
	m.logSourceModal.SetDockerResult(msg.Containers, nil)
	m.lastErr = nil
	m.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusDockerLoaded, i18n.Int("count", len(msg.Containers)), i18n.BoundStr("target", msg.Target))
}

func (m *Model) ensureSelectedNodesMap() {
	if m.selectedNodes == nil {
		m.selectedNodes = make(map[string]bool)
	}
}
