package tui

import (
	"errors"
	"strings"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (m *Model) openManagedHostModal(isDelete bool) {
	item, ok := m.selectedHostItem()
	if !ok {
		m.chrome.lastErr = i18n.E(i18n.KeyTUIErrNoManagedNodeSelected)
		return
	}
	if item.IsStandaloneHost {
		m.chrome.lastErr = nil
		if isDelete {
			m.modals.confirm.OpenHost(tuiview.PickStr(item.HostID, item.NodeID))
			return
		}
		m.modals.nodeForm.OpenBindHost(item)
		return
	}
	if !item.CanMutate() {
		m.chrome.lastErr = i18n.E(i18n.KeyTUIErrNodeReadOnly, i18n.BoundStr("target", item.NodeID), i18n.BoundStr("origin", item.Origin))
		return
	}
	m.chrome.lastErr = nil
	if isDelete {
		m.modals.confirm.Open(item.NodeID)
		return
	}
	m.modals.nodeForm.OpenEdit(item)
}

func (m *Model) triggerHostProbe() {
	target := m.SelectedTarget()
	if target == "" {
		m.chrome.lastErr = i18n.E(i18n.KeyTUIErrNoManagedNodeSelected)
		return
	}
	m.chrome.lastErr = nil
	m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusProbing, i18n.BoundStr("target", target))
	m.dispatchAction(actionRequest{kind: actionProbeShell, target: target})
}

func (m *Model) toggleCurrentNodeSelection() {
	item, ok := m.selectedHostItem()
	if !ok || !item.CanMutate() {
		m.chrome.lastErr = i18n.E(i18n.KeyTUIErrNoManagedNodeSelected)
		return
	}
	m.ensureSelectedNodesMap()
	if m.hosts.selectedNodes[item.NodeID] {
		delete(m.hosts.selectedNodes, item.NodeID)
	} else {
		m.hosts.selectedNodes[item.NodeID] = true
	}
	m.chrome.lastErr = nil
	m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusSelectionUpdated, i18n.Int("count", len(m.hosts.selectedNodes)))
}

func (m *Model) toggleSelectAllVisibleNodes() {
	m.ensureSelectedNodesMap()
	if tuiform.ToggleSelectAllVisible(m.hosts.selectedNodes, m.filteredHosts()) {
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusSelectionUpdated, i18n.Int("count", len(m.hosts.selectedNodes)))
	}
}

func (m *Model) invertVisibleNodeSelection() {
	m.ensureSelectedNodesMap()
	tuiform.InvertVisibleSelection(m.hosts.selectedNodes, m.filteredHosts())
	m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusSelectionUpdated, i18n.Int("count", len(m.hosts.selectedNodes)))
}

func (m *Model) openBatchTagModal() {
	ids, err := m.resolveBatchTargetNodeIDs()
	if err != nil {
		m.chrome.lastErr = err
		return
	}
	m.chrome.lastErr = nil
	m.modals.batchTag.Open(ids)
}

func (m *Model) openProfileBatchModal() {
	ids, err := m.resolveBatchTargetNodeIDs()
	if err != nil {
		m.chrome.lastErr = err
		return
	}
	m.chrome.lastErr = nil
	m.modals.profileBatch.Open(ids)
}

func (m *Model) resolveBatchTargetNodeIDs() ([]string, error) {
	ids := m.SelectedNodeIDs()
	if len(ids) > 0 {
		return ids, nil
	}
	item, ok := m.selectedHostItem()
	if !ok || !item.CanMutate() {
		return nil, i18n.E(i18n.KeyTUIErrNoManagedNodeSelected)
	}
	return []string{item.NodeID}, nil
}

func (m *Model) triggerVaultLock() {
	m.chrome.lastErr = nil
	m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusVaultLocking)
	m.dispatchAction(actionRequest{kind: actionVaultLock})
}

func (m *Model) stepLogSearchMatch(delta int) {
	q := strings.TrimSpace(m.chrome.filterBar.Query())
	if q == "" {
		return
	}
	matches := tuiview.MatchingLogIndices(m.displayedLogs(), q)
	if len(matches) == 0 {
		m.logs.matchCursor = 0
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusLogsNoMatch, i18n.BoundStr("query", q))
		return
	}
	idx := m.logs.matchCursor - 1
	if m.logs.matchCursor <= 0 {
		idx = 0
		if delta < 0 {
			idx = len(matches) - 1
		}
	} else {
		idx = (idx + delta + len(matches)) % len(matches)
	}
	m.logs.matchCursor = idx + 1
	m.logs.scroll = matches[idx]
	m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusLogsMatchNav, i18n.Int("current", m.logs.matchCursor), i18n.Int("total", len(matches)))
}

func (m *Model) applyVaultOpResult(msg VaultOpResultMsg) {
	if msg.Op == VaultOpUnlock {
		m.modals.vault.SetResult(msg.Err)
	}
	if msg.Err != nil {
		key := i18n.KeyTUIErrVaultLock
		if msg.Op == VaultOpUnlock {
			key = i18n.KeyTUIErrVaultUnlock
		}
		m.chrome.lastErr = i18n.Wrap(msg.Err, key)
		return
	}
	m.chrome.lastErr = nil
	if msg.Op == VaultOpUnlock {
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusVaultUnlocked)
		return
	}
	m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusVaultLocked)
}

func (m *Model) applyNodeMutationResult(msg NodeMutationResultMsg) {
	committed := msg.Committed || msg.Err == nil
	refreshedOK := msg.Refreshed != nil && msg.Refreshed.Err == nil
	if refreshedOK {
		m.applyInventoryLoaded(*msg.Refreshed)
	}
	if msg.Kind == NodeMutationSave && msg.Seq > 0 && msg.Seq != m.modals.nodeForm.Seq() {
		if committed {
			m.hosts.rev = tuiform.SelectNextInventoryRev(m.hosts.rev, msg.Revision, refreshedOK)
		}
		return
	}
	modalErr := msg.Err
	if committed {
		modalErr = nil
	} else if msg.Kind == NodeMutationSave && errors.Is(msg.Err, engine.ErrVaultLocked) {
		modalErr = i18n.Wrap(msg.Err, i18n.KeyTUIErrNodeSaveVaultLocked)
	}
	if msg.Kind == NodeMutationSave {
		m.modals.nodeForm.SetSaveResult(modalErr)
	} else {
		m.modals.confirm.SetResult(modalErr)
	}
	if committed {
		m.hosts.rev = tuiform.SelectNextInventoryRev(m.hosts.rev, msg.Revision, refreshedOK)
		m.applyCommittedMutationStatus(msg)
	}
	if msg.Err != nil {
		m.chrome.lastErr = wrapNodeMutationErr(msg)
		return
	}
	m.chrome.lastErr = nil
}

func (m *Model) applyCommittedMutationStatus(msg NodeMutationResultMsg) {
	switch msg.Kind {
	case NodeMutationDelete:
		delete(m.hosts.selectedNodes, msg.Target)
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusNodeDeleted, i18n.BoundStr("target", msg.Target), i18n.BoundStr("rev", tuiview.PickStr(msg.Revision, "-")))
	case NodeMutationDeleteHost:
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusHostDeleted, i18n.BoundStr("target", msg.Target))
	default:
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusNodeSaved, i18n.BoundStr("target", msg.Target), i18n.BoundStr("rev", tuiview.PickStr(msg.Revision, "-")))
	}
}

func wrapNodeMutationErr(msg NodeMutationResultMsg) error {
	key := i18n.KeyTUIErrNodeSave
	switch msg.Kind {
	case NodeMutationDelete:
		key = i18n.KeyTUIErrNodeDelete
	case NodeMutationDeleteHost:
		key = i18n.KeyTUIErrHostDelete
	}
	return i18n.Wrap(msg.Err, key, i18n.BoundStr("target", msg.Target))
}

func (m *Model) applyProbeResult(msg ProbeResultMsg) {
	if msg.Err != nil {
		wrapped := i18n.Wrap(msg.Err, i18n.KeyTUIErrProbe, i18n.BoundStr("target", msg.Target))
		if m.modals.nodeForm.Active() {
			m.modals.nodeForm.SetProbeResult(i18n.NewMessage(i18n.KeyTUIStatusReady), wrapped)
		}
		m.chrome.lastErr = wrapped
		return
	}
	okMsg := i18n.NewMessage(
		i18n.KeyTUIStatusProbeOK,
		i18n.BoundStr("target", msg.Target),
		i18n.BoundStr("dialect", msg.Result.Dialect().String()),
		i18n.BoundStr("interp", msg.Result.Interpreter().String()),
		i18n.BoundStr("os", tuiview.PickStr(msg.Result.OSFamily(), "-")),
	)
	if m.modals.nodeForm.Active() {
		m.modals.nodeForm.SetProbeResult(okMsg, nil)
	}
	m.chrome.lastErr = nil
	m.chrome.statusMsg = okMsg
}

func (m *Model) applyBatchTagResult(msg BatchTagResultMsg) {
	if msg.Refreshed != nil && msg.Refreshed.Err == nil {
		m.applyInventoryLoaded(*msg.Refreshed)
	}
	m.modals.batchTag.SetResult(msg.Err)
	if msg.Err != nil {
		m.chrome.lastErr = i18n.Wrap(msg.Err, i18n.KeyTUIErrBatchTag)
	} else {
		m.chrome.lastErr = nil
		clear(m.hosts.selectedNodes)
	}
	m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusBatchTagDone, i18n.Int("ok", msg.Succeeded), i18n.Int("failed", msg.Failed))
}

func (m *Model) applyProfileBatchResult(msg ProfileBatchResultMsg) {
	if msg.Refreshed != nil && msg.Refreshed.Err == nil {
		m.applyInventoryLoaded(*msg.Refreshed)
	}
	m.modals.profileBatch.SetResult(msg.Err)
	if msg.Err != nil {
		m.chrome.lastErr = i18n.Wrap(msg.Err, i18n.KeyTUIErrProfileBatch)
		return
	}
	m.chrome.lastErr = nil
	clear(m.hosts.selectedNodes)
	if len(msg.Shadowed) > 0 {
		m.chrome.statusMsg = i18n.NewMessage(
			i18n.KeyTUIStatusProfileBatchShadowed,
			i18n.Int("updated", msg.Updated),
			i18n.Int("unchanged", msg.Unchanged),
			i18n.Int("shadowed", len(msg.Shadowed)),
		)
		return
	}
	m.chrome.statusMsg = i18n.NewMessage(
		i18n.KeyTUIStatusProfileBatchDone,
		i18n.Int("updated", msg.Updated),
		i18n.Int("unchanged", msg.Unchanged),
	)
}

func (m *Model) applyDockerContainers(msg DockerContainersMsg) {
	if msg.Err != nil {
		wrapped := i18n.Wrap(msg.Err, i18n.KeyTUIErrDockerList, i18n.BoundStr("target", msg.Target))
		m.modals.logSource.SetDockerResult(nil, wrapped)
		m.chrome.lastErr = wrapped
		return
	}
	m.modals.logSource.SetDockerResult(msg.Containers, nil)
	m.chrome.lastErr = nil
	m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusDockerLoaded, i18n.Int("count", len(msg.Containers)), i18n.BoundStr("target", msg.Target))
}

func (m *Model) ensureSelectedNodesMap() {
	if m.hosts.selectedNodes == nil {
		m.hosts.selectedNodes = make(map[string]bool)
	}
}
