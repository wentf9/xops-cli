package tui

import (
	"errors"
	"strings"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (m *Model) openEditOrBindModal() {
	item, ok := m.selectedHostItem()
	if !ok {
		m.chrome.lastErr = i18n.E(i18n.KeyTUIErrNoManagedNodeSelected)
		return
	}
	if item.IsStandaloneHost {
		m.chrome.lastErr = nil
		m.modals.nodeForm.OpenBindHostWithOptions(item, m.hosts.options)
		return
	}
	if !item.CanMutate() {
		m.chrome.lastErr = i18n.E(i18n.KeyTUIErrNodeReadOnly, i18n.BoundStr("target", item.NodeID), i18n.BoundStr("origin", item.Origin))
		return
	}
	m.chrome.lastErr = nil
	m.modals.nodeForm.OpenEditWithOptions(item, m.hosts.options)
}

func (m *Model) openDeleteModal() {
	if ids := m.SelectedNodeIDs(); len(ids) > 0 {
		m.chrome.lastErr = nil
		m.modals.confirm.OpenNodes(ids)
		return
	}
	item, ok := m.selectedHostItem()
	if !ok {
		m.chrome.lastErr = i18n.E(i18n.KeyTUIErrNoManagedNodeSelected)
		return
	}
	if item.IsStandaloneHost {
		m.chrome.lastErr = nil
		m.modals.confirm.OpenHost(tuiview.PickStr(item.HostID, item.NodeID))
		return
	}
	if !item.CanMutate() {
		m.chrome.lastErr = i18n.E(i18n.KeyTUIErrNodeReadOnly, i18n.BoundStr("target", item.NodeID), i18n.BoundStr("origin", item.Origin))
		return
	}
	m.chrome.lastErr = nil
	m.modals.confirm.Open(item.NodeID)
}

func (m *Model) triggerHostProbe() {
	if ids := m.SelectedNodeIDs(); len(ids) > 0 {
		m.chrome.lastErr = nil
		if len(ids) == 1 {
			m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusProbing, i18n.BoundStr("target", ids[0]))
			m.dispatchAction(actionRequest{kind: actionProbeShell, target: ids[0]})
			return
		}
		m.chrome.statusMsg = i18n.NewMessage(i18n.KeyTUIStatusBatchProbing, i18n.Int("count", len(ids)))
		m.dispatchAction(actionRequest{kind: actionBatchProbeShell, nodeIDs: ids})
		return
	}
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
	targets := m.hostItemsByNodeIDs(ids)
	m.modals.batchTag.OpenWithOptions(
		ids,
		tuiform.BuildBatchTagAddChoices(m.hosts.options.Tags, targets),
		tuiform.BuildBatchTagRemoveChoices(targets),
	)
}

func (m *Model) openProfileBatchModal() {
	ids, err := m.resolveBatchTargetNodeIDs()
	if err != nil {
		m.chrome.lastErr = err
		return
	}
	m.chrome.lastErr = nil
	targets := m.hostItemsByNodeIDs(ids)
	m.modals.profileBatch.OpenWithOptions(
		ids,
		tuiform.BuildBatchProfileChoices(m.hosts.options.Profiles, targets, false),
		tuiform.BuildBatchProfileChoices(m.hosts.options.Profiles, targets, true),
	)
}

func (m *Model) hostItemsByNodeIDs(ids []string) []HostItem {
	if len(ids) == 0 || len(m.hosts.items) == 0 {
		return nil
	}
	wanted := make(map[string]bool, len(ids))
	for _, id := range ids {
		wanted[id] = true
	}
	out := make([]HostItem, 0, len(ids))
	for _, item := range m.hosts.items {
		if item.CanMutate() && wanted[item.NodeID] {
			out = append(out, item)
		}
	}
	return out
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

func (m *Model) applyBatchDeleteResult(msg BatchDeleteResultMsg) {
	committed := msg.Committed || (msg.Err == nil && len(msg.DeletedIDs) > 0)
	refreshedOK := msg.Refreshed != nil && msg.Refreshed.Err == nil
	if refreshedOK {
		m.applyInventoryLoaded(*msg.Refreshed)
	}
	for _, id := range msg.DeletedIDs {
		delete(m.hosts.selectedNodes, id)
	}
	if committed || len(msg.DeletedIDs) > 0 {
		m.hosts.rev = tuiform.SelectNextInventoryRev(m.hosts.rev, msg.Revision, refreshedOK)
		m.modals.confirm.SetResult(nil)
		if committed {
			m.chrome.statusMsg = i18n.NewMessage(
				i18n.KeyTUIStatusBatchDeleted,
				i18n.Int("count", len(msg.DeletedIDs)),
				i18n.BoundStr("rev", tuiview.PickStr(msg.Revision, "-")),
			)
		} else {
			m.chrome.statusMsg = i18n.NewMessage(
				i18n.KeyTUIStatusBatchDeletePart,
				i18n.Int("ok", len(msg.DeletedIDs)),
				i18n.Int("failed", msg.FailedCount),
			)
		}
	} else {
		m.modals.confirm.SetResult(msg.Err)
	}
	if msg.Err != nil {
		m.chrome.lastErr = i18n.Wrap(msg.Err, i18n.KeyTUIErrBatchDelete)
		return
	}
	m.chrome.lastErr = nil
}

func (m *Model) applyBatchProbeResult(msg BatchProbeResultMsg) {
	m.chrome.statusMsg = i18n.NewMessage(
		i18n.KeyTUIStatusBatchProbeDone,
		i18n.Int("ok", msg.Succeeded),
		i18n.Int("failed", msg.Failed),
	)
	if msg.Err != nil {
		m.chrome.lastErr = i18n.Wrap(
			msg.Err,
			i18n.KeyTUIErrBatchProbe,
			i18n.Int("failed", msg.Failed),
			i18n.BoundStr("target", tuiview.PickStr(msg.FirstFailed, "-")),
		)
		return
	}
	m.chrome.lastErr = nil
}

func (m *Model) applyProfileBatchResult(msg ProfileBatchResultMsg) {
	if msg.Refreshed != nil && msg.Refreshed.Err == nil {
		m.applyInventoryLoaded(*msg.Refreshed)
	}
	m.modals.profileBatch.SetResult(msg.Err)
	if msg.Err != nil {
		errKey := i18n.KeyTUIErrProfileBatch
		if msg.IsDetach {
			errKey = i18n.KeyTUIErrProfileBatchDetach
		}
		m.chrome.lastErr = i18n.Wrap(msg.Err, errKey)
		return
	}
	m.chrome.lastErr = nil
	clear(m.hosts.selectedNodes)
	if msg.IsDetach {
		m.chrome.statusMsg = i18n.NewMessage(
			i18n.KeyTUIStatusProfileBatchDetached,
			i18n.Int("updated", msg.Updated),
			i18n.Int("unchanged", msg.Unchanged),
		)
		return
	}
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
