package tui

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (c *workbenchController) handleManagedOpAction(ctx context.Context, req actionRequest, slots *streamSlots) {
	if c.cfg.Engine == nil {
		clear(req.passphrase)
		return
	}
	if slots.ops == nil {
		n, err := conc.NewNursery(ctx)
		if err != nil {
			clear(req.passphrase)
			return
		}
		slots.ops = n
	}
	if err := slots.ops.Go(func(opCtx context.Context) error {
		defer clear(req.passphrase)
		c.runManagedOp(opCtx, req)
		return nil
	}); err != nil {
		clear(req.passphrase)
	}
}

func (c *workbenchController) runManagedOp(ctx context.Context, req actionRequest) {
	switch req.kind {
	case actionVaultLock:
		c.runVaultLock(ctx, req.store)
	case actionVaultUnlockPassphrase:
		c.runVaultUnlockPassphrase(ctx, req.store, req.passphrase)
	case actionVaultUnlockKeyFile:
		c.runVaultUnlockKeyFile(ctx, req.store)
	case actionUpsertNodeBundle:
		c.runUpsertNodeBundle(ctx, req)
	case actionDeleteNode:
		c.runDeleteNode(ctx, req)
	case actionProbeShell:
		c.runProbeShell(ctx, req.target)
	case actionBatchTag:
		c.runBatchTag(ctx, req)
	case actionListDockerContainers:
		c.runListDockerContainers(ctx, req.target)
	}
}

func (c *workbenchController) runVaultLock(ctx context.Context, store string) {
	vc, ok := c.cfg.Engine.(VaultControlClient)
	if !ok {
		sendMsg(ctx, c.prog, VaultOpResultMsg{Op: VaultOpLock, Err: i18n.E(i18n.KeyTUIErrVaultControlUnsupported)})
		return
	}
	err := vc.VaultLock(ctx, engine.VaultOpRequest{Store: store})
	c.reportHaltedIfNeeded(ctx, err)
	sendMsg(ctx, c.prog, VaultOpResultMsg{Op: VaultOpLock, Err: err})
}

func (c *workbenchController) runVaultUnlockPassphrase(ctx context.Context, store string, raw []byte) {
	defer clear(raw)
	vc, ok := c.cfg.Engine.(VaultControlClient)
	if !ok {
		sendMsg(ctx, c.prog, VaultOpResultMsg{Op: VaultOpUnlock, Err: i18n.E(i18n.KeyTUIErrVaultControlUnsupported)})
		return
	}
	err := vc.VaultUnlockFromBytes(ctx, engine.VaultOpRequest{Store: store}, raw)
	c.reportHaltedIfNeeded(ctx, err)
	sendMsg(ctx, c.prog, VaultOpResultMsg{Op: VaultOpUnlock, Err: err})
}

func (c *workbenchController) runVaultUnlockKeyFile(ctx context.Context, store string) {
	vc, ok := c.cfg.Engine.(VaultControlClient)
	if !ok {
		sendMsg(ctx, c.prog, VaultOpResultMsg{Op: VaultOpUnlock, Err: i18n.E(i18n.KeyTUIErrVaultControlUnsupported)})
		return
	}
	err := vc.VaultUnlockWithKeyFile(ctx, engine.VaultOpRequest{Store: store})
	c.reportHaltedIfNeeded(ctx, err)
	sendMsg(ctx, c.prog, VaultOpResultMsg{Op: VaultOpUnlock, Err: err})
}

func (c *workbenchController) runUpsertNodeBundle(ctx context.Context, req actionRequest) {
	im, ok := c.cfg.Engine.(InventoryMutatorClient)
	if !ok || req.bundle == nil {
		sendMsg(ctx, c.prog, NodeMutationResultMsg{Kind: NodeMutationSave, Target: req.target, Err: i18n.E(i18n.KeyTUIErrInventoryMutUnsupported)})
		return
	}
	bundle, err := c.resolveMergedNodeBundle(ctx, *req.bundle)
	if err != nil {
		c.reportHaltedIfNeeded(ctx, err)
		sendMsg(ctx, c.prog, NodeMutationResultMsg{Kind: NodeMutationSave, Target: req.target, Err: err})
		return
	}
	var renameFrom algebraic.Option[inventory.NodeID]
	if origID, ok := bundle.OrigNodeID.Get(); ok && !origID.Equal(bundle.Node.ID()) {
		renameFrom = algebraic.Some(origID)
	}
	res, err := im.UpsertManagedNodeBundle(ctx, engine.UpsertManagedNodeBundleRequest{
		Host:                  bundle.Host,
		Identity:              bundle.Identity,
		Node:                  bundle.Node,
		RenameFrom:            renameFrom,
		CascadeReferences:     true,
		PruneOrphanedEntities: bundle.IsEdit,
		ExpectedRevision:      tuiform.ParseOptionalRevision(req.expectedRev),
		ScopeSummary:          "tui upsert managed node " + req.target,
	})
	c.reportHaltedIfNeeded(ctx, err)
	if err != nil {
		sendMsg(ctx, c.prog, NodeMutationResultMsg{Kind: NodeMutationSave, Target: req.target, Err: err})
		if errors.Is(err, engine.ErrRevisionConflict) {
			c.refreshInventory(ctx)
		}
		return
	}
	sendMsg(ctx, c.prog, NodeMutationResultMsg{Kind: NodeMutationSave, Target: req.target, Revision: res.Revision().String()})
	c.refreshInventory(ctx)
}

func (c *workbenchController) resolveMergedNodeBundle(ctx context.Context, edited tuiform.NodeBundle) (tuiform.NodeBundle, error) {
	if !edited.IsEdit {
		return edited, nil
	}
	// 无 InventorySnapshotClient 时直接沿用 NodeForm 产出的 edited（已保留 OriginOpenSSHDerived 等持久化来源）。
	sc, ok := c.cfg.Engine.(InventorySnapshotClient)
	if !ok {
		return edited, nil
	}
	snap, err := sc.GetInventorySnapshot(ctx, engine.InventoryQueryRequest{})
	if err != nil {
		return tuiform.NodeBundle{}, err
	}
	return tuiform.MergeEditedNodeBundle(edited, snap.Graph())
}

func (c *workbenchController) runDeleteNode(ctx context.Context, req actionRequest) {
	im, ok := c.cfg.Engine.(InventoryMutatorClient)
	if !ok {
		sendMsg(ctx, c.prog, NodeMutationResultMsg{Kind: NodeMutationDelete, Target: req.target, Err: i18n.E(i18n.KeyTUIErrInventoryMutUnsupported)})
		return
	}
	res, err := im.DeleteNode(ctx, engine.DeleteAssetRequest{
		ID:               req.target,
		ExpectedRevision: tuiform.ParseOptionalRevision(req.expectedRev),
		ScopeSummary:     "tui delete node " + req.target,
	})
	c.reportHaltedIfNeeded(ctx, err)
	if err != nil {
		sendMsg(ctx, c.prog, NodeMutationResultMsg{Kind: NodeMutationDelete, Target: req.target, Err: err})
		if errors.Is(err, engine.ErrRevisionConflict) {
			c.refreshInventory(ctx)
		}
		return
	}
	sendMsg(ctx, c.prog, NodeMutationResultMsg{Kind: NodeMutationDelete, Target: req.target, Revision: res.Revision().String()})
	c.refreshInventory(ctx)
}

func (c *workbenchController) runProbeShell(ctx context.Context, target string) {
	im, ok := c.cfg.Engine.(InventoryMutatorClient)
	if !ok {
		sendMsg(ctx, c.prog, ProbeResultMsg{Target: target, Err: i18n.E(i18n.KeyTUIErrInventoryMutUnsupported)})
		return
	}
	res, err := im.ProbeShell(ctx, engine.ProbeShellRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{
			TargetSpec:          target,
			CLIOptions:          c.cfg.CLIOptions,
			AllowDNSResolve:     true,
			AllowFullAdHocTier4: true,
		}},
	})
	c.reportHaltedIfNeeded(ctx, err)
	sendMsg(ctx, c.prog, ProbeResultMsg{Target: target, Result: res, Err: err})
}

func (c *workbenchController) runBatchTag(ctx context.Context, req actionRequest) {
	im, ok := c.cfg.Engine.(InventoryMutatorClient)
	if !ok {
		sendMsg(ctx, c.prog, BatchTagResultMsg{Failed: len(req.nodeIDs), Err: i18n.E(i18n.KeyTUIErrInventoryMutUnsupported)})
		return
	}
	nodes, curRev, err := c.fetchNodesForBatchTag(ctx)
	if err != nil {
		c.reportHaltedIfNeeded(ctx, err)
		sendMsg(ctx, c.prog, BatchTagResultMsg{Failed: len(req.nodeIDs), Err: err})
		return
	}
	byID := make(map[string]inventory.Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID().String()] = n
	}
	succeeded, failed, firstErr := c.applyBatchTagLoop(ctx, im, byID, req, curRev)
	sendMsg(ctx, c.prog, BatchTagResultMsg{Succeeded: succeeded, Failed: failed, Err: firstErr})
	if succeeded > 0 {
		c.refreshInventory(ctx)
	}
}

func (c *workbenchController) applyBatchTagLoop(
	ctx context.Context,
	im InventoryMutatorClient,
	byID map[string]inventory.Node,
	req actionRequest,
	curRev engine.Revision,
) (succeeded, failed int, firstErr error) {
	for idx, id := range req.nodeIDs {
		if cErr := ctx.Err(); cErr != nil {
			failed += len(req.nodeIDs) - idx
			return succeeded, failed, pickFirstErr(firstErr, cErr)
		}
		nextRev, uErr := c.updateSingleNodeTags(ctx, im, byID, id, req.addTags, req.removeTags, curRev)
		if uErr == nil {
			succeeded++
			if nextRev.IsValid() {
				curRev = nextRev
			}
			continue
		}
		c.reportHaltedIfNeeded(ctx, uErr)
		failed++
		firstErr = pickFirstErr(firstErr, uErr)
		if errors.Is(uErr, engine.ErrEngineHalted) || ctx.Err() != nil {
			failed += len(req.nodeIDs) - idx - 1
			return succeeded, failed, firstErr
		}
	}
	return succeeded, failed, firstErr
}

func pickFirstErr(cur, next error) error {
	if cur != nil {
		return cur
	}
	return next
}

func (c *workbenchController) fetchNodesForBatchTag(ctx context.Context) ([]inventory.Node, engine.Revision, error) {
	var zeroRev engine.Revision
	q := engine.InventoryQueryRequest{}
	if sc, ok := c.cfg.Engine.(InventorySnapshotClient); ok {
		snap, err := sc.GetInventorySnapshot(ctx, q)
		if err != nil {
			return nil, zeroRev, err
		}
		return snap.Graph().Nodes(), snap.Revision(), nil
	}
	return c.cfg.Engine.ListNodes(ctx, q)
}

func (c *workbenchController) updateSingleNodeTags(
	ctx context.Context,
	im InventoryMutatorClient,
	byID map[string]inventory.Node,
	nodeID string,
	addTags, removeTags []inventory.Tag,
	curRev engine.Revision,
) (engine.Revision, error) {
	var zeroRev engine.Revision
	orig, ok := byID[nodeID]
	if !ok || !orig.OriginKind().IsPersistedInventory() {
		return zeroRev, i18n.E(i18n.KeyTUIErrNodeReadOnly, i18n.BoundStr("target", nodeID), i18n.Str("origin", "unmanaged"))
	}
	updated, err := tuiform.CloneNodeWithTagChanges(orig, addTags, removeTags)
	if err != nil {
		return zeroRev, err
	}
	var exp algebraic.Option[engine.Revision]
	if curRev.IsValid() {
		exp = algebraic.Some(curRev)
	}
	res, err := im.UpdateNode(ctx, engine.NodeMutationRequest{Node: updated, ExpectedRevision: exp, ScopeSummary: "tui batch tag " + nodeID})
	if err != nil {
		return zeroRev, err
	}
	return res.Revision(), nil
}

func (c *workbenchController) runListDockerContainers(ctx context.Context, target string) {
	dc, ok := c.cfg.Engine.(DockerContainerClient)
	if !ok {
		sendMsg(ctx, c.prog, DockerContainersMsg{Target: target, Err: i18n.E(i18n.KeyTUIErrDockerListUnsupported)})
		return
	}
	res, err := dc.ListDockerContainers(ctx, engine.ListDockerContainersRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{
			TargetSpec:          target,
			CLIOptions:          c.cfg.CLIOptions,
			AllowDNSResolve:     true,
			AllowFullAdHocTier4: true,
		}},
	})
	c.reportHaltedIfNeeded(ctx, err)
	if err != nil {
		sendMsg(ctx, c.prog, DockerContainersMsg{Target: target, Err: err})
		return
	}
	sendMsg(ctx, c.prog, DockerContainersMsg{Target: target, Containers: res.Containers()})
}

func (c *workbenchController) reportHaltedIfNeeded(ctx context.Context, err error) {
	if err != nil && errors.Is(err, engine.ErrEngineHalted) {
		sendMsg(ctx, c.prog, HaltedStateMsg{Err: err})
	}
}
