package tui

import (
	"cmp"
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (c *workbenchController) handleManagedOpAction(ctx context.Context, req actionRequest, slots *streamSlots) {
	if !c.cfg.hasAnyBackend() {
		clear(req.passphrase)
		clear(req.secretBytes)
		return
	}
	if slots.ops == nil {
		n, err := conc.NewNursery(ctx)
		if err != nil {
			clear(req.passphrase)
			clear(req.secretBytes)
			return
		}
		slots.ops = n
	}
	if err := slots.ops.Go(func(opCtx context.Context) error {
		defer clear(req.passphrase)
		defer clear(req.secretBytes)
		c.runManagedOp(opCtx, req)
		return nil
	}); err != nil {
		clear(req.passphrase)
		clear(req.secretBytes)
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
	case actionDeleteHost:
		c.runDeleteHost(ctx, req)
	case actionProbeShell:
		c.runProbeShell(ctx, req.target)
	case actionBatchTag:
		c.runBatchTag(ctx, req)
	case actionBatchAttachProfile:
		c.runBatchAttachProfile(ctx, req)
	case actionListDockerContainers:
		c.runListDockerContainers(ctx, req.target)
	}
}

func (c *workbenchController) runVaultOp(ctx context.Context, op VaultOpKind, fn func(VaultControlClient) error) {
	vc := c.cfg.Vault
	if vc == nil {
		sendMsg(ctx, c.prog, VaultOpResultMsg{Op: op, Err: i18n.E(i18n.KeyTUIErrVaultControlUnsupported)})
		return
	}
	err := fn(vc)
	c.reportHaltedIfNeeded(ctx, err)
	sendMsg(ctx, c.prog, VaultOpResultMsg{Op: op, Err: err})
}

func (c *workbenchController) runVaultLock(ctx context.Context, store string) {
	c.runVaultOp(ctx, VaultOpLock, func(vc VaultControlClient) error { return vc.VaultLock(ctx, engine.VaultOpRequest{Store: store}) })
}

func (c *workbenchController) runVaultUnlockPassphrase(ctx context.Context, store string, raw []byte) {
	defer clear(raw)
	c.runVaultOp(ctx, VaultOpUnlock, func(vc VaultControlClient) error {
		return vc.VaultUnlockFromBytes(ctx, engine.VaultOpRequest{Store: store}, raw)
	})
}

func (c *workbenchController) runVaultUnlockKeyFile(ctx context.Context, store string) {
	c.runVaultOp(ctx, VaultOpUnlock, func(vc VaultControlClient) error {
		return vc.VaultUnlockWithKeyFile(ctx, engine.VaultOpRequest{Store: store})
	})
}

func (c *workbenchController) runUpsertNodeBundle(ctx context.Context, req actionRequest) {
	if req.enrollPassword {
		c.runUpsertPasswordNodeBundle(ctx, req)
		return
	}
	im := c.cfg.InventoryMutator
	if im == nil || req.bundle == nil {
		c.sendMutationErr(ctx, NodeMutationSave, req.target, req.formSeq, i18n.E(i18n.KeyTUIErrInventoryMutUnsupported))
		return
	}
	bundle, err := c.resolveMergedNodeBundle(ctx, *req.bundle)
	if err != nil {
		c.reportHaltedIfNeeded(ctx, err)
		c.sendMutationErr(ctx, NodeMutationSave, req.target, req.formSeq, err)
		return
	}
	upsertReq, err := tuiform.BuildUpsertBundleRequest(bundle, req.target, req.expectedRev)
	if err != nil {
		c.sendMutationErr(ctx, NodeMutationSave, req.target, req.formSeq, err)
		return
	}
	res, err := im.UpsertManagedNodeBundle(ctx, upsertReq)
	c.finishAssetMutation(ctx, NodeMutationSave, req.target, req.formSeq, res, err)
}

func (c *workbenchController) runUpsertPasswordNodeBundle(ctx context.Context, req actionRequest) {
	defer clear(req.secretBytes)
	vs := c.cfg.VaultSaga
	if vs == nil || req.bundle == nil {
		c.sendMutationErr(ctx, NodeMutationSave, req.target, req.formSeq, i18n.E(i18n.KeyTUIErrVaultControlUnsupported))
		return
	}
	if len(req.secretBytes) == 0 {
		c.sendMutationErr(ctx, NodeMutationSave, req.target, req.formSeq, i18n.E(i18n.KeyTUIErrNodePasswordEmpty))
		return
	}
	expRev, err := tuiform.ParseOptionalRevision(req.expectedRev)
	if err != nil {
		c.sendMutationErr(ctx, NodeMutationSave, req.target, req.formSeq, err)
		return
	}
	bundle := *req.bundle
	placeholderAuth := inventory.NewAuthPasswordPrompt()
	// Both callbacks derive plans purely from snap.Graph() without re-entering inventory APIs.
	sagaReq := engine.VaultSagaRequest{
		NodeID:           req.target,
		TargetStore:      vs.DefaultVaultStore(),
		ExpectedRevision: expRev,
		Action:           "tui_node_password_enroll",
		ScopeSummary:     "tui upsert password node " + req.target,
		ResolveOldRefs: func(_ context.Context, snap engine.InventorySnapshot) (algebraic.Option[secret.Ref], []secret.Ref, error) {
			if !snap.IsValid() {
				return algebraic.None[secret.Ref](), nil, inventory.ErrInvalidGraph
			}
			_, oldRefs, pErr := tuiform.PlanPasswordNodeBundleGraph(snap.Graph(), bundle, placeholderAuth)
			if pErr != nil {
				return algebraic.None[secret.Ref](), nil, pErr
			}
			if len(oldRefs) == 0 {
				return algebraic.None[secret.Ref](), nil, nil
			}
			return algebraic.Some(oldRefs[0]), oldRefs[1:], nil
		},
		MutateGraph: func(_ context.Context, snap engine.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
			if !snap.IsValid() {
				return algebraic.Zero[inventory.Graph](), inventory.ErrInvalidGraph
			}
			pwAuth, aErr := inventory.NewAuthPassword(newRef)
			if aErr != nil {
				return algebraic.Zero[inventory.Graph](), aErr
			}
			nextGraph, _, pErr := tuiform.PlanPasswordNodeBundleGraph(snap.Graph(), bundle, pwAuth)
			return nextGraph, pErr
		},
	}
	res, err := vs.ExecuteVaultSagaFromBytes(ctx, sagaReq, req.secretBytes)
	c.finishPasswordSagaMutation(ctx, req.target, req.formSeq, res, err)
}

func (c *workbenchController) finishPasswordSagaMutation(
	ctx context.Context,
	target string,
	formSeq uint64,
	res engine.SagaResult,
	err error,
) {
	c.reportHaltedIfNeeded(ctx, err)
	committed := err == nil ||
		res.StateKind() == fsm.VaultSagaKindCompleted ||
		res.IsUncertainDurability() ||
		res.IsFailedUncertain()
	var rev string
	if r, ok := res.Revision().Get(); ok && r.IsValid() {
		rev = r.String()
	}
	var refreshed *InventoryLoadedMsg
	if committed || errors.Is(err, engine.ErrRevisionConflict) {
		loaded := c.loadInventoryMsg(ctx)
		refreshed = &loaded
	}
	sendMsg(ctx, c.prog, NodeMutationResultMsg{
		Kind: NodeMutationSave, Target: target, Revision: rev, Seq: formSeq,
		Committed: committed, Refreshed: refreshed, Err: err,
	})
}

func (c *workbenchController) sendMutationErr(ctx context.Context, kind NodeMutationKind, target string, seq uint64, err error) {
	sendMsg(ctx, c.prog, NodeMutationResultMsg{Kind: kind, Target: target, Seq: seq, Err: err})
}

func (c *workbenchController) resolveMergedNodeBundle(ctx context.Context, edited tuiform.NodeBundle) (tuiform.NodeBundle, error) {
	sc := c.cfg.InventorySnap
	if sc == nil {
		return edited, nil
	}
	snap, err := sc.GetInventorySnapshot(ctx, engine.InventoryQueryRequest{})
	if err != nil {
		return tuiform.NodeBundle{}, err
	}
	return tuiform.MergeNodeBundle(edited, snap.Graph())
}

func (c *workbenchController) runDeleteNode(ctx context.Context, req actionRequest) {
	im := c.cfg.InventoryMutator
	if im == nil {
		c.sendMutationErr(ctx, NodeMutationDelete, req.target, 0, i18n.E(i18n.KeyTUIErrInventoryMutUnsupported))
		return
	}
	expRev, err := tuiform.ParseOptionalRevision(req.expectedRev)
	if err != nil {
		c.sendMutationErr(ctx, NodeMutationDelete, req.target, 0, err)
		return
	}
	res, err := im.DeleteNode(ctx, engine.DeleteAssetRequest{
		ID: req.target, ExpectedRevision: expRev, PruneOrphanedEntities: true,
		DeleteUnusedSecrets: true, ScopeSummary: "tui delete node " + req.target,
	})
	c.finishAssetMutation(ctx, NodeMutationDelete, req.target, 0, res, err)
}

func (c *workbenchController) runDeleteHost(ctx context.Context, req actionRequest) {
	hd := c.cfg.HostDeleter
	if hd == nil {
		c.sendMutationErr(ctx, NodeMutationDeleteHost, req.target, 0, i18n.E(i18n.KeyTUIErrInventoryMutUnsupported))
		return
	}
	expRev, err := tuiform.ParseOptionalRevision(req.expectedRev)
	if err != nil {
		c.sendMutationErr(ctx, NodeMutationDeleteHost, req.target, 0, err)
		return
	}
	res, err := hd.DeleteHost(ctx, engine.DeleteAssetRequest{
		ID: req.target, ExpectedRevision: expRev, ScopeSummary: "tui delete standalone host " + req.target,
	})
	c.finishAssetMutation(ctx, NodeMutationDeleteHost, req.target, 0, res, err)
}

func (c *workbenchController) finishAssetMutation(ctx context.Context, kind NodeMutationKind, target string, formSeq uint64, res engine.MutationResult, err error) {
	c.reportHaltedIfNeeded(ctx, err)
	if err != nil {
		committed := res.IsValid()
		var rev string
		if committed {
			rev = res.Revision().String()
		}
		var refreshed *InventoryLoadedMsg
		if committed || errors.Is(err, engine.ErrRevisionConflict) {
			loaded := c.loadInventoryMsg(ctx)
			refreshed = &loaded
		}
		sendMsg(ctx, c.prog, NodeMutationResultMsg{
			Kind: kind, Target: target, Revision: rev, Seq: formSeq,
			Committed: committed, Refreshed: refreshed, Err: err,
		})
		return
	}
	loaded := c.loadInventoryMsg(ctx)
	sendMsg(ctx, c.prog, NodeMutationResultMsg{
		Kind: kind, Target: target, Revision: res.Revision().String(), Seq: formSeq,
		Committed: true, Refreshed: &loaded,
	})
}

func (c *workbenchController) runProbeShell(ctx context.Context, target string) {
	pc := c.cfg.Probe
	if pc == nil {
		sendMsg(ctx, c.prog, ProbeResultMsg{Target: target, Err: i18n.E(i18n.KeyTUIErrInventoryMutUnsupported)})
		return
	}
	res, err := pc.ProbeShell(ctx, engine.ProbeShellRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{
			TargetSpec:      target,
			CLIOptions:      c.cfg.CLIOptions,
			AllowDNSResolve: true,
			AllowAdHocRules: true,
		}},
	})
	c.reportHaltedIfNeeded(ctx, err)
	sendMsg(ctx, c.prog, ProbeResultMsg{Target: target, Result: res, Err: err})
}

func (c *workbenchController) runBatchTag(ctx context.Context, req actionRequest) {
	im := c.cfg.InventoryMutator
	if im == nil {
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
	var refreshed *InventoryLoadedMsg
	if succeeded > 0 || errors.Is(firstErr, engine.ErrRevisionConflict) {
		loaded := c.loadInventoryMsg(ctx)
		refreshed = &loaded
	}
	sendMsg(ctx, c.prog, BatchTagResultMsg{Succeeded: succeeded, Failed: failed, Refreshed: refreshed, Err: firstErr})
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
			return succeeded, failed, cmp.Or(firstErr, cErr)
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
		firstErr = cmp.Or(firstErr, uErr)
		if errors.Is(uErr, engine.ErrEngineHalted) || ctx.Err() != nil {
			failed += len(req.nodeIDs) - idx - 1
			return succeeded, failed, firstErr
		}
	}
	return succeeded, failed, firstErr
}

func (c *workbenchController) fetchNodesForBatchTag(ctx context.Context) ([]inventory.Node, engine.Revision, error) {
	var zeroRev engine.Revision
	q := engine.InventoryQueryRequest{}
	if c.cfg.InventorySnap != nil {
		snap, err := c.cfg.InventorySnap.GetInventorySnapshot(ctx, q)
		if err != nil {
			return nil, zeroRev, err
		}
		return snap.Graph().Nodes(), snap.Revision(), nil
	}
	if c.cfg.Inventory == nil {
		return nil, zeroRev, i18n.E(i18n.KeyTUIErrInventoryMutUnsupported)
	}
	return c.cfg.Inventory.ListNodes(ctx, q)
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

func (c *workbenchController) runBatchAttachProfile(ctx context.Context, req actionRequest) {
	pb := c.cfg.ProfileBatch
	if pb == nil {
		sendMsg(ctx, c.prog, ProfileBatchResultMsg{Err: i18n.E(i18n.KeyTUIErrInventoryMutUnsupported)})
		return
	}
	expRev, err := tuiform.ParseOptionalRevision(req.expectedRev)
	if err != nil {
		sendMsg(ctx, c.prog, ProfileBatchResultMsg{Err: err})
		return
	}
	res, err := pb.BatchAttachProfile(ctx, engine.BatchProfileRequest{
		ProfileIDs:       req.profileIDs,
		NodeIDs:          req.nodeIDs,
		ClearIdentity:    req.clearIdentity,
		ExpectedRevision: expRev,
		ScopeSummary:     "tui batch attach profiles",
	})
	var msg ProfileBatchResultMsg
	if err != nil {
		c.reportHaltedIfNeeded(ctx, err)
		msg.Err = err
		if errors.Is(err, engine.ErrRevisionConflict) {
			loaded := c.loadInventoryMsg(ctx)
			msg.Refreshed = &loaded
		}
		sendMsg(ctx, c.prog, msg)
		return
	}
	for _, pid := range req.profileIDs {
		msg.Profiles = append(msg.Profiles, pid.String())
	}
	msg.Updated = len(res.UpdatedNodeIDs())
	msg.Unchanged = len(res.UnchangedNodeIDs())
	for _, id := range res.ShadowedNodeIDs() {
		msg.Shadowed = append(msg.Shadowed, id.String())
	}
	for _, id := range res.PrunedIdentityIDs() {
		msg.Pruned = append(msg.Pruned, id.String())
	}
	for _, id := range res.RetainedIdentityIDs() {
		msg.Retained = append(msg.Retained, id.String())
	}
	loaded := c.loadInventoryMsg(ctx)
	msg.Refreshed = &loaded
	sendMsg(ctx, c.prog, msg)
}

func (c *workbenchController) runListDockerContainers(ctx context.Context, target string) {
	dc := c.cfg.Docker
	if dc == nil {
		sendMsg(ctx, c.prog, DockerContainersMsg{Target: target, Err: i18n.E(i18n.KeyTUIErrDockerListUnsupported)})
		return
	}
	res, err := dc.ListDockerContainers(ctx, engine.ListDockerContainersRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{
			TargetSpec:      target,
			CLIOptions:      c.cfg.CLIOptions,
			AllowDNSResolve: true,
			AllowAdHocRules: true,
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
