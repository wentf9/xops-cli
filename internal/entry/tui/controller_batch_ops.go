package tui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const maxBatchProbeConcurrency = 8

func (c *workbenchController) runBatchDeleteNodes(ctx context.Context, req actionRequest) {
	if len(req.nodeIDs) == 0 {
		sendMsg(ctx, c.prog, BatchDeleteResultMsg{Err: i18n.E(i18n.KeyTUIErrNoManagedNodeSelected)})
		return
	}
	expRev, err := tuiform.ParseOptionalRevision(req.expectedRev)
	if err != nil {
		sendMsg(ctx, c.prog, BatchDeleteResultMsg{FailedCount: len(req.nodeIDs), Err: err})
		return
	}
	if bd := c.cfg.NodeBatchDeleter; bd != nil {
		c.runBatchDeleteAtomic(ctx, bd, req.nodeIDs, expRev)
		return
	}
	if im := c.cfg.InventoryMutator; im != nil {
		c.runBatchDeleteSequential(ctx, im, req.nodeIDs, expRev)
		return
	}
	sendMsg(ctx, c.prog, BatchDeleteResultMsg{
		FailedCount: len(req.nodeIDs),
		Err:         i18n.E(i18n.KeyTUIErrInventoryMutUnsupported),
	})
}

func (c *workbenchController) runBatchDeleteAtomic(
	ctx context.Context,
	bd NodeBatchDeleterClient,
	nodeIDs []string,
	expRev algebraic.Option[engine.Revision],
) {
	res, err := bd.BatchDeleteNodes(ctx, engine.BatchDeleteNodesRequest{
		IDs:                   slices.Clone(nodeIDs),
		ExpectedRevision:      expRev,
		PruneOrphanedEntities: true,
		DeleteUnusedSecrets:   true,
		ScopeSummary:          fmt.Sprintf("tui batch delete %d nodes", len(nodeIDs)),
	})
	c.reportHaltedIfNeeded(ctx, err)
	committed := err == nil || res.IsValid()
	var rev string
	if res.IsValid() {
		rev = res.Revision().String()
	}
	var deletedIDs []string
	failedCount := len(nodeIDs)
	if committed {
		deletedIDs = slices.Clone(nodeIDs)
		failedCount = 0
	}
	var refreshed *InventoryLoadedMsg
	if committed || errors.Is(err, engine.ErrRevisionConflict) {
		loaded := c.loadInventoryMsg(ctx)
		refreshed = &loaded
	}
	sendMsg(ctx, c.prog, BatchDeleteResultMsg{
		DeletedIDs:  deletedIDs,
		FailedCount: failedCount,
		Revision:    rev,
		Committed:   committed,
		Refreshed:   refreshed,
		Err:         err,
	})
}

func (c *workbenchController) runBatchDeleteSequential(
	ctx context.Context,
	im InventoryMutatorClient,
	nodeIDs []string,
	curRev algebraic.Option[engine.Revision],
) {
	deletedIDs := make([]string, 0, len(nodeIDs))
	var failedCount int
	var lastRev string
	var firstErr error
	for idx, id := range nodeIDs {
		if cErr := ctx.Err(); cErr != nil {
			failedCount += len(nodeIDs) - idx
			firstErr = cmp.Or(firstErr, cErr)
			break
		}
		res, err := im.DeleteNode(ctx, engine.DeleteAssetRequest{
			ID:                    id,
			ExpectedRevision:      curRev,
			PruneOrphanedEntities: true,
			DeleteUnusedSecrets:   true,
			ScopeSummary:          "tui batch delete node " + id,
		})
		c.reportHaltedIfNeeded(ctx, err)
		committedItem := err == nil || res.IsValid()
		if committedItem {
			deletedIDs = append(deletedIDs, id)
			if res.IsValid() {
				curRev = algebraic.Some(res.Revision())
				lastRev = res.Revision().String()
			}
		} else {
			failedCount++
		}
		if err != nil {
			firstErr = cmp.Or(firstErr, err)
			if errors.Is(err, engine.ErrEngineHalted) || errors.Is(err, engine.ErrRevisionConflict) || ctx.Err() != nil {
				failedCount += len(nodeIDs) - idx - 1
				break
			}
		}
	}
	var refreshed *InventoryLoadedMsg
	if len(deletedIDs) > 0 || errors.Is(firstErr, engine.ErrRevisionConflict) {
		loaded := c.loadInventoryMsg(ctx)
		refreshed = &loaded
	}
	sendMsg(ctx, c.prog, BatchDeleteResultMsg{
		DeletedIDs:  deletedIDs,
		FailedCount: failedCount,
		Revision:    lastRev,
		Committed:   len(deletedIDs) == len(nodeIDs),
		Refreshed:   refreshed,
		Err:         firstErr,
	})
}

type batchProbeOutcome struct {
	done bool
	err  error
}

func (c *workbenchController) runBatchProbeShell(ctx context.Context, nodeIDs []string) {
	if len(nodeIDs) == 0 {
		sendMsg(ctx, c.prog, BatchProbeResultMsg{Err: i18n.E(i18n.KeyTUIErrNoManagedNodeSelected)})
		return
	}
	pc := c.cfg.Probe
	if pc == nil {
		sendMsg(ctx, c.prog, BatchProbeResultMsg{
			Failed:      len(nodeIDs),
			FirstFailed: nodeIDs[0],
			Err:         i18n.E(i18n.KeyTUIErrInventoryMutUnsupported),
		})
		return
	}
	outcomes := make([]batchProbeOutcome, len(nodeIDs))
	sem := make(chan struct{}, min(len(nodeIDs), maxBatchProbeConcurrency))
	runErr := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for idx, target := range nodeIDs {
			if err := n.Go(func(pCtx context.Context) error {
				outcomes[idx] = c.probeSingleInBatch(pCtx, pc, sem, target)
				return nil
			}); err != nil {
				outcomes[idx] = batchProbeOutcome{done: true, err: err}
			}
		}
		return nil
	})
	sendMsg(ctx, c.prog, c.summarizeBatchProbe(ctx, nodeIDs, outcomes, runErr))
}

func (c *workbenchController) probeSingleInBatch(
	pCtx context.Context,
	pc ShellProbeClient,
	sem chan struct{},
	target string,
) batchProbeOutcome {
	if cErr := pCtx.Err(); cErr != nil {
		return batchProbeOutcome{done: true, err: cmp.Or(context.Cause(pCtx), cErr)}
	}
	select {
	case sem <- struct{}{}:
	case <-pCtx.Done():
		return batchProbeOutcome{done: true, err: cmp.Or(context.Cause(pCtx), pCtx.Err())}
	}
	defer func() { <-sem }()
	_, pErr := pc.ProbeShell(pCtx, engine.ProbeShellRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{
			TargetSpec:      target,
			CLIOptions:      c.cfg.CLIOptions,
			AllowDNSResolve: true,
			AllowAdHocRules: true,
		}},
	})
	return batchProbeOutcome{done: true, err: pErr}
}

func (c *workbenchController) summarizeBatchProbe(
	ctx context.Context,
	nodeIDs []string,
	outcomes []batchProbeOutcome,
	runErr error,
) BatchProbeResultMsg {
	var (
		succeeded, failed int
		firstFailed       string
		firstErr          error
		prioritizedUnfin  bool
		reportedHalt      bool
		fallbackCtxErr    error
	)
	if ctx != nil {
		fallbackCtxErr = cmp.Or(context.Cause(ctx), ctx.Err())
	}
	for idx, o := range outcomes {
		pErr := o.err
		unfinished := !o.done
		if unfinished && pErr == nil {
			pErr = cmp.Or(runErr, fallbackCtxErr, context.Canceled)
		}
		if pErr == nil {
			succeeded++
			continue
		}
		if !reportedHalt && errors.Is(pErr, engine.ErrEngineHalted) {
			reportedHalt = true
			c.reportHaltedIfNeeded(ctx, pErr)
		}
		failed++
		if firstErr == nil || (unfinished && !prioritizedUnfin && runErr != nil) {
			firstErr = pErr
			firstFailed = nodeIDs[idx]
			prioritizedUnfin = unfinished
		}
	}
	if runErr != nil && firstErr == nil {
		firstErr = runErr
		firstFailed = nodeIDs[0]
	}
	return BatchProbeResultMsg{
		Succeeded:   succeeded,
		Failed:      failed,
		FirstFailed: firstFailed,
		Err:         firstErr,
	}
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

func (c *workbenchController) runBatchProfile(ctx context.Context, req actionRequest, isDetach bool) {
	pb := c.cfg.ProfileBatch
	if pb == nil {
		sendMsg(ctx, c.prog, ProfileBatchResultMsg{IsDetach: isDetach, Err: i18n.E(i18n.KeyTUIErrInventoryMutUnsupported)})
		return
	}
	expRev, err := tuiform.ParseOptionalRevision(req.expectedRev)
	if err != nil {
		sendMsg(ctx, c.prog, ProfileBatchResultMsg{IsDetach: isDetach, Err: err})
		return
	}
	batchReq := engine.BatchProfileRequest{
		ProfileIDs:       req.profileIDs,
		NodeIDs:          req.nodeIDs,
		ClearIdentity:    !isDetach && req.clearIdentity,
		ExpectedRevision: expRev,
		ScopeSummary:     "tui batch attach profiles",
	}
	var res engine.BatchProfileResult
	if isDetach {
		batchReq.ScopeSummary = "tui batch detach profiles"
		res, err = pb.BatchDetachProfile(ctx, batchReq)
	} else {
		res, err = pb.BatchAttachProfile(ctx, batchReq)
	}
	msg := ProfileBatchResultMsg{IsDetach: isDetach}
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
