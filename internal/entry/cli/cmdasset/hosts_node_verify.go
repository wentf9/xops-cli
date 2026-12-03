package cmdasset

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
)

// executeNodeBundleOrVerify 分派单次 CAS 三实体包写入、`update-node` 重命名/共享实体保护与 `--verify` 首连实测入库（ADR-020）。
func executeNodeBundleOrVerify(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	draft assetresolve.NodeUpsertDraft,
	isUpdate bool,
	verify bool,
	jsonOut bool,
) int {
	enrollClient, err := assetfmt.RequireInventoryEnrollClient(runner)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	if !verify {
		return executeNodeBundleUpsert(ctx, rt, runner, enrollClient, draft, isUpdate, jsonOut)
	}
	return executeNodePendingEnroll(ctx, rt, runner, enrollClient, draft, jsonOut)
}

func executeNodeBundleUpsert(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	enrollClient clikit.InventoryEnrollClient,
	draft assetresolve.NodeUpsertDraft,
	isUpdate bool,
	jsonOut bool,
) int {
	var invClient clikit.InventoryClient
	var err error
	if isUpdate || (draft.IdentID.IsSome() && !draft.HasInlineIdentity) {
		if invClient, err = assetfmt.RequireInventoryClient(runner); err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
	}
	req, gErr := assetresolve.PrepareBundleUpsertRequest(ctx, runner, invClient, draft, isUpdate)
	if gErr != nil {
		return failAssetMutationErr(rt, jsonOut, gErr)
	}
	res, mErr := enrollClient.UpsertManagedNodeBundle(ctx, req)
	if mErr != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, mErr)
	}
	return assetfmt.RenderMutationResult(rt, "upsert_managed_node_bundle", res, jsonOut)
}

func executeNodePendingEnroll(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	enrollClient clikit.InventoryEnrollClient,
	draft assetresolve.NodeUpsertDraft,
	jsonOut bool,
) int {
	pendingReq, pReqErr := assetresolve.PreparePendingEnrollmentRequest(ctx, runner, draft)
	if pReqErr != nil {
		return failAssetMutationErr(rt, jsonOut, pReqErr)
	}
	res, pErr := enrollClient.WithPendingEnrollment(ctx, pendingReq, func(lCtx context.Context, lease *engine.PendingEnrollmentLease) error {
		if _, prErr := lease.Probe(lCtx, func(pCtx context.Context) (inventory.KeyFingerprint, error) {
			return enrollClient.ProbePendingEnrollmentTarget(pCtx, lease, engine.ProbePendingEnrollmentRequest{})
		}); prErr != nil {
			return prErr
		}
		_, cErr := lease.Commit(lCtx)
		return cErr
	})
	if pErr != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, pErr)
	}
	return assetfmt.RenderVerifyEnrollResult(rt, res, jsonOut)
}
