package cmdasset

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
)

type nodeBundleUpsertClient interface {
	UpsertManagedNodeBundle(ctx context.Context, req engine.UpsertManagedNodeBundleRequest) (engine.MutationResult, error)
}

var _ nodeBundleUpsertClient = (*engine.InventoryFacade)(nil)

func executeNodeBundleOrVerify(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	draft assetresolve.NodeUpsertDraft,
	isUpdate bool,
	verify bool,
	jsonOut bool,
) int {
	if !verify {
		nodesClient, err := clikit.RequireCap[nodeBundleUpsertClient](clients.Inventory, "NodeMutationClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return executeNodeBundleUpsert(ctx, rt, clients, nodesClient, draft, isUpdate, jsonOut)
	}
	pendingClient, err := clikit.RequireCap[assetresolve.PendingEnrollmentClient](clients.Inventory, "PendingEnrollmentClient")
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return executeNodePendingEnroll(ctx, rt, clients, pendingClient, draft, jsonOut)
}

func executeNodeBundleUpsert(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	nodesClient nodeBundleUpsertClient,
	draft assetresolve.NodeUpsertDraft,
	isUpdate bool,
	jsonOut bool,
) int {
	readClient, _ := clikit.OptionalCap[assetresolve.InventoryReadClient](clients.Inventory)
	req, gErr := assetresolve.PrepareBundleUpsertRequest(ctx, clients, readClient, draft, isUpdate)
	if gErr != nil {
		return failAssetMutationErr(rt, jsonOut, gErr)
	}
	res, mErr := nodesClient.UpsertManagedNodeBundle(ctx, req)
	if mErr != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, mErr)
	}
	action := "create_node"
	if isUpdate {
		action = "update_node"
	}
	return assetfmt.RenderMutationResult(rt, action, req.Node.ID().String(), res, jsonOut)
}

func executeNodePendingEnroll(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	pendingClient assetresolve.PendingEnrollmentClient,
	draft assetresolve.NodeUpsertDraft,
	jsonOut bool,
) int {
	pendingReq, pReqErr := assetresolve.PreparePendingEnrollmentRequest(ctx, clients, draft)
	if pReqErr != nil {
		return failAssetMutationErr(rt, jsonOut, pReqErr)
	}
	res, pErr := pendingClient.WithPendingEnrollment(ctx, pendingReq, func(lCtx context.Context, lease *engine.PendingEnrollmentLease) error {
		if _, prErr := lease.Probe(lCtx, func(pCtx context.Context) (inventory.KeyFingerprint, error) {
			return pendingClient.ProbePendingEnrollmentTarget(pCtx, lease, engine.ProbePendingEnrollmentRequest{})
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
