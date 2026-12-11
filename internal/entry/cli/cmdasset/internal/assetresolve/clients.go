package assetresolve

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
)

type assetRefResolver interface {
	ResolveAssetRef(ctx context.Context, kind engine.AssetKind, idOrAlias string, req engine.InventoryQueryRequest) (engine.ResolvedAsset, engine.Revision, error)
}

type legacyAssetLookupClient interface {
	LookupHost(ctx context.Context, idOrAlias string, req engine.InventoryQueryRequest) (inventory.Host, engine.Revision, error)
	LookupNode(ctx context.Context, idOrAlias string, req engine.InventoryQueryRequest) (inventory.Node, engine.Revision, error)
}

type hostGetter interface {
	GetHost(ctx context.Context, id inventory.HostID, req engine.InventoryQueryRequest) (inventory.Host, engine.Revision, error)
}

type nodeGetter interface {
	GetNode(ctx context.Context, id inventory.NodeID, req engine.InventoryQueryRequest) (inventory.Node, engine.Revision, error)
}

type InventoryReadClient interface {
	GetInventorySnapshot(ctx context.Context, req engine.InventoryQueryRequest) (engine.InventorySnapshot, error)
	GetHost(ctx context.Context, id inventory.HostID, req engine.InventoryQueryRequest) (inventory.Host, engine.Revision, error)
	GetIdentity(ctx context.Context, id inventory.IdentityID, req engine.InventoryQueryRequest) (inventory.Identity, engine.Revision, error)
	GetNode(ctx context.Context, id inventory.NodeID, req engine.InventoryQueryRequest) (inventory.Node, engine.Revision, error)
	ListHosts(ctx context.Context, req engine.InventoryQueryRequest) ([]inventory.Host, engine.Revision, error)
	ListIdentities(ctx context.Context, req engine.InventoryQueryRequest) ([]inventory.Identity, engine.Revision, error)
	ListNodes(ctx context.Context, req engine.InventoryQueryRequest) ([]inventory.Node, engine.Revision, error)
}

type PendingEnrollmentClient interface {
	//xops:syncclosure
	//xops:borrowed
	WithPendingEnrollment(ctx context.Context, req engine.PendingEnrollmentRequest, fn func(ctx context.Context, lease *engine.PendingEnrollmentLease) error) (engine.PendingEnrollmentResult, error)
	ProbePendingEnrollmentTarget(ctx context.Context,
		//xops:borrowed
		lease *engine.PendingEnrollmentLease,
		req engine.ProbePendingEnrollmentRequest,
	) (inventory.KeyFingerprint, error)
}

var (
	_ assetRefResolver        = (*engine.InventoryFacade)(nil)
	_ legacyAssetLookupClient = (*engine.InventoryFacade)(nil)
	_ hostGetter              = (*engine.InventoryFacade)(nil)
	_ nodeGetter              = (*engine.InventoryFacade)(nil)
	_ InventoryReadClient     = (*engine.InventoryFacade)(nil)
	_ PendingEnrollmentClient = (*engine.InventoryFacade)(nil)
)
