package nodeops

import (
	"context"
	"errors"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

func MutateProfileOrDefault(
	ctx context.Context,
	inv *ucinv.Service,
	g gate.Authorizer,
	args Args,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
) (protocol.CallToolResult, error) {
	if err := requireInvGate(inv, g); err != nil {
		return protocol.CallToolResult{}, err
	}
	if g.IsHalted() {
		return protocol.CallToolResult{}, gateHaltedOrClientCancelErr(ctx)
	}
	switch args.Action {
	case "create_profile", "update_profile", "upsert_profile":
		return mutateProfile(ctx, inv, args, risk, approver)
	case "delete_profile":
		return deleteProfile(ctx, inv, args, risk, approver)
	case "set_default_identity":
		return setDefaultIdentity(ctx, inv, args, risk, approver)
	default:
		return unknownNodesAction(args.Action)
	}
}

func mutateProfile(
	ctx context.Context,
	inv *ucinv.Service,
	args Args,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
) (protocol.CallToolResult, error) {
	expRev, err := toolutil.ParseOptionalRevision(args.ExpectedRevision)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	prof, ok := args.Profile.Get()
	if !ok {
		return protocol.CallToolResult{}, fmt.Errorf("%w: profile is required", protocol.ErrInvalidParams)
	}
	req := ucinv.ProfileMutationRequest{
		Profile:                  prof,
		ExpectedRevision:         expRev,
		GCUnreferencedOldSecrets: args.GCUnreferencedOldSecrets,
		ScopeSummary:             args.ScopeSummary,
		Risk:                     risk,
		Approver:                 approver,
	}
	var res ucinv.MutationResult
	switch args.Action {
	case "create_profile":
		res, err = inv.CreateProfile(ctx, req)
	case "update_profile":
		res, err = inv.UpdateProfile(ctx, req)
	case "upsert_profile":
		res, err = inv.UpsertProfile(ctx, req)
	default:
		return unknownNodesAction(args.Action)
	}
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return EncodeMutationResult(res)
}

func deleteProfile(
	ctx context.Context,
	inv *ucinv.Service,
	args Args,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
) (protocol.CallToolResult, error) {
	expRev, err := toolutil.ParseOptionalRevision(args.ExpectedRevision)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	id, err := inventory.ParseProfileID(args.ID)
	if err != nil {
		return protocol.CallToolResult{}, fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
	}
	res, err := inv.DeleteProfile(ctx, ucinv.DeleteProfileRequest{
		ID:                         id,
		ExpectedRevision:           expRev,
		DeleteUnusedSecrets:        args.DeleteUnusedSecrets,
		RequireSecretsUnreferenced: args.RequireSecretsUnreferenced,
		ScopeSummary:               args.ScopeSummary,
		Risk:                       risk,
		Approver:                   approver,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return EncodeMutationResult(res)
}

func setDefaultIdentity(
	ctx context.Context,
	inv *ucinv.Service,
	args Args,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
) (protocol.CallToolResult, error) {
	expRev, err := toolutil.ParseOptionalRevision(args.ExpectedRevision)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	nextID, err := parseDefaultIdentityTarget(args.IdentityID, args.Clear)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := inv.SetDefaultIdentity(ctx, ucinv.SetDefaultIdentityRequest{
		IdentityID:       nextID,
		ExpectedRevision: expRev,
		ScopeSummary:     args.ScopeSummary,
		Risk:             risk,
		Approver:         approver,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return EncodeMutationResult(res)
}

func parseDefaultIdentityTarget(rawID string, clearFlag bool) (algebraic.Option[inventory.IdentityID], error) {
	hasRaw := rawID != ""
	switch {
	case clearFlag && hasRaw:
		return algebraic.None[inventory.IdentityID](), fmt.Errorf("%w: identity_id and clear are mutually exclusive", protocol.ErrInvalidParams)
	case clearFlag:
		return algebraic.None[inventory.IdentityID](), nil
	case !hasRaw:
		return algebraic.None[inventory.IdentityID](), fmt.Errorf("%w: exactly one of identity_id, clear must be specified", protocol.ErrInvalidParams)
	}
	id, err := inventory.ParseIdentityID(rawID)
	if err != nil {
		return algebraic.None[inventory.IdentityID](), fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
	}
	return algebraic.Some(id), nil
}

func RejectWritableSyncSource(hasSyncSource bool) error {
	if !hasSyncSource {
		return nil
	}
	return fmt.Errorf("%w: feature sync_source_write is forbidden in MCP runtime", protocol.ErrInvalidParams)
}

func PreserveHostSyncSource(ctx context.Context, inv *ucinv.Service, h inventory.Host) (inventory.Host, error) {
	if inv == nil {
		return algebraic.Zero[inventory.Host](), fmt.Errorf("%w: inventory must not be nil", protocol.ErrInvalidParams)
	}
	if !h.IsValid() || h.SyncSource().IsSome() {
		return h, nil
	}
	prev, _, err := inv.LookupHostOffline(ctx, h.ID().String())
	if err != nil {
		if isOfflineNotFound(err) {
			return h, nil
		}
		return algebraic.Zero[inventory.Host](), err
	}
	if !prev.IsValid() || prev.SyncSource().IsNone() {
		return h, nil
	}
	rebuilt, rErr := inventory.NewHost(inventory.HostSpec{
		ID:          h.ID(),
		Endpoint:    h.Endpoint(),
		Aliases:     h.Aliases(),
		Description: h.Description(),
		Tags:        h.Tags(),
		SyncSource:  prev.SyncSource(),
	})
	if rErr != nil {
		return algebraic.Zero[inventory.Host](), fmt.Errorf("%w: %w", protocol.ErrInvalidParams, rErr)
	}
	return rebuilt, nil
}

func PreserveIdentitySyncSource(ctx context.Context, inv *ucinv.Service, ident inventory.Identity) (inventory.Identity, error) {
	if inv == nil {
		return algebraic.Zero[inventory.Identity](), fmt.Errorf("%w: inventory must not be nil", protocol.ErrInvalidParams)
	}
	if !ident.IsValid() || ident.SyncSource().IsSome() {
		return ident, nil
	}
	prev, _, err := inv.LookupIdentityOffline(ctx, ident.ID().String())
	if err != nil {
		if isOfflineNotFound(err) {
			return ident, nil
		}
		return algebraic.Zero[inventory.Identity](), err
	}
	if !prev.IsValid() || prev.SyncSource().IsNone() {
		return ident, nil
	}
	rebuilt, rErr := inventory.NewIdentity(inventory.IdentitySpec{
		ID:          ident.ID(),
		User:        ident.User(),
		Auth:        ident.Auth(),
		Description: ident.Description(),
		Tags:        ident.Tags(),
		SyncSource:  prev.SyncSource(),
	})
	if rErr != nil {
		return algebraic.Zero[inventory.Identity](), fmt.Errorf("%w: %w", protocol.ErrInvalidParams, rErr)
	}
	return rebuilt, nil
}

func PreserveNodeSyncSource(ctx context.Context, inv *ucinv.Service, n inventory.Node) (inventory.Node, error) {
	if inv == nil {
		return algebraic.Zero[inventory.Node](), fmt.Errorf("%w: inventory must not be nil", protocol.ErrInvalidParams)
	}
	if !n.IsValid() || n.SyncSource().IsSome() {
		return n, nil
	}
	prev, _, err := inv.LookupNodeOffline(ctx, n.ID().String())
	if err != nil {
		if isOfflineNotFound(err) {
			return n, nil
		}
		return algebraic.Zero[inventory.Node](), err
	}
	if !prev.IsValid() || prev.SyncSource().IsNone() {
		return n, nil
	}
	rebuilt, rErr := inventory.NewNode(inventory.NodeSpec{
		ID:                   n.ID(),
		HostRef:              n.HostRef(),
		IdentityRef:          n.IdentityRef(),
		Profiles:             n.Profiles(),
		Aliases:              n.Aliases(),
		Tags:                 n.Tags(),
		Proxy:                n.Proxy(),
		Execution:            n.Execution(),
		Options:              n.Options(),
		Privilege:            n.Privilege(),
		PrivilegePasswordRef: n.PrivilegePasswordRef(),
		Origin:               n.Origin(),
		SyncSource:           prev.SyncSource(),
		Description:          n.Description(),
	})
	if rErr != nil {
		return algebraic.Zero[inventory.Node](), fmt.Errorf("%w: %w", protocol.ErrInvalidParams, rErr)
	}
	return rebuilt, nil
}

func isOfflineNotFound(err error) bool {
	return errors.Is(err, resolver.ErrAssetNotFound) || errors.Is(err, ucinv.ErrAssetNotFound)
}
