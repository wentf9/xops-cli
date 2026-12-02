package nodeops

import (
	"context"
	"errors"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
)

// MutateProfileOrDefault 执行 MCP nodes 工具的 Profile CRUD（create/update/upsert/delete_profile）
// 与默认身份配置（set_default_identity），采用显式动作分派、fail-closed default 拒载及对称 inv/g 非空与熔断守卫。
func MutateProfileOrDefault(
	ctx context.Context,
	inv *ucinv.Service,
	g gate.Authorizer,
	args Args,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
) (protocol.CallToolResult, error) {
	if err := requireInvGate(inv, g); err != nil {
		return protocol.CallToolResult{}, err
	}
	if g.IsHalted() {
		return protocol.CallToolResult{}, gate.ErrGateHalted
	}
	switch args.Action {
	case "create_profile", "update_profile", "upsert_profile":
		return mutateProfile(ctx, inv, args, risk, approval)
	case "delete_profile":
		return deleteProfile(ctx, inv, args, risk, approval)
	case "set_default_identity":
		return setDefaultIdentity(ctx, inv, args, risk, approval)
	default:
		return unknownNodesAction(args.Action)
	}
}

func mutateProfile(
	ctx context.Context,
	inv *ucinv.Service,
	args Args,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
) (protocol.CallToolResult, error) {
	expRev, err := toolutil.ParseOptionalRevision(args.ExpectedRevision)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	prof, ok := args.Profile.Get()
	if !ok {
		return protocol.CallToolResult{}, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "profile"))
	}
	req := ucinv.ProfileMutationRequest{
		Profile:                  prof,
		ExpectedRevision:         expRev,
		GCUnreferencedOldSecrets: args.GCUnreferencedOldSecrets,
		ScopeSummary:             args.ScopeSummary,
		Risk:                     risk,
		Approval:                 approval,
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
	approval algebraic.Option[gate.ApprovalSubmission],
) (protocol.CallToolResult, error) {
	expRev, err := toolutil.ParseOptionalRevision(args.ExpectedRevision)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	id, err := inventory.ParseProfileID(args.ID)
	if err != nil {
		return protocol.CallToolResult{}, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	res, err := inv.DeleteProfile(ctx, ucinv.DeleteProfileRequest{
		ID:                         id,
		ExpectedRevision:           expRev,
		DeleteUnusedSecrets:        args.DeleteUnusedSecrets,
		RequireSecretsUnreferenced: args.RequireSecretsUnreferenced,
		ScopeSummary:               args.ScopeSummary,
		Risk:                       risk,
		Approval:                   approval,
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
	approval algebraic.Option[gate.ApprovalSubmission],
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
		Approval:         approval,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return EncodeMutationResult(res)
}

func parseDefaultIdentityTarget(rawID string, clearFlag bool) (algebraic.Option[inventory.IdentityID], error) {
	hasRaw := rawID != ""
	trimmed := strings.TrimSpace(rawID)
	switch {
	case clearFlag && hasRaw:
		return algebraic.None[inventory.IdentityID](), domi18n.EF(
			protocol.ErrInvalidParams, domi18n.KeyCommonMutuallyExclusive,
			domi18n.Str("first", "identity_id"), domi18n.Str("second", "clear"),
		)
	case clearFlag:
		return algebraic.None[inventory.IdentityID](), nil
	case !hasRaw:
		return algebraic.None[inventory.IdentityID](), domi18n.EF(
			protocol.ErrInvalidParams, domi18n.KeyCommonOneOfRequired,
			domi18n.Str("options", "identity_id, clear"),
		)
	}
	id, err := inventory.ParseIdentityID(trimmed)
	if err != nil {
		return algebraic.None[inventory.IdentityID](), domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	return algebraic.Some(id), nil
}

// RejectWritableSyncSource 阻断 MCP 手工资产 CRUD（create/update host/identity/node）伪造或改写只读 sync_source 元数据。
func RejectWritableSyncSource(hasSyncSource bool) error {
	if !hasSyncSource {
		return nil
	}
	return domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyMCPFeatureForbidden, domi18n.Str("feature", "sync_source_write"))
}

// PreserveHostSyncSource 在 MCP update_host/upsert_host 未提供只读 sync_source 时无副作用保留既有 Host.SyncSource；
// 目标不存在（ErrAssetNotFound）时保持 None 交由门控后路径处理（零存在性预言机），其余离线查询错误一律 fail-closed 返回，绝不静默擦除。
func PreserveHostSyncSource(ctx context.Context, inv *ucinv.Service, h inventory.Host) (inventory.Host, error) {
	if inv == nil {
		return toolutil.ZeroVal[inventory.Host](), domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldNil, domi18n.Str("field", "inventory"))
	}
	if !h.IsValid() || h.SyncSource().IsSome() {
		return h, nil
	}
	prev, _, err := inv.LookupHostOffline(ctx, h.ID().String())
	if err != nil {
		if isOfflineNotFound(err) {
			return h, nil
		}
		return toolutil.ZeroVal[inventory.Host](), err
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
		return toolutil.ZeroVal[inventory.Host](), domi18n.WrapSentinel(protocol.ErrInvalidParams, rErr)
	}
	return rebuilt, nil
}

// PreserveIdentitySyncSource 在 MCP update_identity/upsert_identity 未提供只读 sync_source 时无副作用保留既有 Identity.SyncSource；
// 目标不存在（ErrAssetNotFound）时保持 None 交由门控后路径处理，其余离线查询错误一律 fail-closed 返回，绝不静默擦除。
func PreserveIdentitySyncSource(ctx context.Context, inv *ucinv.Service, ident inventory.Identity) (inventory.Identity, error) {
	if inv == nil {
		return toolutil.ZeroVal[inventory.Identity](), domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldNil, domi18n.Str("field", "inventory"))
	}
	if !ident.IsValid() || ident.SyncSource().IsSome() {
		return ident, nil
	}
	prev, _, err := inv.LookupIdentityOffline(ctx, ident.ID().String())
	if err != nil {
		if isOfflineNotFound(err) {
			return ident, nil
		}
		return toolutil.ZeroVal[inventory.Identity](), err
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
		return toolutil.ZeroVal[inventory.Identity](), domi18n.WrapSentinel(protocol.ErrInvalidParams, rErr)
	}
	return rebuilt, nil
}

// PreserveNodeSyncSource 在 MCP update_node/upsert_node 未提供只读 sync_source 时无副作用保留既有 Node.SyncSource；
// 目标不存在（ErrAssetNotFound）时保持 None 交由门控后路径处理（零存在性预言机），其余离线查询错误一律 fail-closed 返回，绝不静默擦除。
func PreserveNodeSyncSource(ctx context.Context, inv *ucinv.Service, n inventory.Node) (inventory.Node, error) {
	if inv == nil {
		return toolutil.ZeroVal[inventory.Node](), domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldNil, domi18n.Str("field", "inventory"))
	}
	if !n.IsValid() || n.SyncSource().IsSome() {
		return n, nil
	}
	prev, _, err := inv.LookupNodeOffline(ctx, n.ID().String())
	if err != nil {
		if isOfflineNotFound(err) {
			return n, nil
		}
		return toolutil.ZeroVal[inventory.Node](), err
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
		return toolutil.ZeroVal[inventory.Node](), domi18n.WrapSentinel(protocol.ErrInvalidParams, rErr)
	}
	return rebuilt, nil
}

func isOfflineNotFound(err error) bool {
	return errors.Is(err, resolver.ErrAssetNotFound) || errors.Is(err, ucinv.ErrAssetNotFound)
}
