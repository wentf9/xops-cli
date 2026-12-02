package assetresolve

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

// HostUpsertDraft 保存已通过纯语法校验、尚未绑定规范 HostID 的主机变更草稿，
// 确保 `hosts update-host --id <alias> --aliases <alias>,other` 先解析规范 ID 再构造 Host，杜绝别名自冲突。
type HostUpsertDraft struct {
	RawID       inventory.HostID
	Endpoint    netaddr.Endpoint
	Aliases     []inventory.Alias
	Description string
	Tags        []inventory.Tag
	SyncNodeIDs bool
	ExpectedRev algebraic.Option[engine.Revision]
}

// BuildCreateHostRequest 将新建主机草稿直接构造为不可变 HostMutationRequest。
func BuildCreateHostRequest(d HostUpsertDraft) (engine.HostMutationRequest, error) {
	host, err := inventory.NewHost(inventory.HostSpec{
		ID: d.RawID, Endpoint: d.Endpoint, Aliases: d.Aliases, Description: d.Description, Tags: d.Tags,
	})
	if err != nil {
		return engine.HostMutationRequest{}, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return engine.HostMutationRequest{Host: host, SyncDerivedNodeIDs: d.SyncNodeIDs, ExpectedRevision: d.ExpectedRev}, nil
}

// BuildUpdateHostRequest 先将 `--id`（含主机别名）解析为规范 HostID，再剔除规范 ID 自引用并构造更新请求。
func BuildUpdateHostRequest(ctx context.Context, runner clikit.SessionRunner, d HostUpsertDraft) (engine.HostMutationRequest, error) {
	canonID, matched, err := ResolveCanonicalHostID(ctx, runner, d.RawID, false)
	if err != nil {
		return engine.HostMutationRequest{}, err
	}
	aliases := FilterCanonicalAlias(d.Aliases, canonID.String(), matched && !canonID.Equal(d.RawID))
	host, err := inventory.NewHost(inventory.HostSpec{
		ID: canonID, Endpoint: d.Endpoint, Aliases: aliases, Description: d.Description, Tags: d.Tags,
	})
	if err != nil {
		return engine.HostMutationRequest{}, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return engine.HostMutationRequest{Host: host, SyncDerivedNodeIDs: d.SyncNodeIDs, ExpectedRevision: d.ExpectedRev}, nil
}

// NodeUpsertDraft 保存已通过纯语法校验、尚未绑定规范 NodeID/HostID 的节点变更或三实体内联草稿。
type NodeUpsertDraft struct {
	RawTargetID              inventory.NodeID
	NewID                    algebraic.Option[inventory.NodeID]
	RawHostID                inventory.HostID
	ExplicitHost             bool
	IdentID                  inventory.IdentityID
	ExplicitIdent            bool
	Aliases                  []inventory.Alias
	Tags                     []inventory.Tag
	Proxy                    option.ProxyRoute
	Execution                algebraic.Option[execution.LaunchProfile]
	Privilege                algebraic.Option[inventory.PrivilegePolicy]
	PrivilegePasswordRef     algebraic.Option[secret.Ref]
	Description              string
	ExpectedRevision         algebraic.Option[engine.Revision]
	GCUnreferencedOldSecrets bool
	SyncDerivedID            bool
	KeepOldIDAsAlias         bool
	CascadeReferences        bool
	StrictPolicyDrift        bool
	HasBundle                bool
	InlineEndpoint           netaddr.Endpoint
	InlineUser               option.Username
	InlineAuth               inventory.AuthMethod
}

// ValidateCreateDraft 在进入引擎前校验新建节点（含可选内联三实体）的领域约束。
func ValidateCreateDraft(d NodeUpsertDraft) error {
	if _, err := buildNodeEntity(d, d.RawTargetID, d.RawHostID, d.IdentID, d.Aliases, inventory.NewOriginManaged()); err != nil {
		return err
	}
	if !d.HasBundle {
		return nil
	}
	if _, err := buildInlineHostEntity(d, d.RawHostID); err != nil {
		return err
	}
	_, err := buildInlineIdentityEntity(d, d.IdentID)
	return err
}

// BuildDirectNodeMutationRequest 为非内联直接 CRUD 构造请求：先解析主机别名与（更新态）节点别名，再构造不可变 Node。
func BuildDirectNodeMutationRequest(
	ctx context.Context,
	runner clikit.SessionRunner,
	d NodeUpsertDraft,
	isUpdate bool,
) (engine.NodeMutationRequest, error) {
	canonHostID, _, err := ResolveCanonicalHostID(ctx, runner, d.RawHostID, false)
	if err != nil {
		return engine.NodeMutationRequest{}, err
	}
	targetID := d.RawTargetID
	aliases := d.Aliases
	var origin inventory.NodeOrigin = inventory.NewOriginManaged()
	if isUpdate {
		origNode, canonNodeID, matched, rErr := ResolveCanonicalNode(ctx, runner, d.RawTargetID)
		if rErr != nil {
			return engine.NodeMutationRequest{}, rErr
		}
		targetID = canonNodeID
		aliases = FilterCanonicalAlias(d.Aliases, canonNodeID.String(), matched && !canonNodeID.Equal(d.RawTargetID))
		origin = pickNodeOrigin(origNode)
	}
	node, err := buildNodeEntity(d, targetID, canonHostID, d.IdentID, aliases, origin)
	if err != nil {
		return engine.NodeMutationRequest{}, err
	}
	return engine.NodeMutationRequest{
		Node:                     node,
		CascadeRemovedAliasRefs:  d.CascadeReferences,
		ExpectedRevision:         d.ExpectedRevision,
		GCUnreferencedOldSecrets: d.GCUnreferencedOldSecrets,
	}, nil
}

// PreparePendingEnrollmentRequest 为 `hosts add-node --verify` 构造待核验注册请求：
// 非内联模式先将 `--host <host-alias>` 解析为规范 HostID 再构造 Node。
func PreparePendingEnrollmentRequest(
	ctx context.Context,
	runner clikit.SessionRunner,
	d NodeUpsertDraft,
) (engine.PendingEnrollmentRequest, error) {
	hostID := d.RawHostID
	if !d.HasBundle {
		canonHostID, _, err := ResolveCanonicalHostID(ctx, runner, d.RawHostID, false)
		if err != nil {
			return engine.PendingEnrollmentRequest{}, err
		}
		hostID = canonHostID
	}
	node, err := buildNodeEntity(d, d.RawTargetID, hostID, d.IdentID, d.Aliases, inventory.NewOriginManaged())
	if err != nil {
		return engine.PendingEnrollmentRequest{}, err
	}
	req := engine.PendingEnrollmentRequest{
		Node:             node,
		ExpectedRevision: d.ExpectedRevision,
		ScopeSummary:     "verify add-node " + node.ID().String(),
	}
	if d.HasBundle {
		host, hErr := buildInlineHostEntity(d, hostID)
		if hErr != nil {
			return engine.PendingEnrollmentRequest{}, hErr
		}
		ident, iErr := buildInlineIdentityEntity(d, d.IdentID)
		if iErr != nil {
			return engine.PendingEnrollmentRequest{}, iErr
		}
		req.Host = algebraic.Some(host)
		req.Identity = algebraic.Some(ident)
	}
	return req, nil
}

// PrepareBundleUpsertRequest 为新建内联包或更新态（内联 / --sync-id / --new-id）构造三实体 CAS 请求：
// 更新态先定位原节点规范 ID 并解析主机别名，再执行共享实体防覆盖检查并构造实体。
func PrepareBundleUpsertRequest(
	ctx context.Context,
	runner clikit.SessionRunner,
	invClient clikit.InventoryClient,
	d NodeUpsertDraft,
	isUpdate bool,
) (engine.UpsertManagedNodeBundleRequest, error) {
	if !isUpdate {
		return buildCreateBundleReq(d)
	}
	nodes, _, err := invClient.ListNodes(ctx, engine.InventoryQueryRequest{})
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	origNode, found := FindNodeByIDOrAlias(nodes, d.RawTargetID)
	if !found {
		return engine.UpsertManagedNodeBundleRequest{}, domi18n.WrapSentinelDetail(engine.ErrNotFound, nil, "node "+d.RawTargetID.String())
	}
	targetID, renameFrom, aliases := resolveBundleUpdateNodeTarget(d, origNode)
	if !d.HasBundle {
		return buildNonInlineUpdateBundleReq(ctx, runner, invClient, d, origNode, targetID, renameFrom, aliases)
	}
	return buildInlineUpdateBundleReq(ctx, runner, nodes, d, origNode, targetID, renameFrom, aliases)
}

func buildCreateBundleReq(d NodeUpsertDraft) (engine.UpsertManagedNodeBundleRequest, error) {
	host, err := buildInlineHostEntity(d, d.RawHostID)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	ident, err := buildInlineIdentityEntity(d, d.IdentID)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	node, err := buildNodeEntity(d, d.RawTargetID, d.RawHostID, d.IdentID, d.Aliases, inventory.NewOriginManaged())
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	return assembleBundleReq(d, host, ident, node, algebraic.None[inventory.NodeID]()), nil
}

func resolveBundleUpdateNodeTarget(d NodeUpsertDraft, origNode inventory.Node) (inventory.NodeID, algebraic.Option[inventory.NodeID], []inventory.Alias) {
	if newID, hasRename := d.NewID.Get(); hasRename {
		return newID, algebraic.Some(origNode.ID()), d.Aliases
	}
	resolvedFromAlias := !origNode.ID().Equal(d.RawTargetID)
	return origNode.ID(), algebraic.None[inventory.NodeID](), FilterCanonicalAlias(d.Aliases, origNode.ID().String(), resolvedFromAlias)
}

func buildNonInlineUpdateBundleReq(
	ctx context.Context,
	runner clikit.SessionRunner,
	invClient clikit.InventoryClient,
	d NodeUpsertDraft,
	origNode inventory.Node,
	targetID inventory.NodeID,
	renameFrom algebraic.Option[inventory.NodeID],
	aliases []inventory.Alias,
) (engine.UpsertManagedNodeBundleRequest, error) {
	canonHostID, _, err := ResolveCanonicalHostID(ctx, runner, d.RawHostID, false)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	host, _, err := invClient.GetHost(ctx, canonHostID, engine.InventoryQueryRequest{})
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	ident, _, err := invClient.GetIdentity(ctx, d.IdentID, engine.InventoryQueryRequest{})
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	node, err := buildNodeEntity(d, targetID, canonHostID, d.IdentID, aliases, pickNodeOrigin(origNode))
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	return assembleBundleReq(d, host, ident, node, renameFrom), nil
}

func buildInlineUpdateBundleReq(
	ctx context.Context,
	runner clikit.SessionRunner,
	nodes []inventory.Node,
	d NodeUpsertDraft,
	origNode inventory.Node,
	targetID inventory.NodeID,
	renameFrom algebraic.Option[inventory.NodeID],
	aliases []inventory.Alias,
) (engine.UpsertManagedNodeBundleRequest, error) {
	hostID := origNode.HostRef()
	if d.ExplicitHost {
		canonHostID, _, err := ResolveCanonicalHostID(ctx, runner, d.RawHostID, true)
		if err != nil {
			return engine.UpsertManagedNodeBundleRequest{}, err
		}
		hostID = canonHostID
	}
	identID := origNode.IdentityRef()
	if d.ExplicitIdent {
		identID = d.IdentID
	}
	if err := CheckInlineSharedRefConflict(nodes, origNode.ID(), hostID, identID); err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	host, err := buildInlineHostEntity(d, hostID)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	ident, err := buildInlineIdentityEntity(d, identID)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	node, err := buildNodeEntity(d, targetID, hostID, identID, aliases, pickNodeOrigin(origNode))
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	return assembleBundleReq(d, host, ident, node, renameFrom), nil
}

func assembleBundleReq(
	d NodeUpsertDraft,
	host inventory.Host,
	ident inventory.Identity,
	node inventory.Node,
	renameFrom algebraic.Option[inventory.NodeID],
) engine.UpsertManagedNodeBundleRequest {
	return engine.UpsertManagedNodeBundleRequest{
		Host:                     host,
		Identity:                 ident,
		Node:                     node,
		RenameFrom:               renameFrom,
		SyncDerivedID:            d.SyncDerivedID,
		KeepOldIDAsAlias:         d.KeepOldIDAsAlias,
		CascadeReferences:        d.CascadeReferences,
		StrictPolicyDrift:        d.StrictPolicyDrift,
		ExpectedRevision:         d.ExpectedRevision,
		GCUnreferencedOldSecrets: d.GCUnreferencedOldSecrets,
	}
}

func buildNodeEntity(
	d NodeUpsertDraft,
	nodeID inventory.NodeID,
	hostID inventory.HostID,
	identID inventory.IdentityID,
	aliases []inventory.Alias,
	origin inventory.NodeOrigin,
) (zero inventory.Node, err error) {
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID:                   nodeID,
		HostRef:              hostID,
		IdentityRef:          identID,
		Aliases:              aliases,
		Tags:                 d.Tags,
		Proxy:                d.Proxy,
		Execution:            d.Execution,
		Privilege:            d.Privilege,
		PrivilegePasswordRef: d.PrivilegePasswordRef,
		Origin:               origin,
		Description:          d.Description,
	})
	if err != nil {
		return zero, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return node, nil
}

func buildInlineHostEntity(d NodeUpsertDraft, hostID inventory.HostID) (zero inventory.Host, err error) {
	host, err := inventory.NewHost(inventory.HostSpec{
		ID: hostID, Endpoint: d.InlineEndpoint, Description: d.Description, Tags: d.Tags,
	})
	if err != nil {
		return zero, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return host, nil
}

func buildInlineIdentityEntity(d NodeUpsertDraft, identID inventory.IdentityID) (zero inventory.Identity, err error) {
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID: identID, User: d.InlineUser, Auth: d.InlineAuth, Description: d.Description, Tags: d.Tags,
	})
	if err != nil {
		return zero, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return ident, nil
}

func pickNodeOrigin(orig inventory.Node) inventory.NodeOrigin {
	if orig.IsValid() && orig.Origin() != nil && orig.Origin().IsValid() {
		return orig.Origin()
	}
	return inventory.NewOriginManaged()
}
