package assetresolve

import (
	"context"
	"errors"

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

// BuildUpdateHostRequest 先将 `--id`（含主机别名）解析为既有 Host 与规范 HostID，
// 完整保留 orig.SyncSource() 并剔除规范 ID 自引用后构造更新请求。
func BuildUpdateHostRequest(ctx context.Context, runner clikit.SessionRunner, d HostUpsertDraft) (engine.HostMutationRequest, error) {
	origHost, canonID, matched, err := ResolveCanonicalHost(ctx, runner, d.RawID, false)
	if err != nil {
		return engine.HostMutationRequest{}, err
	}
	if !origHost.IsValid() {
		if origHost, err = fetchExistingHostForUpdate(ctx, runner, canonID); err != nil {
			return engine.HostMutationRequest{}, err
		}
	}
	aliases := FilterCanonicalAlias(d.Aliases, canonID.String(), matched && !canonID.Equal(d.RawID))
	var syncSource algebraic.Option[inventory.SyncSource]
	if origHost.IsValid() {
		syncSource = origHost.SyncSource()
	}
	host, err := inventory.NewHost(inventory.HostSpec{
		ID: canonID, Endpoint: d.Endpoint, Aliases: aliases, Description: d.Description, Tags: d.Tags, SyncSource: syncSource,
	})
	if err != nil {
		return engine.HostMutationRequest{}, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return engine.HostMutationRequest{Host: host, SyncDerivedNodeIDs: d.SyncNodeIDs, ExpectedRevision: d.ExpectedRev}, nil
}

func fetchExistingHostForUpdate(ctx context.Context, runner clikit.SessionRunner, id inventory.HostID) (zero inventory.Host, err error) {
	inv, ok := runner.(clikit.InventoryClient)
	if !ok {
		return zero, nil
	}
	h, _, gErr := inv.GetHost(ctx, id, engine.InventoryQueryRequest{})
	if gErr != nil {
		if errors.Is(gErr, engine.ErrNotFound) {
			return zero, nil
		}
		return zero, gErr
	}
	return h, nil
}

// NodeUpsertDraft 保存已通过纯语法校验、尚未绑定规范 NodeID/HostID 的节点变更或内联资产包草稿。
type NodeUpsertDraft struct {
	RawTargetID              inventory.NodeID
	NewID                    algebraic.Option[inventory.NodeID]
	RawHostID                inventory.HostID
	ExplicitHost             bool
	IdentID                  algebraic.Option[inventory.IdentityID]
	ExplicitIdent            bool
	Profiles                 []inventory.ProfileID
	ExplicitProfiles         bool
	Aliases                  []inventory.Alias
	Tags                     []inventory.Tag
	Proxy                    option.ProxyRoute
	Execution                algebraic.Option[execution.LaunchProfile]
	Privilege                algebraic.Option[inventory.PrivilegePolicy]
	PrivilegePasswordRef     algebraic.Option[secret.Ref]
	SyncSource               algebraic.Option[inventory.SyncSource]
	Description              string
	ExpectedRevision         algebraic.Option[engine.Revision]
	GCUnreferencedOldSecrets bool
	SyncDerivedID            bool
	KeepOldIDAsAlias         bool
	CascadeReferences        bool
	StrictPolicyDrift        bool
	HasBundle                bool
	HasInlineIdentity        bool
	InlineEndpoint           netaddr.Endpoint
	InlineUser               option.Username
	InlineAuth               inventory.AuthMethod
}

type resolvedNodeFields struct {
	identID    algebraic.Option[inventory.IdentityID]
	profiles   []inventory.ProfileID
	origin     inventory.NodeOrigin
	syncSource algebraic.Option[inventory.SyncSource]
	options    option.OptionLayer
}

func createNodeFields(d NodeUpsertDraft) resolvedNodeFields {
	return resolvedNodeFields{
		identID:    d.IdentID,
		profiles:   d.Profiles,
		origin:     inventory.NewOriginManaged(),
		syncSource: d.SyncSource,
		options:    option.UnsetOptionLayer(),
	}
}

func updateNodeFields(d NodeUpsertDraft, orig inventory.Node) resolvedNodeFields {
	out := resolvedNodeFields{
		identID:    d.IdentID,
		profiles:   d.Profiles,
		origin:     pickNodeOrigin(orig),
		syncSource: d.SyncSource,
		options:    option.UnsetOptionLayer(),
	}
	if !orig.IsValid() {
		return out
	}
	if !d.ExplicitIdent {
		out.identID = orig.IdentityRef()
	}
	if !d.ExplicitProfiles {
		out.profiles = orig.Profiles()
	}
	if out.syncSource.IsNone() {
		out.syncSource = orig.SyncSource()
	}
	out.options = orig.Options()
	return out
}

// ValidateCreateDraft 在进入引擎前校验新建节点（含可选内联资产包）的领域约束。
func ValidateCreateDraft(d NodeUpsertDraft) error {
	if _, err := buildNodeEntity(d, d.RawTargetID, d.RawHostID, d.Aliases, createNodeFields(d)); err != nil {
		return err
	}
	if !d.HasBundle {
		return nil
	}
	if _, err := buildInlineHostEntity(d, d.RawHostID, algebraic.None[inventory.Host]()); err != nil {
		return err
	}
	if !d.HasInlineIdentity {
		return nil
	}
	identID, _ := d.IdentID.Get()
	_, err := buildInlineIdentityEntity(d, identID, algebraic.None[inventory.Identity]())
	return err
}

// BuildDirectNodeMutationRequest 为非内联直接 CRUD 构造请求：先解析主机别名与（更新态）节点别名，
// 完整保留原节点的 Profiles、SyncSource、Options 与可选 IdentityRef，再构造不可变 Node。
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
	fields := createNodeFields(d)
	if isUpdate {
		origNode, canonNodeID, matched, rErr := ResolveCanonicalNode(ctx, runner, d.RawTargetID)
		if rErr != nil {
			return engine.NodeMutationRequest{}, rErr
		}
		targetID = canonNodeID
		aliases = FilterCanonicalAlias(d.Aliases, canonNodeID.String(), matched && !canonNodeID.Equal(d.RawTargetID))
		fields = updateNodeFields(d, origNode)
	}
	node, err := buildNodeEntity(d, targetID, canonHostID, aliases, fields)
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

// PreparePendingEnrollmentRequest 为 `hosts add-node --verify` / `hosts quick-add --verify` 构造待核验注册请求：
// 非内联模式先将 `--host <host-alias>` 解析为规范 HostID 再构造 Node（支持可选 Identity）。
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
	node, err := buildNodeEntity(d, d.RawTargetID, hostID, d.Aliases, createNodeFields(d))
	if err != nil {
		return engine.PendingEnrollmentRequest{}, err
	}
	req := engine.PendingEnrollmentRequest{
		Node:             node,
		ExpectedRevision: d.ExpectedRevision,
		ScopeSummary:     "verify add-node " + node.ID().String(),
	}
	if d.HasBundle {
		host, hErr := buildInlineHostEntity(d, hostID, algebraic.None[inventory.Host]())
		if hErr != nil {
			return engine.PendingEnrollmentRequest{}, hErr
		}
		req.Host = algebraic.Some(host)
		if d.HasInlineIdentity {
			identID, _ := d.IdentID.Get()
			ident, iErr := buildInlineIdentityEntity(d, identID, algebraic.None[inventory.Identity]())
			if iErr != nil {
				return engine.PendingEnrollmentRequest{}, iErr
			}
			req.Identity = algebraic.Some(ident)
		}
	}
	return req, nil
}

func buildNodeEntity(
	d NodeUpsertDraft,
	nodeID inventory.NodeID,
	hostID inventory.HostID,
	aliases []inventory.Alias,
	fields resolvedNodeFields,
) (zero inventory.Node, err error) {
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID:                   nodeID,
		HostRef:              hostID,
		IdentityRef:          fields.identID,
		Profiles:             fields.profiles,
		Aliases:              aliases,
		Tags:                 d.Tags,
		Proxy:                d.Proxy,
		Execution:            d.Execution,
		Options:              fields.options,
		Privilege:            d.Privilege,
		PrivilegePasswordRef: d.PrivilegePasswordRef,
		Origin:               fields.origin,
		SyncSource:           fields.syncSource,
		Description:          d.Description,
	})
	if err != nil {
		return zero, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return node, nil
}

func buildInlineHostEntity(d NodeUpsertDraft, hostID inventory.HostID, origHostOpt algebraic.Option[inventory.Host]) (zero inventory.Host, err error) {
	spec := inventory.HostSpec{
		ID: hostID, Endpoint: d.InlineEndpoint, Description: d.Description, Tags: d.Tags,
	}
	if origHost, ok := origHostOpt.Get(); ok && origHost.IsValid() {
		spec.Aliases = origHost.Aliases()
		spec.SyncSource = origHost.SyncSource()
	}
	host, err := inventory.NewHost(spec)
	if err != nil {
		return zero, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return host, nil
}

func buildInlineIdentityEntity(d NodeUpsertDraft, identID inventory.IdentityID, origIdentOpt algebraic.Option[inventory.Identity]) (zero inventory.Identity, err error) {
	spec := inventory.IdentitySpec{
		ID: identID, User: d.InlineUser, Auth: d.InlineAuth, Description: d.Description, Tags: d.Tags,
	}
	if origIdent, ok := origIdentOpt.Get(); ok && origIdent.IsValid() {
		spec.SyncSource = origIdent.SyncSource()
	}
	ident, err := inventory.NewIdentity(spec)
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
