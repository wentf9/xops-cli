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
	"github.com/wentf9/xops-cli/internal/i18n"
)

type HostUpsertDraft struct {
	RawID           inventory.HostID
	Endpoint        netaddr.Endpoint
	ExplicitAddress bool
	Aliases         []inventory.Alias
	ExplicitAliases bool
	Description     string
	ExplicitDesc    bool
	Tags            []inventory.Tag
	ExplicitTags    bool
	SyncNodeIDs     bool
	ExpectedRev     algebraic.Option[engine.Revision]
}

func BuildCreateHostRequest(d HostUpsertDraft) (engine.HostMutationRequest, error) {
	host, err := inventory.NewHost(inventory.HostSpec{
		ID: d.RawID, Endpoint: d.Endpoint, Aliases: d.Aliases, Description: d.Description, Tags: d.Tags,
	})
	if err != nil {
		return engine.HostMutationRequest{}, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return engine.HostMutationRequest{Host: host, SyncDerivedNodeIDs: d.SyncNodeIDs, ExpectedRevision: d.ExpectedRev}, nil
}

func BuildUpdateHostRequest(ctx context.Context, clients clikit.EngineClients, d HostUpsertDraft) (engine.HostMutationRequest, error) {
	origHost, canonID, matched, err := ResolveCanonicalHost(ctx, clients, d.RawID, false)
	if err != nil {
		return engine.HostMutationRequest{}, err
	}
	if !origHost.IsValid() {
		if origHost, err = fetchExistingHostForUpdate(ctx, clients, canonID); err != nil {
			return engine.HostMutationRequest{}, err
		}
	}
	spec, err := mergeHostSpecForUpdate(d, origHost, canonID, matched && !canonID.Equal(d.RawID))
	if err != nil {
		return engine.HostMutationRequest{}, err
	}
	host, err := inventory.NewHost(spec)
	if err != nil {
		return engine.HostMutationRequest{}, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return engine.HostMutationRequest{Host: host, SyncDerivedNodeIDs: d.SyncNodeIDs, ExpectedRevision: d.ExpectedRev}, nil
}

func mergeHostSpecForUpdate(d HostUpsertDraft, origHost inventory.Host, canonID inventory.HostID, resolvedFromAlias bool) (inventory.HostSpec, error) {
	ep := d.Endpoint
	if !d.ExplicitAddress {
		if !origHost.IsValid() {
			return inventory.HostSpec{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "hosts host update"), i18n.Str("flag", "--address"))
		}
		ep = origHost.Endpoint()
	}
	spec := inventory.HostSpec{ID: canonID, Endpoint: ep, Aliases: d.Aliases, Description: d.Description, Tags: d.Tags}
	if origHost.IsValid() {
		spec.SyncSource = origHost.SyncSource()
		if !d.ExplicitAliases {
			spec.Aliases = origHost.Aliases()
		}
		if !d.ExplicitDesc {
			spec.Description = origHost.Description()
		}
		if !d.ExplicitTags {
			spec.Tags = origHost.Tags()
		}
	}
	if d.ExplicitAliases {
		spec.Aliases = FilterCanonicalAlias(d.Aliases, canonID.String(), resolvedFromAlias)
	}
	return spec, nil
}

func fetchExistingHostForUpdate(ctx context.Context, clients clikit.EngineClients, id inventory.HostID) (zero inventory.Host, err error) {
	getter, ok := clikit.OptionalCap[hostGetter](clients.Inventory)
	if !ok {
		return zero, nil
	}
	h, _, gErr := getter.GetHost(ctx, id, engine.InventoryQueryRequest{})
	if gErr != nil {
		if errors.Is(gErr, engine.ErrNotFound) {
			return zero, nil
		}
		return zero, gErr
	}
	return h, nil
}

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
	ExplicitAliases          bool
	Tags                     []inventory.Tag
	ExplicitTags             bool
	Proxy                    option.ProxyRoute
	ExplicitProxy            bool
	Execution                algebraic.Option[execution.LaunchProfile]
	ExplicitExec             bool
	ExplicitDialect          bool
	DialectRaw               string
	ExplicitInterp           bool
	InterpRaw                string
	ExplicitLogin            bool
	LoginRaw                 string
	Privilege                algebraic.Option[inventory.PrivilegePolicy]
	ExplicitPrivMethod       bool
	ExplicitPrivNonInteract  bool
	PrivNonInteract          bool
	ExplicitPrivPromptPat    bool
	PrivPromptPatRaw         string
	PrivilegePasswordRef     algebraic.Option[secret.Ref]
	ExplicitPrivRef          bool
	SyncSource               algebraic.Option[inventory.SyncSource]
	Description              string
	ExplicitDesc             bool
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
	identID              algebraic.Option[inventory.IdentityID]
	profiles             []inventory.ProfileID
	aliases              []inventory.Alias
	tags                 []inventory.Tag
	proxy                option.ProxyRoute
	execution            algebraic.Option[execution.LaunchProfile]
	privilege            algebraic.Option[inventory.PrivilegePolicy]
	privilegePasswordRef algebraic.Option[secret.Ref]
	description          string
	origin               inventory.NodeOrigin
	syncSource           algebraic.Option[inventory.SyncSource]
	options              option.OptionLayer
}

func createNodeFields(d NodeUpsertDraft) resolvedNodeFields {
	return resolvedNodeFields{
		identID:              d.IdentID,
		profiles:             d.Profiles,
		aliases:              d.Aliases,
		tags:                 d.Tags,
		proxy:                d.Proxy,
		execution:            d.Execution,
		privilege:            d.Privilege,
		privilegePasswordRef: d.PrivilegePasswordRef,
		description:          d.Description,
		origin:               inventory.NewOriginManaged(),
		syncSource:           d.SyncSource,
		options:              option.UnsetOptionLayer(),
	}
}

func ValidateCreateDraft(d NodeUpsertDraft) error {
	if _, err := buildNodeEntity(d.RawTargetID, d.RawHostID, createNodeFields(d)); err != nil {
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

func BuildDirectNodeMutationRequest(
	ctx context.Context,
	clients clikit.EngineClients,
	d NodeUpsertDraft,
	isUpdate bool,
) (engine.NodeMutationRequest, error) {
	targetID := d.RawTargetID
	fields := createNodeFields(d)
	var canonHostID inventory.HostID
	if isUpdate {
		origNode, canonNodeID, matched, rErr := ResolveCanonicalNode(ctx, clients, d.RawTargetID)
		if rErr != nil {
			return engine.NodeMutationRequest{}, rErr
		}
		targetID = canonNodeID
		resolvedFromAlias := matched && !canonNodeID.Equal(d.RawTargetID)
		var uErr error
		if fields, uErr = updateNodeFields(d, origNode, canonNodeID.String(), resolvedFromAlias); uErr != nil {
			return engine.NodeMutationRequest{}, uErr
		}
		var hErr error
		if canonHostID, hErr = resolveNodeUpdateHostID(ctx, clients, d, origNode); hErr != nil {
			return engine.NodeMutationRequest{}, hErr
		}
	} else {
		var hErr error
		if canonHostID, _, hErr = ResolveCanonicalHostID(ctx, clients, d.RawHostID, false); hErr != nil {
			return engine.NodeMutationRequest{}, hErr
		}
	}
	node, err := buildNodeEntity(targetID, canonHostID, fields)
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

func resolveNodeUpdateHostID(
	ctx context.Context,
	clients clikit.EngineClients,
	d NodeUpsertDraft,
	origNode inventory.Node,
) (inventory.HostID, error) {
	if d.ExplicitHost {
		canonHostID, _, err := ResolveCanonicalHostID(ctx, clients, d.RawHostID, false)
		return canonHostID, err
	}
	if origNode.IsValid() {
		return origNode.HostRef(), nil
	}
	if d.RawHostID.IsValid() {
		canonHostID, _, err := ResolveCanonicalHostID(ctx, clients, d.RawHostID, false)
		return canonHostID, err
	}
	var zero inventory.HostID
	return zero, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "hosts node update"), i18n.Str("flag", "--host"))
}

func PreparePendingEnrollmentRequest(
	ctx context.Context,
	clients clikit.EngineClients,
	d NodeUpsertDraft,
) (engine.PendingEnrollmentRequest, error) {
	hostID := d.RawHostID
	if !d.HasBundle {
		canonHostID, _, err := ResolveCanonicalHostID(ctx, clients, d.RawHostID, false)
		if err != nil {
			return engine.PendingEnrollmentRequest{}, err
		}
		hostID = canonHostID
	}
	node, err := buildNodeEntity(d.RawTargetID, hostID, createNodeFields(d))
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
	nodeID inventory.NodeID,
	hostID inventory.HostID,
	fields resolvedNodeFields,
) (zero inventory.Node, err error) {
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID:                   nodeID,
		HostRef:              hostID,
		IdentityRef:          fields.identID,
		Profiles:             fields.profiles,
		Aliases:              fields.aliases,
		Tags:                 fields.tags,
		Proxy:                fields.proxy,
		Execution:            fields.execution,
		Options:              fields.options,
		Privilege:            fields.privilege,
		PrivilegePasswordRef: fields.privilegePasswordRef,
		Origin:               fields.origin,
		SyncSource:           fields.syncSource,
		Description:          fields.description,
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
		if !d.ExplicitDesc {
			spec.Description = origHost.Description()
		}
		if !d.ExplicitTags {
			spec.Tags = origHost.Tags()
		}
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
		if !d.ExplicitDesc {
			spec.Description = origIdent.Description()
		}
		if !d.ExplicitTags {
			spec.Tags = origIdent.Tags()
		}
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
