package cmdasset

import (
	"context"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetprof"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type enrollPasswordFlags struct {
	common       clikit.CommonFlags
	idRaw        string
	nodeRaw      string
	userRaw      string
	explicitUser bool
	refRaw       string
	store        string
	desc         string
	explicitDesc bool
	tags         []inventory.Tag
	explicitTags bool
	expRevRaw    string
	replace      bool
}

type vaultSagaClient interface {
	ExecuteVaultSagaInteractive(ctx context.Context, req engine.InteractiveVaultSagaRequest) (engine.SagaResult, error)
}

var _ vaultSagaClient = (*engine.VaultFacade)(nil)

func runVaultEnrollPassword(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.VaultLeafSpec("enroll-password")
	f, err := parseEnrollPasswordFlags(spec, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.common, err, helpOf(i18n.KeyCLIHelpVaultEnrollPassword))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	target, err := parseEnrollPasswordTarget(f)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[vaultSagaClient](clients.Vault, "VaultSecretClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		req, rErr := prepareEnrollPasswordSagaReq(ctx, clients, f, target)
		if rErr != nil {
			return failAssetMutationErr(rt, jsonOut, rErr)
		}
		res, err := client.ExecuteVaultSagaInteractive(ctx, req)
		return assetfmt.RenderSagaResult(rt, "enroll_password", res, err, jsonOut)
	})
}

type enrollPasswordTarget struct {
	hasNode bool
	identID inventory.IdentityID
	nodeID  inventory.NodeID
	userOpt algebraic.Option[option.Username]
	newRef  secret.Ref
	store   string
	expRev  algebraic.Option[engine.Revision]
}

func parseEnrollPasswordTarget(f enrollPasswordFlags) (enrollPasswordTarget, error) {
	var t enrollPasswordTarget
	hasID := strings.TrimSpace(f.idRaw) != ""
	hasNode := strings.TrimSpace(f.nodeRaw) != ""
	if hasID == hasNode {
		return t, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExactlyOneFlagRequired, i18n.Str("flag_a", "--id/--identity-id"), i18n.Str("flag_b", "--node/--node-id"))
	}
	t.hasNode = hasNode
	var err error
	if hasNode {
		if t.nodeID, err = inventory.ParseNodeID(f.nodeRaw); err != nil {
			return t, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--node"), i18n.BoundStr("value", f.nodeRaw))
		}
	} else {
		if t.identID, err = inventory.ParseIdentityID(f.idRaw); err != nil {
			return t, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--id"), i18n.BoundStr("value", f.idRaw))
		}
	}
	if f.explicitUser || strings.TrimSpace(f.userRaw) != "" {
		user, uErr := option.ParseUsername(f.userRaw)
		if uErr != nil {
			return t, i18n.WrapS(clikit.ErrUsage, uErr, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--user"), i18n.BoundStr("value", f.userRaw))
		}
		t.userOpt = algebraic.Some(user)
	}
	if t.newRef, t.store, err = assetfmt.ParseOptionalRefOrDefaultStore(f.refRaw, f.store); err != nil {
		return t, err
	}
	if t.expRev, err = assetfmt.ParseOptionalRevision(f.expRevRaw); err != nil {
		return t, err
	}
	return t, nil
}

func prepareEnrollPasswordSagaReq(
	ctx context.Context,
	clients clikit.EngineClients,
	f enrollPasswordFlags,
	t enrollPasswordTarget,
) (engine.InteractiveVaultSagaRequest, error) {
	if t.hasNode {
		return prepareNodeEnrollPasswordSagaReq(ctx, clients, f, t)
	}
	if rc, ok := clikit.OptionalCap[assetresolve.InventoryReadClient](clients.Inventory); ok {
		if snap, sErr := rc.GetInventorySnapshot(ctx, engine.InventoryQueryRequest{}); sErr == nil && snap.IsValid() {
			if err := validateIdentityPasswordEnrollTarget(snap.Graph(), t.identID, t.userOpt, f.replace); err != nil {
				return engine.InteractiveVaultSagaRequest{}, err
			}
		}
	}
	prompt, err := assetfmt.NewVaultSecretPrompt(i18n.KeyInteractVaultEnrollPassTitle, i18n.KeyInteractVaultEnrollPassPrompt, t.identID.String())
	if err != nil {
		return engine.InteractiveVaultSagaRequest{}, err
	}
	var resolveOld engine.OldSecretRefsResolver
	if f.replace {
		resolveOld = buildEnrollPasswordOldRefsResolver(t.identID)
	}
	return engine.InteractiveVaultSagaRequest{
		Prompt: prompt,
		Saga: engine.VaultSagaRequest{
			NewRef:           t.newRef,
			TargetStore:      t.store,
			ResolveOldRefs:   resolveOld,
			ExpectedRevision: t.expRev,
			ScopeSummary:     "enroll password identity " + t.identID.String(),
			MutateGraph: func(_ context.Context, snap engine.InventorySnapshot, ref secret.Ref) (inventory.Graph, error) {
				return upsertPasswordIdentityPatchInGraph(snap.Graph(), t.identID, t.userOpt, ref, f)
			},
		},
	}, nil
}

func prepareNodeEnrollPasswordSagaReq(
	ctx context.Context,
	clients clikit.EngineClients,
	f enrollPasswordFlags,
	t enrollPasswordTarget,
) (engine.InteractiveVaultSagaRequest, error) {
	canonNodeID, err := assetfmt.ResolveVaultTargetNodeID(ctx, clients, t.nodeID)
	if err != nil {
		return engine.InteractiveVaultSagaRequest{}, err
	}
	if rc, ok := clikit.OptionalCap[assetresolve.InventoryReadClient](clients.Inventory); ok {
		if snap, sErr := rc.GetInventorySnapshot(ctx, engine.InventoryQueryRequest{}); sErr == nil && snap.IsValid() {
			if _, pErr := planNodePasswordEnroll(snap.Graph(), canonNodeID, t.userOpt, f.replace); pErr != nil {
				return engine.InteractiveVaultSagaRequest{}, pErr
			}
		}
	}
	promptSubject := assetfmt.ResolveVaultTargetPromptSubject(ctx, clients, canonNodeID)
	prompt, err := assetfmt.NewVaultSecretPrompt(i18n.KeyInteractVaultEnrollPassTitle, i18n.KeyInteractVaultEnrollPassPrompt, promptSubject)
	if err != nil {
		return engine.InteractiveVaultSagaRequest{}, err
	}
	var resolveOld engine.OldSecretRefsResolver
	if f.replace {
		resolveOld = buildNodeEnrollPasswordOldRefsResolver(canonNodeID)
	}
	return engine.InteractiveVaultSagaRequest{
		Prompt: prompt,
		Saga: engine.VaultSagaRequest{
			NodeID:           canonNodeID.String(),
			NewRef:           t.newRef,
			TargetStore:      t.store,
			ResolveOldRefs:   resolveOld,
			ExpectedRevision: t.expRev,
			ScopeSummary:     "enroll password node " + canonNodeID.String(),
			MutateGraph: func(_ context.Context, snap engine.InventorySnapshot, ref secret.Ref) (inventory.Graph, error) {
				return applyNodePasswordEnrollInGraph(snap.Graph(), canonNodeID, t.userOpt, ref, f)
			},
		},
	}, nil
}

func parseEnrollPasswordFlags(spec cliflag.CommandSpec, args []string) (enrollPasswordFlags, error) {
	var f enrollPasswordFlags
	_, err := assetfmt.ParseSpecFlags(spec, args, false, &f.common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "replace":
			f.replace = occ.BoolVal
		case "id":
			f.idRaw = occ.Value
		case "node":
			f.nodeRaw = occ.Value
		case "user":
			f.userRaw = occ.Value
			f.explicitUser = true
		case "ref":
			f.refRaw = occ.Value
		case "store":
			f.store = occ.Value
		case "desc":
			f.desc = occ.Value
			f.explicitDesc = true
		case "tag":
			f.explicitTags = true
			if strings.TrimSpace(occ.Value) == "" {
				f.tags = nil
				return nil
			}
			return assetfmt.ParseTagsCSV(clikit.OccFlagLabel(occ), occ.Value, &f.tags)
		case "expected-revision":
			f.expRevRaw = occ.Value
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
		return nil
	})
	return f, err
}

func buildEnrollPasswordOldRefsResolver(id inventory.IdentityID) engine.OldSecretRefsResolver {
	return func(_ context.Context, snap engine.InventorySnapshot) (algebraic.Option[secret.Ref], []secret.Ref, error) {
		if !snap.IsValid() {
			return algebraic.None[secret.Ref](), nil, nil
		}
		primary, extra := resolveIdentityOldSecretRefs(snap.Graph(), id)
		return primary, extra, nil
	}
}

func buildNodeEnrollPasswordOldRefsResolver(nodeID inventory.NodeID) engine.OldSecretRefsResolver {
	return func(_ context.Context, snap engine.InventorySnapshot) (algebraic.Option[secret.Ref], []secret.Ref, error) {
		if !snap.IsValid() {
			return algebraic.None[secret.Ref](), nil, nil
		}
		g := snap.Graph()
		node, found := assetresolve.FindNodeByIDOrAlias(g.Nodes(), nodeID)
		if !found {
			return algebraic.None[secret.Ref](), nil, nil
		}
		directID, hasDirect := node.IdentityRef().Get()
		if !hasDirect || !isIdentityExclusiveToNode(g, node.ID(), directID) {
			return algebraic.None[secret.Ref](), nil, nil
		}
		primary, extra := resolveIdentityOldSecretRefs(g, directID)
		return primary, extra, nil
	}
}

func resolveIdentityOldSecretRefs(g inventory.Graph, id inventory.IdentityID) (algebraic.Option[secret.Ref], []secret.Ref) {
	return assetprof.ResolveIdentitySecretRefs(g, id)
}

func identityHasVaultSecretRefs(g inventory.Graph, id inventory.IdentityID) bool {
	prim, _ := resolveIdentityOldSecretRefs(g, id)
	return prim.IsSome()
}

func isIdentityExclusiveToNode(g inventory.Graph, nodeID inventory.NodeID, identID inventory.IdentityID) bool {
	refs := g.FindIdentityReferences(identID)
	if len(refs) == 0 {
		return false
	}
	for _, ref := range refs {
		if ref.Location != inventory.AssetRefNodeIdentity || !ref.FromNode.Equal(nodeID) {
			return false
		}
	}
	return true
}

func validateIdentityPasswordEnrollTarget(g inventory.Graph, id inventory.IdentityID, userOpt algebraic.Option[option.Username], replace bool) error {
	for _, existing := range g.Identities() {
		if !existing.ID().Equal(id) {
			continue
		}
		if !replace && identityHasVaultSecretRefs(g, id) {
			return i18n.EF(engine.ErrAlreadyExists, i18n.KeyCLIVaultIdentityExists, i18n.BoundStr("id", id.String()))
		}
		return nil
	}
	if userOpt.IsNone() {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "creds enroll-password"), i18n.Str("flag", "--user"))
	}
	return nil
}

type nodePasswordEnrollPlan struct {
	nodeIdx       int
	node          inventory.Node
	targetIdentID inventory.IdentityID
	rebindNode    bool
	fallbackUser  option.Username
	hasFallback   bool
}

func planNodePasswordEnroll(g inventory.Graph, nodeID inventory.NodeID, userOpt algebraic.Option[option.Username], replace bool) (nodePasswordEnrollPlan, error) {
	var p nodePasswordEnrollPlan
	nodes := g.Nodes()
	idx := -1
	for i, n := range nodes {
		if n.ID().Equal(nodeID) {
			idx = i
			break
		}
	}
	if idx < 0 {
		for i, n := range nodes {
			if assetresolve.NodeHasAlias(n, nodeID.String()) {
				idx = i
				break
			}
		}
	}
	if idx < 0 {
		return p, i18n.EF(engine.ErrNotFound, i18n.KeyCLIVaultNodeNotFound, i18n.BoundStr("id", nodeID.String()))
	}
	p.nodeIdx = idx
	p.node = nodes[idx]
	if directID, hasDirect := p.node.IdentityRef().Get(); hasDirect && isIdentityExclusiveToNode(g, p.node.ID(), directID) {
		if !replace && identityHasVaultSecretRefs(g, directID) {
			return p, i18n.EF(engine.ErrAlreadyExists, i18n.KeyCLIVaultIdentityExists, i18n.BoundStr("id", directID.String()))
		}
		p.targetIdentID = directID
		p.rebindNode = false
		return p, nil
	}
	derivedRaw := inventory.FormatBoundedDerivedID("id-", p.node.ID().String())
	derivedID, err := inventory.ParseIdentityID(derivedRaw)
	if err != nil {
		return p, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "IdentityID"), i18n.BoundStr("value", derivedRaw))
	}
	if slices.ContainsFunc(g.Identities(), func(it inventory.Identity) bool { return it.ID().Equal(derivedID) }) {
		return p, i18n.EF(engine.ErrAlreadyExists, i18n.KeyCLIVaultDerivedIdentityConflict, i18n.BoundStr("node", p.node.ID().String()), i18n.BoundStr("id", derivedID.String()))
	}
	if userOpt.IsNone() {
		if effID, ok := g.EffectiveNodeIdentity(p.node); ok {
			if idx := slices.IndexFunc(g.Identities(), func(it inventory.Identity) bool { return it.ID().Equal(effID) }); idx >= 0 {
				p.fallbackUser = g.Identities()[idx].User()
				p.hasFallback = p.fallbackUser.IsValid()
			}
		}
		if !p.hasFallback {
			return p, i18n.EF(clikit.ErrUsage, i18n.KeyCLIVaultNodeNoEffectiveUser, i18n.BoundStr("node", p.node.ID().String()))
		}
	}
	p.targetIdentID = derivedID
	p.rebindNode = true
	return p, nil
}

func applyNodePasswordEnrollInGraph(
	g inventory.Graph,
	nodeID inventory.NodeID,
	userOpt algebraic.Option[option.Username],
	ref secret.Ref,
	f enrollPasswordFlags,
) (out inventory.Graph, err error) {
	plan, err := planNodePasswordEnroll(g, nodeID, userOpt, f.replace)
	if err != nil {
		return out, err
	}
	effUserOpt := userOpt
	if effUserOpt.IsNone() && plan.hasFallback {
		effUserOpt = algebraic.Some(plan.fallbackUser)
	}
	auth, aErr := inventory.NewAuthPassword(ref)
	if aErr != nil {
		return out, aErr
	}
	idents, err := upsertIdentitySliceForEnroll(g, plan.targetIdentID, effUserOpt, auth, f)
	if err != nil {
		return out, err
	}
	nodes := g.Nodes()
	if plan.rebindNode {
		orig := plan.node
		rebound, nErr := inventory.NewNode(inventory.NodeSpec{
			ID:                   orig.ID(),
			HostRef:              orig.HostRef(),
			IdentityRef:          algebraic.Some(plan.targetIdentID),
			Profiles:             orig.Profiles(),
			Aliases:              orig.Aliases(),
			Tags:                 orig.Tags(),
			Proxy:                orig.Proxy(),
			Execution:            orig.Execution(),
			Options:              orig.Options(),
			Privilege:            orig.Privilege(),
			PrivilegePasswordRef: orig.PrivilegePasswordRef(),
			Origin:               orig.Origin(),
			SyncSource:           orig.SyncSource(),
			Description:          orig.Description(),
		})
		if nErr != nil {
			return out, nErr
		}
		nodes[plan.nodeIdx] = rebound
	}
	return inventory.NewGraph(inventory.GraphSpec{
		Hosts:           g.Hosts(),
		Identities:      idents,
		Profiles:        g.Profiles(),
		DefaultIdentity: g.DefaultIdentity(),
		Nodes:           nodes,
		KnownStores:     g.KnownStores(),
	})
}

func upsertPasswordIdentityPatchInGraph(
	g inventory.Graph,
	id inventory.IdentityID,
	userOpt algebraic.Option[option.Username],
	ref secret.Ref,
	f enrollPasswordFlags,
) (out inventory.Graph, err error) {
	auth, aErr := inventory.NewAuthPassword(ref)
	if aErr != nil {
		return out, aErr
	}
	idents, err := upsertIdentitySliceForEnroll(g, id, userOpt, auth, f)
	if err != nil {
		return out, err
	}
	return inventory.NewGraph(inventory.GraphSpec{
		Hosts:           g.Hosts(),
		Identities:      idents,
		Profiles:        g.Profiles(),
		DefaultIdentity: g.DefaultIdentity(),
		Nodes:           g.Nodes(),
		KnownStores:     g.KnownStores(),
	})
}

func upsertIdentitySliceForEnroll(
	g inventory.Graph,
	id inventory.IdentityID,
	userOpt algebraic.Option[option.Username],
	auth inventory.AuthMethod,
	f enrollPasswordFlags,
) ([]inventory.Identity, error) {
	idents := g.Identities()
	matchIdx := -1
	for i, existing := range idents {
		if !existing.ID().Equal(id) {
			continue
		}
		if !f.replace && identityHasVaultSecretRefs(g, id) {
			return nil, i18n.EF(engine.ErrAlreadyExists, i18n.KeyCLIVaultIdentityExists, i18n.BoundStr("id", id.String()))
		}
		matchIdx = i
		break
	}
	var user option.Username
	desc, tags := f.desc, f.tags
	var preservedSync algebraic.Option[inventory.SyncSource]
	if matchIdx >= 0 {
		orig := idents[matchIdx]
		user, preservedSync = orig.User(), orig.SyncSource()
		if !f.explicitDesc {
			desc = orig.Description()
		}
		if !f.explicitTags {
			tags = orig.Tags()
		}
	}
	if explicitU, hasU := userOpt.Get(); hasU {
		user = explicitU
	} else if matchIdx < 0 {
		return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "creds enroll-password"), i18n.Str("flag", "--user"))
	}
	ident, iErr := inventory.NewIdentity(inventory.IdentitySpec{
		ID: id, User: user, Auth: auth, Description: desc, Tags: tags, SyncSource: preservedSync,
	})
	if iErr != nil {
		return nil, iErr
	}
	if matchIdx >= 0 {
		idents[matchIdx] = ident
	} else {
		idents = append(idents, ident)
	}
	return idents, nil
}

func upsertPasswordIdentityInGraph(
	g inventory.Graph,
	id inventory.IdentityID,
	user option.Username,
	ref secret.Ref,
	desc string,
	tags []inventory.Tag,
	replace bool,
) (inventory.Graph, error) {
	var userOpt algebraic.Option[option.Username]
	if user.IsValid() {
		userOpt = algebraic.Some(user)
	}
	return upsertPasswordIdentityPatchInGraph(g, id, userOpt, ref, enrollPasswordFlags{
		desc:         desc,
		explicitDesc: desc != "",
		tags:         tags,
		explicitTags: len(tags) > 0,
		replace:      replace,
	})
}

type setNodePrivFlags struct {
	common    clikit.CommonFlags
	nodeRaw   string
	refRaw    string
	store     string
	expRevRaw string
}

func runVaultSetNodePrivilege(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.VaultLeafSpec("set-node-privilege")
	f, err := parseSetNodePrivFlags(spec, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.common, err, helpOf(i18n.KeyCLIHelpVaultSetNodePriv))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	rawNodeID, err := inventory.ParseNodeID(f.nodeRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--node"), i18n.BoundStr("value", f.nodeRaw)))
	}
	if _, err := buildSetNodePrivSagaReq(f, rawNodeID, rawNodeID.String()); err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[vaultSagaClient](clients.Vault, "VaultSecretClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		canonNodeID, rErr := assetfmt.ResolveVaultTargetNodeID(ctx, clients, rawNodeID)
		if rErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, rErr)
		}
		promptSubject := assetfmt.ResolveVaultTargetPromptSubject(ctx, clients, canonNodeID)
		req, bErr := buildSetNodePrivSagaReq(f, canonNodeID, promptSubject)
		if bErr != nil {
			return rt.Fail(clikit.ExitUsage, jsonOut, bErr)
		}
		res, err := client.ExecuteVaultSagaInteractive(ctx, req)
		return assetfmt.RenderSagaResult(rt, "set_node_privilege", res, err, jsonOut)
	})
}

func parseSetNodePrivFlags(spec cliflag.CommandSpec, args []string) (setNodePrivFlags, error) {
	var f setNodePrivFlags
	_, err := assetfmt.ParseSpecFlags(spec, args, false, &f.common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "node":
			f.nodeRaw = occ.Value
		case "ref":
			f.refRaw = occ.Value
		case "store":
			f.store = occ.Value
		case "expected-revision":
			f.expRevRaw = occ.Value
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
		return nil
	})
	return f, err
}

func buildSetNodePrivSagaReq(f setNodePrivFlags, nodeID inventory.NodeID, promptSubject string) (engine.InteractiveVaultSagaRequest, error) {
	newRef, store, err := assetfmt.ParseOptionalRefOrDefaultStore(f.refRaw, f.store)
	if err != nil {
		return engine.InteractiveVaultSagaRequest{}, err
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return engine.InteractiveVaultSagaRequest{}, err
	}
	if strings.TrimSpace(promptSubject) == "" {
		promptSubject = nodeID.String()
	}
	prompt, err := assetfmt.NewVaultSecretPrompt(i18n.KeyInteractVaultNodePrivTitle, i18n.KeyInteractVaultNodePrivPrompt, promptSubject)
	if err != nil {
		return engine.InteractiveVaultSagaRequest{}, err
	}
	return engine.InteractiveVaultSagaRequest{
		Prompt: prompt,
		Saga: engine.VaultSagaRequest{
			NodeID:           nodeID.String(),
			NewRef:           newRef,
			TargetStore:      store,
			ResolveOldRefs:   buildNodePrivOldRefsResolver(nodeID),
			ExpectedRevision: expRev,
			ScopeSummary:     "set privilege secret for node " + nodeID.String(),
			MutateGraph: func(_ context.Context, snap engine.InventorySnapshot, ref secret.Ref) (inventory.Graph, error) {
				return bindNodePrivilegeInGraph(snap.Graph(), nodeID, ref)
			},
		},
	}, nil
}

func bindNodePrivilegeInGraph(g inventory.Graph, nodeID inventory.NodeID, ref secret.Ref) (out inventory.Graph, err error) {
	nodes := g.Nodes()
	for i, existing := range nodes {
		if existing.ID() != nodeID && !assetresolve.NodeHasAlias(existing, nodeID.String()) {
			continue
		}
		updated, nErr := inventory.NewNode(inventory.NodeSpec{
			ID:                   existing.ID(),
			HostRef:              existing.HostRef(),
			IdentityRef:          existing.IdentityRef(),
			Profiles:             existing.Profiles(),
			Aliases:              existing.Aliases(),
			Tags:                 existing.Tags(),
			Proxy:                existing.Proxy(),
			Execution:            existing.Execution(),
			Options:              existing.Options(),
			Privilege:            existing.Privilege(),
			PrivilegePasswordRef: algebraic.Some(ref),
			Origin:               existing.Origin(),
			SyncSource:           existing.SyncSource(),
			Description:          existing.Description(),
		})
		if nErr != nil {
			return out, nErr
		}
		nodes[i] = updated
		return inventory.NewGraph(inventory.GraphSpec{
			Hosts:           g.Hosts(),
			Identities:      g.Identities(),
			Profiles:        g.Profiles(),
			DefaultIdentity: g.DefaultIdentity(),
			Nodes:           nodes,
			KnownStores:     g.KnownStores(),
		})
	}
	return out, i18n.EF(engine.ErrNotFound, i18n.KeyCLIVaultNodeNotFound, i18n.BoundStr("id", nodeID.String()))
}

func buildNodePrivOldRefsResolver(nodeID inventory.NodeID) engine.OldSecretRefsResolver {
	return func(_ context.Context, snap engine.InventorySnapshot) (algebraic.Option[secret.Ref], []secret.Ref, error) {
		if !snap.IsValid() {
			return algebraic.None[secret.Ref](), nil, nil
		}
		return resolveNodeOldPrivRef(snap.Graph(), nodeID), nil, nil
	}
}

func resolveNodeOldPrivRef(g inventory.Graph, nodeID inventory.NodeID) algebraic.Option[secret.Ref] {
	for _, existing := range g.Nodes() {
		if existing.ID() != nodeID && !assetresolve.NodeHasAlias(existing, nodeID.String()) {
			continue
		}
		if oldRef, ok := existing.PrivilegePasswordRef().Get(); ok && oldRef.IsValid() {
			return algebraic.Some(oldRef)
		}
		return algebraic.None[secret.Ref]()
	}
	return algebraic.None[secret.Ref]()
}
