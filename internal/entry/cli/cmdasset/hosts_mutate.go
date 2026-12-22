package cmdasset

import (
	"context"
	"errors"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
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

type hostUpsertFlags struct {
	common          clikit.CommonFlags
	idRaw           string
	addrRaw         string
	explicitAddress bool
	aliases         []inventory.Alias
	explicitAliases bool
	desc            string
	explicitDesc    bool
	tags            []inventory.Tag
	explicitTags    bool
	expRevRaw       string
	syncNodeIDs     bool
}

func runHostUpsert(ctx context.Context, rt *clikit.Runtime, isUpdate bool, args []string) int {
	subName := "add"
	if isUpdate {
		subName = "update"
	}
	spec := assetfmt.HostsHostLeafSpec(subName)
	f, err := parseHostUpsertFlags(spec, isUpdate, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.common, err, helpOf(i18n.KeyCLIHelpHostsHost))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	draft, err := buildHostUpsertDraft(f, isUpdate)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	var createReq engine.HostMutationRequest
	if !isUpdate {
		if createReq, err = assetresolve.BuildCreateHostRequest(draft); err != nil {
			return rt.Fail(clikit.ExitUsage, jsonOut, err)
		}
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		return executeHostUpsert(ctx, rt, clients, draft, createReq, isUpdate, jsonOut)
	})
}

type hostUpsertClient interface {
	CreateHost(ctx context.Context, req engine.HostMutationRequest) (engine.MutationResult, error)
	UpdateHost(ctx context.Context, req engine.HostMutationRequest) (engine.MutationResult, error)
}

type identityUpsertClient interface {
	CreateIdentity(ctx context.Context, req engine.IdentityMutationRequest) (engine.MutationResult, error)
	UpdateIdentity(ctx context.Context, req engine.IdentityMutationRequest) (engine.MutationResult, error)
}

type identityReadClient interface {
	GetIdentity(ctx context.Context, id inventory.IdentityID, req engine.InventoryQueryRequest) (inventory.Identity, engine.Revision, error)
}

var (
	_ hostUpsertClient     = (*engine.InventoryFacade)(nil)
	_ identityUpsertClient = (*engine.InventoryFacade)(nil)
	_ identityReadClient   = (*engine.InventoryFacade)(nil)
)

func executeHostUpsert(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	draft assetresolve.HostUpsertDraft,
	createReq engine.HostMutationRequest,
	isUpdate bool,
	jsonOut bool,
) int {
	client, err := clikit.RequireCap[hostUpsertClient](clients.Inventory, "HostMutationClient")
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	var res engine.MutationResult
	action, subjectID := "create_host", draft.RawID.String()
	if isUpdate {
		action = "update_host"
		req, rErr := assetresolve.BuildUpdateHostRequest(ctx, clients, draft)
		if rErr != nil {
			return failAssetMutationErr(rt, jsonOut, rErr)
		}
		subjectID = req.Host.ID().String()
		res, err = client.UpdateHost(ctx, req)
	} else {
		res, err = client.CreateHost(ctx, createReq)
	}
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return assetfmt.RenderMutationResult(rt, action, subjectID, res, jsonOut)
}

func failAssetMutationErr(rt *clikit.Runtime, jsonOut bool, err error) int {
	if errors.Is(err, clikit.ErrUsage) {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	return rt.Fail(clikit.ExitGeneral, jsonOut, err)
}

func parseHostUpsertFlags(spec cliflag.CommandSpec, isUpdate bool, args []string) (hostUpsertFlags, error) {
	var f hostUpsertFlags
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &f.common, func(occ cliflag.Occurrence) error {
		return applyHostUpsertOccurrence(isUpdate, occ, &f)
	})
	if err != nil || f.common.ShowHelp {
		return f, err
	}
	cmd := "hosts host add"
	if isUpdate {
		cmd = "hosts host update"
	}
	resolvedID, idErr := assetfmt.ResolvePositionalOrFlagID(cmd, pos, f.idRaw)
	if idErr != nil {
		return f, idErr
	}
	f.idRaw = resolvedID
	return f, nil
}

func applyHostUpsertOccurrence(isUpdate bool, occ cliflag.Occurrence, f *hostUpsertFlags) error {
	switch occ.ID {
	case "sync-node-ids":
		f.syncNodeIDs = occ.BoolVal
	case "id":
		f.idRaw = occ.Value
	case "address":
		f.addrRaw = occ.Value
		f.explicitAddress = true
	case "alias":
		f.explicitAliases = true
		if isUpdate && strings.TrimSpace(occ.Value) == "" {
			f.aliases = nil
			return nil
		}
		return assetfmt.ParseAliasesCSV(clikit.OccFlagLabel(occ), occ.Value, &f.aliases)
	case "desc":
		f.desc = occ.Value
		f.explicitDesc = true
	case "tag":
		f.explicitTags = true
		if isUpdate && strings.TrimSpace(occ.Value) == "" {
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
}

func buildHostUpsertDraft(f hostUpsertFlags, isUpdate bool) (assetresolve.HostUpsertDraft, error) {
	id, err := inventory.ParseHostID(f.idRaw)
	if err != nil {
		return assetresolve.HostUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--id"), i18n.BoundStr("value", f.idRaw))
	}
	var ep netaddr.Endpoint
	if !isUpdate || f.explicitAddress || strings.TrimSpace(f.addrRaw) != "" {
		if ep, err = netaddr.ParseEndpoint(f.addrRaw); err != nil {
			return assetresolve.HostUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--address"), i18n.BoundStr("value", f.addrRaw))
		}
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return assetresolve.HostUpsertDraft{}, err
	}
	return assetresolve.HostUpsertDraft{
		RawID: id, Endpoint: ep, ExplicitAddress: f.explicitAddress || strings.TrimSpace(f.addrRaw) != "",
		Aliases: f.aliases, ExplicitAliases: f.explicitAliases,
		Description: f.desc, ExplicitDesc: f.explicitDesc,
		Tags: f.tags, ExplicitTags: f.explicitTags,
		SyncNodeIDs: f.syncNodeIDs, ExpectedRev: expRev,
	}, nil
}

func runIdentityUpsert(ctx context.Context, rt *clikit.Runtime, isUpdate bool, args []string) int {
	subName := "add"
	if isUpdate {
		subName = "update"
	}
	spec := assetfmt.HostsIdentityLeafSpec(subName)
	f, err := assetprof.ParseIdentityUpsertFlags(spec, isUpdate, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.Common, err, helpOf(i18n.KeyCLIHelpHostsIdentity))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	var createReq engine.IdentityMutationRequest
	var identID inventory.IdentityID
	if !isUpdate {
		if createReq, err = assetprof.BuildIdentityMutationRequest(f); err != nil {
			return rt.Fail(clikit.ExitUsage, jsonOut, err)
		}
		identID = createReq.Identity.ID()
	} else {
		if identID, err = inventory.ParseIdentityID(f.IDRaw); err != nil {
			return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--id"), i18n.BoundStr("value", f.IDRaw)))
		}
		if f.ExplicitAuth {
			if strings.TrimSpace(f.Auth.AuthKind) != "" {
				err = assetprof.ValidateAuthMethodFlags(f.Auth)
			} else {
				err = assetprof.ValidateAuthMethodConflicts(f.Auth)
			}
			if err != nil {
				return rt.Fail(clikit.ExitUsage, jsonOut, err)
			}
		}
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.Common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		return executeIdentityUpsert(ctx, rt, clients, f, identID, createReq, isUpdate, jsonOut)
	})
}

func executeIdentityUpsert(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	f assetprof.IdentityUpsertFlags,
	identID inventory.IdentityID,
	createReq engine.IdentityMutationRequest,
	isUpdate bool,
	jsonOut bool,
) int {
	if !isUpdate {
		return executeIdentityCreate(ctx, rt, clients, f, identID, createReq, jsonOut)
	}
	return executeIdentityUpdate(ctx, rt, clients, f, identID, jsonOut)
}

func executeIdentityCreate(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	f assetprof.IdentityUpsertFlags,
	identID inventory.IdentityID,
	createReq engine.IdentityMutationRequest,
	jsonOut bool,
) int {
	if assetprof.ShouldEnrollPasswordInteractive(f.Auth, rt, jsonOut) {
		return executeIdentityPasswordEnroll(ctx, rt, clients, f, identID, f.Auth, false, jsonOut)
	}
	client, err := clikit.RequireCap[identityUpsertClient](clients.Inventory, "IdentityMutationClient")
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	res, cErr := client.CreateIdentity(ctx, createReq)
	if cErr != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, cErr)
	}
	code := assetfmt.RenderMutationResult(rt, "create_identity", identID.String(), res, jsonOut)
	if code == clikit.ExitOK && assetprof.ShouldHintPasswordPrompt(f.Auth, rt, jsonOut) {
		assetprof.WritePasswordPromptNonTTYHint(rt, jsonOut)
	}
	return code
}

func executeIdentityUpdate(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	f assetprof.IdentityUpsertFlags,
	identID inventory.IdentityID,
	jsonOut bool,
) int {
	readClient, err := clikit.RequireCap[identityReadClient](clients.Inventory, "InventoryReadClient")
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	orig, gErr := loadIdentityForUpdate(ctx, readClient, f, identID)
	if gErr != nil {
		return failAssetMutationErr(rt, jsonOut, gErr)
	}
	effAuth := f.Auth
	if f.ExplicitAuth {
		effAuth.AuthKind = assetprof.ResolveUpdatedAuthKind(f.Auth, orig.Auth())
		if vErr := assetprof.ValidateAuthMethodFlags(effAuth); vErr != nil {
			return rt.Fail(clikit.ExitUsage, jsonOut, vErr)
		}
		if assetprof.ShouldEnrollPasswordInteractive(effAuth, rt, jsonOut) {
			return executeIdentityUpdateEnroll(ctx, rt, clients, f, identID, orig, effAuth, jsonOut)
		}
	}
	client, err := clikit.RequireCap[identityUpsertClient](clients.Inventory, "IdentityMutationClient")
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	updReq, uErr := assetprof.BuildUpdateIdentityRequest(f, orig)
	if uErr != nil {
		return failAssetMutationErr(rt, jsonOut, uErr)
	}
	res, err := client.UpdateIdentity(ctx, updReq)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	code := assetfmt.RenderMutationResult(rt, "update_identity", identID.String(), res, jsonOut)
	if code == clikit.ExitOK && f.ExplicitAuth && assetprof.ShouldHintPasswordPrompt(effAuth, rt, jsonOut) {
		assetprof.WritePasswordPromptNonTTYHint(rt, jsonOut)
	}
	return code
}

func executeIdentityUpdateEnroll(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	f assetprof.IdentityUpsertFlags,
	identID inventory.IdentityID,
	orig inventory.Identity,
	effAuth assetprof.AuthMethodFlags,
	jsonOut bool,
) int {
	if !orig.IsValid() {
		return rt.Fail(clikit.ExitGeneral, jsonOut, domi18n.WrapSentinelDetail(engine.ErrNotFound, nil, "identity "+identID.String()))
	}
	if f.SyncNodeIDs {
		flagB := "--auth-kind=password"
		if f.Auth.Enroll {
			flagB = "--enroll"
		} else if strings.TrimSpace(f.Auth.Store) != "" {
			flagB = "--store"
		}
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(
			clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags,
			i18n.Str("flag_a", "--sync-node-ids"), i18n.Str("flag_b", flagB),
		))
	}
	return executeIdentityPasswordEnroll(ctx, rt, clients, f, identID, effAuth, true, jsonOut)
}

func loadIdentityForUpdate(
	ctx context.Context,
	client identityReadClient,
	f assetprof.IdentityUpsertFlags,
	identID inventory.IdentityID,
) (zero inventory.Identity, err error) {
	orig, _, gErr := client.GetIdentity(ctx, identID, engine.InventoryQueryRequest{})
	if gErr != nil {
		if !errors.Is(gErr, engine.ErrNotFound) || !f.ExplicitUser {
			return zero, gErr
		}
		return zero, nil
	}
	return orig, nil
}

func executeIdentityPasswordEnroll(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	f assetprof.IdentityUpsertFlags,
	identID inventory.IdentityID,
	effAuth assetprof.AuthMethodFlags,
	isUpdate bool,
	jsonOut bool,
) int {
	vaultClient, err := clikit.RequireCap[vaultSagaClient](clients.Vault, "VaultSecretClient")
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	if !isUpdate {
		if rc, ok := clikit.OptionalCap[identityReadClient](clients.Inventory); ok {
			if existing, _, gErr := rc.GetIdentity(ctx, identID, engine.InventoryQueryRequest{}); gErr == nil && existing.IsValid() {
				return rt.Fail(clikit.ExitGeneral, jsonOut, domi18n.EF(
					engine.ErrAlreadyExists, domi18n.KeyCommonDuplicateItem,
					domi18n.Str("kind", "identity"), domi18n.BoundStr("value", identID.String()),
				))
			}
		}
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.ExpRevRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	prompt, err := assetfmt.NewVaultSecretPrompt(i18n.KeyInteractVaultEnrollPassTitle, i18n.KeyInteractVaultEnrollPassPrompt, identID.String())
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	var resolveOld engine.OldSecretRefsResolver
	if isUpdate {
		resolveOld = buildEnrollPasswordOldRefsResolver(identID)
	}
	req := engine.InteractiveVaultSagaRequest{
		Prompt: prompt,
		Saga: engine.VaultSagaRequest{
			TargetStore:      strings.TrimSpace(effAuth.Store),
			ResolveOldRefs:   resolveOld,
			ExpectedRevision: expRev,
			ScopeSummary:     "enroll password identity " + identID.String(),
			MutateGraph: func(_ context.Context, snap engine.InventorySnapshot, newRef secret.Ref) (inventory.Graph, error) {
				return mutateGraphForIdentityPassword(snap.Graph(), f, identID, newRef, isUpdate)
			},
		},
	}
	res, err := vaultClient.ExecuteVaultSagaInteractive(ctx, req)
	return assetfmt.RenderSagaResult(rt, "enroll_password", res, err, jsonOut)
}

func mutateGraphForIdentityPassword(
	g inventory.Graph,
	f assetprof.IdentityUpsertFlags,
	identID inventory.IdentityID,
	newRef secret.Ref,
	isUpdate bool,
) (out inventory.Graph, err error) {
	pwAuth, err := inventory.NewAuthPassword(newRef)
	if err != nil {
		return out, err
	}
	idents := g.Identities()
	matchIdx := -1
	for i, existing := range idents {
		if existing.ID().Equal(identID) {
			if !isUpdate {
				return out, domi18n.EF(engine.ErrAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "identity"), domi18n.BoundStr("value", identID.String()))
			}
			matchIdx = i
			break
		}
	}
	if isUpdate && matchIdx < 0 {
		return out, domi18n.WrapSentinelDetail(engine.ErrNotFound, nil, "identity "+identID.String())
	}
	var user option.Username
	desc, tags := f.Desc, f.Tags
	var syncSource algebraic.Option[inventory.SyncSource]
	if matchIdx >= 0 {
		orig := idents[matchIdx]
		user, syncSource = orig.User(), orig.SyncSource()
		if !f.ExplicitDesc {
			desc = orig.Description()
		}
		if !f.ExplicitTags {
			tags = orig.Tags()
		}
	}
	if matchIdx < 0 || f.ExplicitUser {
		parsedUser, uErr := option.ParseUsername(f.UserRaw)
		if uErr != nil {
			return out, i18n.WrapS(clikit.ErrUsage, uErr, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--user"), i18n.BoundStr("value", f.UserRaw))
		}
		user = parsedUser
	}
	ident, iErr := inventory.NewIdentity(inventory.IdentitySpec{
		ID: identID, User: user, Auth: pwAuth, Description: desc, Tags: tags, SyncSource: syncSource,
	})
	if iErr != nil {
		return out, domi18n.WrapSentinel(clikit.ErrUsage, iErr)
	}
	if matchIdx >= 0 {
		idents[matchIdx] = ident
	} else {
		idents = append(idents, ident)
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
