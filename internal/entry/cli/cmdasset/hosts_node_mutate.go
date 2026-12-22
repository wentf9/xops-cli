package cmdasset

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetprof"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func runNodeUpsert(ctx context.Context, rt *clikit.Runtime, isUpdate bool, args []string) int {
	subName := "add"
	if isUpdate {
		subName = "update"
	}
	spec := assetfmt.HostsNodeLeafSpec(subName)
	f, err := assetprof.ParseNodeUpsertFlags(spec, isUpdate, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.Common, err, helpOf(i18n.KeyCLIHelpHostsNodeUpsert))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	if err := assetprof.ValidateNodeUpsertFlagMode(isUpdate, f); err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	draft, err := assetprof.BuildNodeOrBundleDraft(f, isUpdate)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	enrollInteractive := draft.HasInlineIdentity && assetprof.ShouldEnrollPasswordInteractive(f.Auth, rt, jsonOut)
	if enrollInteractive && isUpdate && (draft.NewID.IsSome() || draft.SyncDerivedID) {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsPasswordEnrollRenameConflict))
	}
	if enrollInteractive && isUpdate && draft.CascadeReferences {
		flagB := "--auth-kind=password"
		if f.Auth.Enroll {
			flagB = "--enroll"
		} else if strings.TrimSpace(f.Auth.Store) != "" {
			flagB = "--store"
		}
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(
			clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags,
			i18n.Str("flag_a", "--cascade-refs"), i18n.Str("flag_b", flagB),
		))
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.Common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		if enrollInteractive {
			return assetprof.ExecuteNodeBundlePasswordEnroll(ctx, rt, clients, draft, assetprof.BundleEnrollOptions{
				TargetStore: f.Auth.Store, IsUpdate: isUpdate, Verify: f.Verify, JSONOut: jsonOut,
			})
		}
		var code int
		if f.Verify || draft.HasBundle || (isUpdate && (draft.NewID.IsSome() || draft.SyncDerivedID)) {
			code = executeNodeBundleOrVerify(ctx, rt, clients, draft, isUpdate, f.Verify, jsonOut)
		} else {
			code = executeDirectNodeMutation(ctx, rt, clients, draft, isUpdate, jsonOut)
		}
		if code == clikit.ExitOK && draft.HasInlineIdentity && assetprof.ShouldHintPasswordPrompt(f.Auth, rt, jsonOut) {
			assetprof.WritePasswordPromptNonTTYHint(rt, jsonOut)
		}
		return code
	})
}

type nodeUpsertClient interface {
	CreateNode(ctx context.Context, req engine.NodeMutationRequest) (engine.MutationResult, error)
	UpdateNode(ctx context.Context, req engine.NodeMutationRequest) (engine.MutationResult, error)
}

type hostDeleteClient interface {
	DeleteHost(ctx context.Context, req engine.DeleteAssetRequest) (engine.MutationResult, error)
}

type identityDeleteClient interface {
	DeleteIdentity(ctx context.Context, req engine.DeleteAssetRequest) (engine.MutationResult, error)
}

type nodeDeleteClient interface {
	DeleteNode(ctx context.Context, req engine.DeleteAssetRequest) (engine.MutationResult, error)
}

var (
	_ nodeUpsertClient     = (*engine.InventoryFacade)(nil)
	_ hostDeleteClient     = (*engine.InventoryFacade)(nil)
	_ identityDeleteClient = (*engine.InventoryFacade)(nil)
	_ nodeDeleteClient     = (*engine.InventoryFacade)(nil)
)

func executeDirectNodeMutation(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, draft assetresolve.NodeUpsertDraft, isUpdate, jsonOut bool) int {
	client, err := clikit.RequireCap[nodeUpsertClient](clients.Inventory, "NodeMutationClient")
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	req, err := assetresolve.BuildDirectNodeMutationRequest(ctx, clients, draft, isUpdate)
	if err != nil {
		return failAssetMutationErr(rt, jsonOut, err)
	}
	action := "create_node"
	var res engine.MutationResult
	if isUpdate {
		action = "update_node"
		res, err = client.UpdateNode(ctx, req)
	} else {
		res, err = client.CreateNode(ctx, req)
	}
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return assetfmt.RenderMutationResult(rt, action, req.Node.ID().String(), res, jsonOut)
}

type assetDeleteFlags struct {
	common    clikit.CommonFlags
	expRevRaw string
	delUnused bool
	reqUnref  bool
	pos       []string
}

func runAssetDelete(ctx context.Context, rt *clikit.Runtime, kind string, args []string) int {
	spec, helpFn := assetDeleteSpecAndHelp(kind)
	f, err := parseAssetDeleteFlags(spec, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.common, err, helpFn)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	if len(f.pos) != 1 || strings.TrimSpace(f.pos[0]) == "" {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "hosts "+kind+" delete"), i18n.Int("count", 1), i18n.Str("usage", "<id>")))
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	req := engine.DeleteAssetRequest{
		ID: f.pos[0], ExpectedRevision: expRev,
		PruneOrphanedEntities:      kind == "node",
		DeleteUnusedSecrets:        f.delUnused,
		RequireSecretsUnreferenced: f.reqUnref,
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		if req, err = assetfmt.ResolveCLIDeleteAssetID(ctx, clients, kind, req); err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		res, err := dispatchDeleteAsset(ctx, clients, kind, req)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderMutationResult(rt, "delete_"+kind, req.ID, res, jsonOut)
	})
}

func assetDeleteSpecAndHelp(kind string) (cliflag.CommandSpec, func(*i18n.Localizer) string) {
	switch kind {
	case "host":
		return assetfmt.HostsHostLeafSpec("delete"), helpOf(i18n.KeyCLIHelpHostsHost)
	case "identity":
		return assetfmt.HostsIdentityLeafSpec("delete"), helpOf(i18n.KeyCLIHelpHostsIdentity)
	default:
		return assetfmt.HostsNodeLeafSpec("delete"), helpOf(i18n.KeyCLIHelpHostsNode)
	}
}

func parseAssetDeleteFlags(spec cliflag.CommandSpec, args []string) (assetDeleteFlags, error) {
	var f assetDeleteFlags
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &f.common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "expected-revision":
			f.expRevRaw = occ.Value
		case "delete-unused-secrets":
			f.delUnused = occ.BoolVal
		case "require-unreferenced":
			f.reqUnref = occ.BoolVal
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
		return nil
	})
	f.pos = pos
	return f, err
}

func dispatchDeleteAsset(ctx context.Context, clients clikit.EngineClients, kind string, req engine.DeleteAssetRequest) (res engine.MutationResult, err error) {
	switch kind {
	case "host":
		client, rErr := clikit.RequireCap[hostDeleteClient](clients.Inventory, "HostMutationClient")
		if rErr != nil {
			return res, rErr
		}
		return client.DeleteHost(ctx, req)
	case "identity":
		client, rErr := clikit.RequireCap[identityDeleteClient](clients.Inventory, "IdentityMutationClient")
		if rErr != nil {
			return res, rErr
		}
		return client.DeleteIdentity(ctx, req)
	default:
		client, rErr := clikit.RequireCap[nodeDeleteClient](clients.Inventory, "NodeMutationClient")
		if rErr != nil {
			return res, rErr
		}
		return client.DeleteNode(ctx, req)
	}
}
