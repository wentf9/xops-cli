package cmdasset

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetprof"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func runNodeUpsert(ctx context.Context, rt *clikit.Runtime, isUpdate bool, args []string) int {
	subName := "add-node"
	if isUpdate {
		subName = "update-node"
	}
	spec := assetfmt.HostsLeafSpec(subName)
	f, err := assetprof.ParseNodeUpsertFlags(spec, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.Common, err, HostsHelpText)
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
	initOpts := rt.EffectiveInitOptionsFromCommon(f.Common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		if f.Verify || draft.HasBundle || (isUpdate && (draft.NewID.IsSome() || draft.SyncDerivedID)) {
			return executeNodeBundleOrVerify(ctx, rt, runner, draft, isUpdate, f.Verify, jsonOut)
		}
		return executeDirectNodeMutation(ctx, rt, runner, draft, isUpdate, jsonOut)
	})
}

func executeDirectNodeMutation(ctx context.Context, rt *clikit.Runtime, runner clikit.SessionRunner, draft assetresolve.NodeUpsertDraft, isUpdate, jsonOut bool) int {
	client, err := assetfmt.RequireInventoryClient(runner)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	req, err := assetresolve.BuildDirectNodeMutationRequest(ctx, runner, draft, isUpdate)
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
	return assetfmt.RenderMutationResult(rt, action, res, jsonOut)
}

type assetDeleteFlags struct {
	common    clikit.CommonFlags
	expRevRaw string
	delUnused bool
	reqUnref  bool
	pos       []string
}

func runAssetDelete(ctx context.Context, rt *clikit.Runtime, kind string, args []string) int {
	spec := assetfmt.HostsLeafSpec("delete-" + kind)
	f, err := parseAssetDeleteFlags(spec, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.common, err, HostsHelpText)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	if len(f.pos) != 1 || strings.TrimSpace(f.pos[0]) == "" {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "delete-"+kind), i18n.Int("count", 1), i18n.Str("usage", "<id>")))
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	req := engine.DeleteAssetRequest{
		ID: f.pos[0], ExpectedRevision: expRev,
		DeleteUnusedSecrets: f.delUnused, RequireSecretsUnreferenced: f.reqUnref,
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireInventoryClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		if req, err = assetfmt.ResolveCLIDeleteAssetID(ctx, runner, kind, req); err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		res, err := dispatchDeleteAsset(ctx, client, kind, req)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderMutationResult(rt, "delete_"+kind, res, jsonOut)
	})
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

func dispatchDeleteAsset(ctx context.Context, client clikit.InventoryClient, kind string, req engine.DeleteAssetRequest) (engine.MutationResult, error) {
	switch kind {
	case "host":
		return client.DeleteHost(ctx, req)
	case "identity":
		return client.DeleteIdentity(ctx, req)
	default:
		return client.DeleteNode(ctx, req)
	}
}
