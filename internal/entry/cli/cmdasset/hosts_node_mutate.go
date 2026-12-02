package cmdasset

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetprof"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func runNodeUpsert(ctx context.Context, rt *clikit.Runtime, isUpdate bool, args []string) int {
	f, err := assetprof.ParseNodeUpsertFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if f.Common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, HostsHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.Common.JSON)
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
	f, err := parseAssetDeleteFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, HostsHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	if len(f.pos) != 1 {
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

func parseAssetDeleteFlags(args []string) (assetDeleteFlags, error) {
	var f assetDeleteFlags
	err := assetfmt.ParseLongFlags(args, &f.common, func(cur *clikit.FlagCursor, tok string) error {
		if strings.HasPrefix(tok, "--") {
			return applyAssetDeleteLongFlag(cur, tok, &f)
		}
		if strings.HasPrefix(tok, "-") && tok != "-" {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
		}
		f.pos = append(f.pos, tok)
		return nil
	})
	return f, err
}

func applyAssetDeleteLongFlag(cur *clikit.FlagCursor, tok string, f *assetDeleteFlags) error {
	name, inlineVal, hasEq := clikit.SplitLongFlag(tok)
	switch name {
	case "expected-revision":
		val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		f.expRevRaw = val
		return err
	case "delete-unused-secrets":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.delUnused = v
		return err
	case "require-unreferenced":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.reqUnref = v
		return err
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
	}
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
