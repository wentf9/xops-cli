package cmdasset

import (
	"context"
	"errors"
	"io"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetprof"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type hostUpsertFlags struct {
	common      clikit.CommonFlags
	idRaw       string
	addrRaw     string
	aliases     []inventory.Alias
	desc        string
	tags        []inventory.Tag
	expRevRaw   string
	syncNodeIDs bool
}

func runHostUpsert(ctx context.Context, rt *clikit.Runtime, isUpdate bool, args []string) int {
	f, err := parseHostUpsertFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, HostsHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	draft, err := buildHostUpsertDraft(f)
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
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		return executeHostUpsert(ctx, rt, runner, draft, createReq, isUpdate, jsonOut)
	})
}

func executeHostUpsert(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	draft assetresolve.HostUpsertDraft,
	createReq engine.HostMutationRequest,
	isUpdate bool,
	jsonOut bool,
) int {
	client, err := assetfmt.RequireInventoryClient(runner)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	var res engine.MutationResult
	action := "create_host"
	if isUpdate {
		action = "update_host"
		req, rErr := assetresolve.BuildUpdateHostRequest(ctx, runner, draft)
		if rErr != nil {
			return failAssetMutationErr(rt, jsonOut, rErr)
		}
		res, err = client.UpdateHost(ctx, req)
	} else {
		res, err = client.CreateHost(ctx, createReq)
	}
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return assetfmt.RenderMutationResult(rt, action, res, jsonOut)
}

func failAssetMutationErr(rt *clikit.Runtime, jsonOut bool, err error) int {
	if errors.Is(err, clikit.ErrUsage) {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	return rt.Fail(clikit.ExitGeneral, jsonOut, err)
}

func parseHostUpsertFlags(args []string) (hostUpsertFlags, error) {
	var f hostUpsertFlags
	err := assetfmt.ParseLongFlagsWithBool(args, &f.common, "sync-node-ids", &f.syncNodeIDs, func(name, val, rawTok string) error {
		return applyHostFlagValue(name, val, rawTok, &f)
	})
	return f, err
}

func applyHostFlagValue(name, val, rawTok string, f *hostUpsertFlags) error {
	switch name {
	case "id":
		f.idRaw = val
	case "address", "endpoint":
		f.addrRaw = val
	case "alias", "aliases":
		return assetfmt.ParseAliasesCSV("--"+name, val, &f.aliases)
	case "desc", "description":
		f.desc = val
	case "tag", "tags":
		return assetfmt.ParseTagsCSV("--"+name, val, &f.tags)
	case "expected-revision":
		f.expRevRaw = val
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
	return nil
}

func buildHostUpsertDraft(f hostUpsertFlags) (assetresolve.HostUpsertDraft, error) {
	id, err := inventory.ParseHostID(f.idRaw)
	if err != nil {
		return assetresolve.HostUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--id"), i18n.BoundStr("value", f.idRaw))
	}
	ep, err := netaddr.ParseEndpoint(f.addrRaw)
	if err != nil {
		return assetresolve.HostUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--address"), i18n.BoundStr("value", f.addrRaw))
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return assetresolve.HostUpsertDraft{}, err
	}
	return assetresolve.HostUpsertDraft{
		RawID: id, Endpoint: ep, Aliases: f.aliases, Description: f.desc,
		Tags: f.tags, SyncNodeIDs: f.syncNodeIDs, ExpectedRev: expRev,
	}, nil
}

func runIdentityUpsert(ctx context.Context, rt *clikit.Runtime, isUpdate bool, args []string) int {
	f, err := assetprof.ParseIdentityUpsertFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if f.Common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, HostsHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.Common.JSON)
	req, err := assetprof.BuildIdentityMutationRequest(f)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.Common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		return executeIdentityUpsert(ctx, rt, runner, f, req, isUpdate, jsonOut)
	})
}

func executeIdentityUpsert(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	f assetprof.IdentityUpsertFlags,
	req engine.IdentityMutationRequest,
	isUpdate bool,
	jsonOut bool,
) int {
	client, err := assetfmt.RequireInventoryClient(runner)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	if !isUpdate {
		res, cErr := client.CreateIdentity(ctx, req)
		if cErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, cErr)
		}
		return assetfmt.RenderMutationResult(rt, "create_identity", res, jsonOut)
	}
	updReq, uErr := preserveIdentitySyncSourceForUpdate(ctx, client, f, req)
	if uErr != nil {
		return failAssetMutationErr(rt, jsonOut, uErr)
	}
	res, err := client.UpdateIdentity(ctx, updReq)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return assetfmt.RenderMutationResult(rt, "update_identity", res, jsonOut)
}

func preserveIdentitySyncSourceForUpdate(
	ctx context.Context,
	client clikit.InventoryClient,
	f assetprof.IdentityUpsertFlags,
	req engine.IdentityMutationRequest,
) (engine.IdentityMutationRequest, error) {
	orig, _, gErr := client.GetIdentity(ctx, req.Identity.ID(), engine.InventoryQueryRequest{})
	if gErr != nil {
		if errors.Is(gErr, engine.ErrNotFound) {
			return req, nil
		}
		return engine.IdentityMutationRequest{}, gErr
	}
	if !orig.IsValid() || orig.SyncSource().IsNone() {
		return req, nil
	}
	return assetprof.BuildIdentityMutationRequestWithSyncSource(f, orig.SyncSource())
}
