package cmdasset

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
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
	subName := "add-host"
	if isUpdate {
		subName = "update-host"
	}
	spec := assetfmt.HostsLeafSpec(subName)
	f, err := parseHostUpsertFlags(spec, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.common, err, HostsHelpText)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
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

func parseHostUpsertFlags(spec cliflag.CommandSpec, args []string) (hostUpsertFlags, error) {
	var f hostUpsertFlags
	_, err := assetfmt.ParseSpecFlags(spec, args, false, &f.common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "sync-node-ids":
			f.syncNodeIDs = occ.BoolVal
		case "id":
			f.idRaw = occ.Value
		case "address":
			f.addrRaw = occ.Value
		case "alias":
			return assetfmt.ParseAliasesCSV(clikit.OccFlagLabel(occ), occ.Value, &f.aliases)
		case "desc":
			f.desc = occ.Value
		case "tag":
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
	subName := "add-identity"
	if isUpdate {
		subName = "update-identity"
	}
	spec := assetfmt.HostsLeafSpec(subName)
	f, err := assetprof.ParseIdentityUpsertFlags(spec, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.Common, err, HostsHelpText)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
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
