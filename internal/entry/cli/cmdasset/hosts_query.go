package cmdasset

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetprof"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func RunHosts(ctx context.Context, rt *clikit.Runtime, args []string) int {
	d := rt.PrepareSubcommand("hosts", args, HostsHelpText)
	if d.Handled {
		return d.ExitCode
	}
	rt, sub, rest := d.RT, d.Sub, d.Rest
	switch sub {
	case "list", "ls":
		return runHostsList(ctx, rt, rest)
	case "get", "show":
		return runHostsGet(ctx, rt, rest)
	case "add":
		return assetprof.RunHostsAdd(ctx, rt, rest, helpOf(i18n.KeyCLIHelpHostsAdd))
	case "resolve":
		return runHostsResolve(ctx, rt, rest)
	case "probe":
		return runHostsProbe(ctx, rt, rest)
	case "validate-dag":
		return runHostsValidateDAG(ctx, rt, rest)
	case "check-secret-refs":
		return runHostsCheckSecretRefs(ctx, rt, rest)
	case "default-identity":
		return assetprof.RunHostsDefaultIdentity(ctx, rt, rest, helpOf(i18n.KeyCLIHelpHostsDefaultIdentity))
	case "node", "nodes":
		return runHostsNodeGroup(ctx, rt, rest)
	case "host", "hosts":
		return runHostsHostGroup(ctx, rt, rest)
	case "identity", "identities":
		return runHostsIdentityGroup(ctx, rt, rest)
	case "profile", "profiles":
		return assetprof.RunHostsProfiles(ctx, rt, rest, helpOf(i18n.KeyCLIHelpHostsProfile))
	default:
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(clispec.Hosts(), rest), i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "hosts"), i18n.BoundStr("sub", sub)))
	}
}

func runHostsNodeGroup(ctx context.Context, rt *clikit.Runtime, args []string) int {
	helpFn := helpOf(i18n.KeyCLIHelpHostsNode)
	d := rt.PrepareSubcommand("hosts:node", args, helpFn)
	if d.Handled {
		return d.ExitCode
	}
	rt, sub, rest := d.RT, d.Sub, d.Rest
	switch sub {
	case "list", "ls":
		return runScopedAssetList(ctx, rt, assetfmt.HostsNodeLeafSpec("list"), "nodes", helpFn, rest)
	case "get", "show":
		return runScopedAssetGet(ctx, rt, assetfmt.HostsNodeLeafSpec("get"), "node", "hosts node get", helpFn, rest)
	case "add", "create":
		return runNodeUpsert(ctx, rt, false, rest)
	case "update":
		return runNodeUpsert(ctx, rt, true, rest)
	case "rename":
		return runHostsRenameNode(ctx, rt, rest)
	case "delete", "rm":
		return runAssetDelete(ctx, rt, "node", rest)
	default:
		return rt.Fail(
			clikit.ExitUsage,
			rt.EffectiveJSONForSpec(clispec.HostsNode(), rest),
			i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "hosts node"), i18n.BoundStr("sub", sub)),
		)
	}
}

func runHostsHostGroup(ctx context.Context, rt *clikit.Runtime, args []string) int {
	helpFn := helpOf(i18n.KeyCLIHelpHostsHost)
	d := rt.PrepareSubcommand("hosts:host", args, helpFn)
	if d.Handled {
		return d.ExitCode
	}
	rt, sub, rest := d.RT, d.Sub, d.Rest
	switch sub {
	case "list", "ls":
		return runScopedAssetList(ctx, rt, assetfmt.HostsHostLeafSpec("list"), "hosts", helpFn, rest)
	case "get", "show":
		return runScopedAssetGet(ctx, rt, assetfmt.HostsHostLeafSpec("get"), "host", "hosts host get", helpFn, rest)
	case "add", "create":
		return runHostUpsert(ctx, rt, false, rest)
	case "update":
		return runHostUpsert(ctx, rt, true, rest)
	case "delete", "rm":
		return runAssetDelete(ctx, rt, "host", rest)
	default:
		return rt.Fail(
			clikit.ExitUsage,
			rt.EffectiveJSONForSpec(clispec.HostsHost(), rest),
			i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "hosts host"), i18n.BoundStr("sub", sub)),
		)
	}
}

func runHostsIdentityGroup(ctx context.Context, rt *clikit.Runtime, args []string) int {
	helpFn := helpOf(i18n.KeyCLIHelpHostsIdentity)
	d := rt.PrepareSubcommand("hosts:identity", args, helpFn)
	if d.Handled {
		return d.ExitCode
	}
	rt, sub, rest := d.RT, d.Sub, d.Rest
	switch sub {
	case "list", "ls":
		return runScopedAssetList(ctx, rt, assetfmt.HostsIdentityLeafSpec("list"), "identities", helpFn, rest)
	case "get", "show":
		return runScopedAssetGet(ctx, rt, assetfmt.HostsIdentityLeafSpec("get"), "identity", "hosts identity get", helpFn, rest)
	case "add", "create":
		return runIdentityUpsert(ctx, rt, false, rest)
	case "update":
		return runIdentityUpsert(ctx, rt, true, rest)
	case "delete", "rm":
		return runAssetDelete(ctx, rt, "identity", rest)
	default:
		return rt.Fail(
			clikit.ExitUsage,
			rt.EffectiveJSONForSpec(clispec.HostsIdentity(), rest),
			i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "hosts identity"), i18n.BoundStr("sub", sub)),
		)
	}
}

func runScopedAssetList(ctx context.Context, rt *clikit.Runtime, spec cliflag.CommandSpec, kind string, helpFn func(*i18n.Localizer) string, args []string) int {
	var common clikit.CommonFlags
	var filterTag string
	var wide bool
	_, err := assetfmt.ParseSpecFlags(spec, args, false, &common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "tag":
			filterTag = strings.TrimSpace(occ.Value)
		case "wide":
			wide = occ.BoolVal
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
		return nil
	})
	lr := assetfmt.FinishLeafParse(rt, spec, args, common, err, helpFn)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	initOpts := rt.EffectiveInitOptionsFromCommon(common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[assetresolve.InventoryReadClient](clients.Inventory, "InventoryReadClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return executeHostsList(ctx, rt, client, kind, filterTag, wide, jsonOut)
	})
}

func runScopedAssetGet(ctx context.Context, rt *clikit.Runtime, spec cliflag.CommandSpec, kind, cmdLabel string, helpFn func(*i18n.Localizer) string, args []string) int {
	var common clikit.CommonFlags
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &common, nil)
	lr := assetfmt.FinishLeafParse(rt, spec, args, common, err, helpFn)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", cmdLabel), i18n.Int("count", 1), i18n.Str("usage", "<id>")))
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[assetresolve.InventoryReadClient](clients.Inventory, "InventoryReadClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return executeHostsGet(ctx, rt, clients, client, kind, pos[0], jsonOut)
	})
}

func runHostsList(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.HostsLeafSpec("list")
	var common clikit.CommonFlags
	kind, filterTag := "nodes", ""
	var wide bool
	_, err := assetfmt.ParseSpecFlags(spec, args, false, &common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "kind":
			kind = strings.ToLower(strings.TrimSpace(occ.Value))
		case "tag":
			filterTag = strings.TrimSpace(occ.Value)
		case "wide":
			wide = occ.BoolVal
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
		return nil
	})
	lr := assetfmt.FinishLeafParse(rt, spec, args, common, err, helpOf(i18n.KeyCLIHelpHostsList))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	initOpts := rt.EffectiveInitOptionsFromCommon(common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		if kind == "profiles" || kind == "profile" {
			return assetprof.ExecuteListProfiles(ctx, rt, clients, filterTag, wide, jsonOut)
		}
		client, err := clikit.RequireCap[assetresolve.InventoryReadClient](clients.Inventory, "InventoryReadClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return executeHostsList(ctx, rt, client, kind, filterTag, wide, jsonOut)
	})
}

func executeHostsList(ctx context.Context, rt *clikit.Runtime, client assetresolve.InventoryReadClient, kind, filterTag string, wide, jsonOut bool) int {
	switch kind {
	case "nodes", "node":
		return executeHostsListNodes(ctx, rt, client, filterTag, wide, jsonOut)
	case "hosts", "host":
		hosts, rev, err := client.ListHosts(ctx, engine.InventoryQueryRequest{})
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderHostsList(rt, rev, assetfmt.FilterHostsByTag(hosts, filterTag), wide, jsonOut)
	case "identities", "identity":
		idents, rev, err := client.ListIdentities(ctx, engine.InventoryQueryRequest{})
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderIdentitiesList(rt, rev, assetfmt.FilterIdentitiesByTag(idents, filterTag), wide, jsonOut)
	case "all":
		snap, err := client.GetInventorySnapshot(ctx, engine.InventoryQueryRequest{})
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderFilteredAllAssetsList(rt, snap, filterTag, wide, jsonOut)
	default:
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.EF(
				clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum,
				i18n.Str("flag", "--kind"),
				i18n.Str("allowed", "nodes|hosts|identities|profiles|all"),
				i18n.BoundStr("value", kind),
			),
		)
	}
}

func executeHostsListNodes(ctx context.Context, rt *clikit.Runtime, client assetresolve.InventoryReadClient, filterTag string, wide, jsonOut bool) int {
	snap, snapErr := client.GetInventorySnapshot(ctx, engine.InventoryQueryRequest{})
	if snapErr == nil && snap.IsValid() {
		g := snap.Graph()
		nodes := assetfmt.FilterNodesByEffectiveTag(g, g.Nodes(), g.Hosts(), filterTag)
		return assetfmt.RenderNodesList(rt, snap.Revision(), g, nodes, wide, filterTag != "", jsonOut)
	}
	if snapErr != nil && filterTag != "" {
		return rt.Fail(clikit.ExitGeneral, jsonOut, snapErr)
	}
	nodes, rev, err := client.ListNodes(ctx, engine.InventoryQueryRequest{})
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	var hosts []inventory.Host
	if filterTag != "" {
		if hosts, _, err = client.ListHosts(ctx, engine.InventoryQueryRequest{}); err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
	}
	var emptyGraph inventory.Graph
	return assetfmt.RenderNodesList(rt, rev, emptyGraph, assetfmt.FilterNodesByEffectiveTag(emptyGraph, nodes, hosts, filterTag), wide, filterTag != "", jsonOut)
}

func runHostsGet(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.HostsLeafSpec("get")
	var common clikit.CommonFlags
	kind := "node"
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &common, func(occ cliflag.Occurrence) error {
		if occ.ID == "kind" {
			kind = strings.ToLower(strings.TrimSpace(occ.Value))
			return nil
		}
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	})
	lr := assetfmt.FinishLeafParse(rt, spec, args, common, err, helpOf(i18n.KeyCLIHelpHostsGet))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "hosts get"), i18n.Int("count", 1), i18n.Str("usage", "<id>")))
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		if kind == "profile" {
			return assetprof.ExecuteGetProfile(ctx, rt, clients, pos[0], jsonOut)
		}
		client, err := clikit.RequireCap[assetresolve.InventoryReadClient](clients.Inventory, "InventoryReadClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return executeHostsGet(ctx, rt, clients, client, kind, pos[0], jsonOut)
	})
}

func executeHostsGet(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, client assetresolve.InventoryReadClient, kind, rawID string, jsonOut bool) int {
	switch kind {
	case "node":
		return renderGetNode(ctx, rt, clients, client, rawID, jsonOut)
	case "host":
		return renderGetHost(ctx, rt, clients, client, rawID, jsonOut)
	case "identity":
		return renderGetIdentity(ctx, rt, client, rawID, jsonOut)
	default:
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.EF(
				clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum,
				i18n.Str("flag", "--kind"),
				i18n.Str("allowed", "node|host|identity|profile"),
				i18n.BoundStr("value", kind),
			),
		)
	}
}

func renderGetNode(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, client assetresolve.InventoryReadClient, rawID string, jsonOut bool) int {
	id, err := inventory.ParseNodeID(rawID)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "NodeID"), i18n.BoundStr("value", rawID)))
	}
	item, rev, err := assetresolve.LookupNodeWithRevision(ctx, clients, client, rawID, id)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	var g inventory.Graph
	if snap, sErr := client.GetInventorySnapshot(ctx, engine.InventoryQueryRequest{}); sErr == nil && snap.IsValid() {
		g = snap.Graph()
	}
	return assetfmt.RenderGetNode(rt, rev, g, item, jsonOut)
}

func renderGetHost(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, client assetresolve.InventoryReadClient, rawID string, jsonOut bool) int {
	id, err := inventory.ParseHostID(rawID)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "HostID"), i18n.BoundStr("value", rawID)))
	}
	item, rev, err := assetresolve.LookupHostWithRevision(ctx, clients, client, rawID, id)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return assetfmt.RenderGetHost(rt, rev, item, jsonOut)
}

type nodeRenameClient interface {
	RenameNode(ctx context.Context, req engine.RenameNodeRequest) (engine.RenameNodeResult, error)
}

var _ nodeRenameClient = (*engine.InventoryFacade)(nil)

func runHostsRenameNode(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.HostsNodeLeafSpec("rename")
	f, err := assetfmt.ParseRenameNodeFlags(args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.Common, err, helpOf(i18n.KeyCLIHelpHostsNode))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	if len(f.Pos) != 2 || strings.TrimSpace(f.Pos[0]) == "" || strings.TrimSpace(f.Pos[1]) == "" {
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "hosts node rename"), i18n.Int("count", 2), i18n.Str("usage", "<old-id> <new-id>")),
		)
	}
	oldID, err := inventory.ParseNodeID(f.Pos[0])
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "NodeID"), i18n.BoundStr("value", f.Pos[0])))
	}
	newID, err := inventory.ParseNodeID(f.Pos[1])
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "NodeID"), i18n.BoundStr("value", f.Pos[1])))
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.ExpRevRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.Common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		mgr, mErr := clikit.RequireCap[nodeRenameClient](clients.Inventory, "NodeMutationClient")
		if mErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, mErr)
		}
		canonOldID, lErr := assetfmt.ResolveCLIRenameOldID(ctx, clients, oldID)
		if lErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, lErr)
		}
		res, rErr := mgr.RenameNode(ctx, engine.RenameNodeRequest{
			OldID: canonOldID, NewID: newID, KeepOldIDAsAlias: f.KeepAlias,
			CascadeReferences: f.CascadeRefs, StrictPolicyDrift: f.StrictDrift, ExpectedRevision: expRev,
		})
		if rErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, rErr)
		}
		return assetfmt.RenderRenameNodeResult(rt, res, jsonOut)
	})
}

func renderGetIdentity(ctx context.Context, rt *clikit.Runtime, client assetresolve.InventoryReadClient, rawID string, jsonOut bool) int {
	id, err := inventory.ParseIdentityID(rawID)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "IdentityID"), i18n.BoundStr("value", rawID)))
	}
	item, rev, err := client.GetIdentity(ctx, id, engine.InventoryQueryRequest{})
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return assetfmt.RenderGetIdentity(rt, rev, item, jsonOut)
}
