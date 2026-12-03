package cmdasset

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetprof"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RunHosts 执行 `xops hosts`（别名 `host` / `inventory`）全量资产查询、目标解析、DAG 校验与 CAS CRUD 命令。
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
	case "resolve":
		return runHostsResolve(ctx, rt, rest)
	case "probe":
		return runHostsProbe(ctx, rt, rest)
	case "validate-dag":
		return runHostsValidateDAG(ctx, rt, rest)
	case "check-secret-refs":
		return runHostsCheckSecretRefs(ctx, rt, rest)
	case "quick-add":
		return assetprof.RunHostsQuickAdd(ctx, rt, rest, HostsHelpText)
	case "profiles", "profile":
		return assetprof.RunHostsProfiles(ctx, rt, rest, HostsHelpText)
	case "set-default-identity":
		return assetprof.RunHostsSetDefaultIdentity(ctx, rt, rest, HostsHelpText)
	case "add-host", "create-host", "update-host":
		return runHostUpsert(ctx, rt, sub == "update-host", rest)
	case "delete-host":
		return runAssetDelete(ctx, rt, "host", rest)
	case "add-identity", "create-identity", "update-identity":
		return runIdentityUpsert(ctx, rt, sub == "update-identity", rest)
	case "delete-identity":
		return runAssetDelete(ctx, rt, "identity", rest)
	case "add-node", "create-node", "update-node":
		return runNodeUpsert(ctx, rt, sub == "update-node", rest)
	case "rename-node":
		return runHostsRenameNode(ctx, rt, rest)
	case "delete-node":
		return runAssetDelete(ctx, rt, "node", rest)
	default:
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", rest)), i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "hosts"), i18n.BoundStr("sub", sub)))
	}
}

type hostsListFlags struct {
	common    clikit.CommonFlags
	kind      string
	filterTag string
}

func runHostsList(ctx context.Context, rt *clikit.Runtime, args []string) int {
	f, err := parseHostsListFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, HostsHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		if f.kind == "profiles" || f.kind == "profile" {
			return assetprof.ExecuteListProfiles(ctx, rt, runner, f.filterTag, jsonOut)
		}
		client, err := assetfmt.RequireInventoryClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return executeHostsList(ctx, rt, client, f.kind, f.filterTag, jsonOut)
	})
}

func parseHostsListFlags(args []string) (hostsListFlags, error) {
	f := hostsListFlags{kind: "nodes"}
	err := assetfmt.ParseValueLongFlags(args, &f.common, func(name, val, rawTok string) error {
		switch name {
		case "kind":
			f.kind = strings.ToLower(strings.TrimSpace(val))
		case "tag":
			f.filterTag = strings.TrimSpace(val)
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
		}
		return nil
	})
	return f, err
}

func executeHostsList(ctx context.Context, rt *clikit.Runtime, client clikit.InventoryClient, kind, filterTag string, jsonOut bool) int {
	switch kind {
	case "nodes", "node":
		return executeHostsListNodes(ctx, rt, client, filterTag, jsonOut)
	case "hosts", "host":
		hosts, rev, err := client.ListHosts(ctx, engine.InventoryQueryRequest{})
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderHostsList(rt, rev, assetfmt.FilterHostsByTag(hosts, filterTag), jsonOut)
	case "identities", "identity":
		idents, rev, err := client.ListIdentities(ctx, engine.InventoryQueryRequest{})
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderIdentitiesList(rt, rev, assetfmt.FilterIdentitiesByTag(idents, filterTag), jsonOut)
	case "all":
		snap, err := client.GetInventorySnapshot(ctx, engine.InventoryQueryRequest{})
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderFilteredAllAssetsList(rt, snap, filterTag, jsonOut)
	default:
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum, i18n.Str("flag", "--kind"), i18n.Str("allowed", "nodes|hosts|identities|profiles|all"), i18n.BoundStr("value", kind)))
	}
}

func executeHostsListNodes(ctx context.Context, rt *clikit.Runtime, client clikit.InventoryClient, filterTag string, jsonOut bool) int {
	if filterTag != "" {
		snap, err := client.GetInventorySnapshot(ctx, engine.InventoryQueryRequest{})
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		if snap.IsValid() {
			g := snap.Graph()
			return assetfmt.RenderNodesList(rt, snap.Revision(), assetfmt.FilterNodesByEffectiveTag(g, g.Nodes(), g.Hosts(), filterTag), jsonOut)
		}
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
	return assetfmt.RenderNodesList(rt, rev, assetfmt.FilterNodesByEffectiveTag(emptyGraph, nodes, hosts, filterTag), jsonOut)
}

type hostsGetFlags struct {
	common clikit.CommonFlags
	kind   string
	pos    []string
}

func runHostsGet(ctx context.Context, rt *clikit.Runtime, args []string) int {
	f, err := parseHostsGetFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, HostsHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	if len(f.pos) != 1 {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "hosts get"), i18n.Int("count", 1), i18n.Str("usage", "<id>")))
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		if f.kind == "profile" {
			return assetprof.ExecuteGetProfile(ctx, rt, runner, f.pos[0], jsonOut)
		}
		client, err := assetfmt.RequireInventoryClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return executeHostsGet(ctx, rt, runner, client, f.kind, f.pos[0], jsonOut)
	})
}

func parseHostsGetFlags(args []string) (hostsGetFlags, error) {
	f := hostsGetFlags{kind: "node"}
	err := assetfmt.ParseLongFlags(args, &f.common, func(cur *clikit.FlagCursor, tok string) error {
		if strings.HasPrefix(tok, "-") && tok != "-" {
			name, inlineVal, hasEq, isLong := clikit.ParseLongFlagName(tok)
			if !isLong || name != "kind" {
				return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
			}
			val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
			if err != nil {
				return err
			}
			f.kind = strings.ToLower(strings.TrimSpace(val))
			return nil
		}
		f.pos = append(f.pos, tok)
		return nil
	})
	return f, err
}

func executeHostsGet(ctx context.Context, rt *clikit.Runtime, runner clikit.SessionRunner, client clikit.InventoryClient, kind, rawID string, jsonOut bool) int {
	switch kind {
	case "node":
		return renderGetNode(ctx, rt, runner, client, rawID, jsonOut)
	case "host":
		return renderGetHost(ctx, rt, runner, client, rawID, jsonOut)
	case "identity":
		return renderGetIdentity(ctx, rt, client, rawID, jsonOut)
	default:
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum, i18n.Str("flag", "--kind"), i18n.Str("allowed", "node|host|identity|profile"), i18n.BoundStr("value", kind)))
	}
}

func renderGetNode(ctx context.Context, rt *clikit.Runtime, runner clikit.SessionRunner, client clikit.InventoryClient, rawID string, jsonOut bool) int {
	id, err := inventory.ParseNodeID(rawID)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "NodeID"), i18n.BoundStr("value", rawID)))
	}
	var item inventory.Node
	var rev engine.Revision
	if mgr, ok := runner.(clikit.InventoryNodeManageClient); ok {
		item, rev, err = mgr.LookupNode(ctx, rawID, engine.InventoryQueryRequest{})
	} else {
		item, rev, err = client.GetNode(ctx, id, engine.InventoryQueryRequest{})
	}
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return assetfmt.RenderGetNode(rt, rev, item, jsonOut)
}

func renderGetHost(ctx context.Context, rt *clikit.Runtime, runner clikit.SessionRunner, client clikit.InventoryClient, rawID string, jsonOut bool) int {
	id, err := inventory.ParseHostID(rawID)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "HostID"), i18n.BoundStr("value", rawID)))
	}
	var item inventory.Host
	var rev engine.Revision
	if mgr, ok := runner.(clikit.InventoryNodeManageClient); ok {
		item, rev, err = mgr.LookupHost(ctx, rawID, engine.InventoryQueryRequest{})
	} else {
		item, rev, err = client.GetHost(ctx, id, engine.InventoryQueryRequest{})
	}
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return assetfmt.RenderGetHost(rt, rev, item, jsonOut)
}

func runHostsRenameNode(ctx context.Context, rt *clikit.Runtime, args []string) int {
	f, err := assetfmt.ParseRenameNodeFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if f.Common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, HostsHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.Common.JSON)
	if len(f.Pos) != 2 {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "hosts rename-node"), i18n.Int("count", 2), i18n.Str("usage", "<old-id> <new-id>")))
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
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		mgr, mErr := assetfmt.RequireInventoryNodeManageClient(runner)
		if mErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, mErr)
		}
		canonOldID, lErr := assetfmt.ResolveCLIRenameOldID(ctx, mgr, oldID)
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

func renderGetIdentity(ctx context.Context, rt *clikit.Runtime, client clikit.InventoryClient, rawID string, jsonOut bool) int {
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
