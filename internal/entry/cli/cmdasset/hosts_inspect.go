package cmdasset

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type targetResolverClient interface {
	ResolveTarget(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, error)
}

type inventoryInspectClient interface {
	ValidateDAG(ctx context.Context, req engine.InventoryQueryRequest) (inventory.DAGReport, error)
	CheckSecretReferences(ctx context.Context, req engine.SecretRefCheckRequest) ([]inventory.SecretReference, error)
}

var (
	_ targetResolverClient   = (*engine.SessionFacade)(nil)
	_ inventoryInspectClient = (*engine.InventoryFacade)(nil)
)

type hostsResolveFlags struct {
	common     clikit.CommonFlags
	cliOpts    option.OptionLayer
	resolveDNS bool
	pos        []string
}

func runHostsResolve(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.HostsLeafSpec("resolve")
	f, err := parseHostsResolveFlags(spec, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.common, err, helpOf(i18n.KeyCLIHelpHostsResolve))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	if len(f.pos) != 1 || strings.TrimSpace(f.pos[0]) == "" {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "hosts resolve"), i18n.Int("count", 1), i18n.Str("usage", "<target>")))
	}
	target := strings.TrimSpace(f.pos[0])
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[targetResolverClient](clients.Session, "TargetResolverClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		res, err := client.ResolveTarget(ctx, engine.ResolveTargetRequest{
			Target:          target,
			CLIOptions:      f.cliOpts,
			AllowDNSResolve: f.resolveDNS,
			ProbeDNSAddress: f.resolveDNS,
			AllowAdHocRules: true,
		})
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderResolvedTarget(rt, res, jsonOut)
	})
}

func parseHostsResolveFlags(spec cliflag.CommandSpec, args []string) (hostsResolveFlags, error) {
	f := hostsResolveFlags{cliOpts: option.UnsetOptionLayer(), resolveDNS: true}
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &f.common, func(occ cliflag.Occurrence) error {
		if handled, sErr := clikit.ApplyCommonSSHOccurrence(occ, &f.cliOpts); handled || sErr != nil {
			return sErr
		}
		switch occ.ID {
		case "resolve-dns":
			f.resolveDNS = occ.BoolVal
		case "no-dns":
			f.resolveDNS = !occ.BoolVal
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
		return nil
	})
	if err != nil || f.common.ShowHelp {
		return f, err
	}
	if vErr := f.cliOpts.Validate(); vErr != nil {
		return hostsResolveFlags{}, i18n.WrapS(clikit.ErrUsage, vErr, i18n.KeyCLIInvalidOptionLayer)
	}
	f.pos = pos
	return f, nil
}

func runHostsValidateDAG(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.HostsLeafSpec("validate-dag")
	var common clikit.CommonFlags
	_, err := assetfmt.ParseSpecFlags(spec, args, false, &common, nil)
	lr := assetfmt.FinishLeafParse(rt, spec, args, common, err, helpOf(i18n.KeyCLIHelpHostsValidateDAG))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	initOpts := rt.EffectiveInitOptionsFromCommon(common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[inventoryInspectClient](clients.Inventory, "InventoryInspectClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		rep, err := client.ValidateDAG(ctx, engine.InventoryQueryRequest{})
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderDAGReport(rt, rep, jsonOut)
	})
}

type secretRefCheckFlags struct {
	common  clikit.CommonFlags
	refRaw  string
	storeID string
}

func runHostsCheckSecretRefs(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.HostsLeafSpec("check-secret-refs")
	var f secretRefCheckFlags
	_, err := assetfmt.ParseSpecFlags(spec, args, false, &f.common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "ref":
			f.refRaw = occ.Value
		case "store":
			f.storeID = occ.Value
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
		return nil
	})
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.common, err, helpOf(i18n.KeyCLIHelpHostsCheckSecretRefs))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	req, err := assetfmt.BuildSecretRefCheckReq(f.refRaw, f.storeID)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[inventoryInspectClient](clients.Inventory, "InventoryInspectClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		refs, err := client.CheckSecretReferences(ctx, req)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderSecretRefCheck(rt, refs, jsonOut)
	})
}
