package cmdasset

import (
	"context"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type vaultMaintClient interface {
	InspectVault(ctx context.Context, req engine.VaultInspectRequest) (engine.VaultInspectReport, error)
	RewrapVaultInteractive(ctx context.Context, req engine.InteractiveVaultRewrapRequest) (engine.VaultRewrapCallResult, error)
	ReencryptVaultInteractive(ctx context.Context, req engine.InteractiveVaultReencryptRequest) (engine.VaultReencryptReport, error)
	CloneVault(ctx context.Context, req engine.VaultCloneCallRequest) (engine.VaultCloneReport, error)
	RestoreVault(ctx context.Context, req engine.VaultRestoreCallRequest) (engine.VaultRestoreReport, error)
	PruneVault(ctx context.Context, req engine.VaultPruneCallRequest) (engine.VaultPruneReport, error)
}

var _ vaultMaintClient = (*engine.VaultFacade)(nil)

func runVaultInspect(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.VaultLeafSpec("inspect")
	common, store, err := parseVaultStoreFlag(spec, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, common, err, helpOf(i18n.KeyCLIHelpVaultMaint))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	return runVaultMaintWithClient(ctx, rt, common, jsonOut, func(client vaultMaintClient) int {
		rep, iErr := client.InspectVault(ctx, engine.VaultInspectRequest{Store: store})
		if iErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, iErr)
		}
		return assetfmt.RenderVaultInspect(rt, store, rep, jsonOut)
	})
}

func runVaultRewrap(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.VaultLeafSpec("rewrap")
	parsed, err := assetfmt.ParseVaultRewrapArgs(rt, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, parsed.Common, err, helpOf(i18n.KeyCLIHelpVaultMaint))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	return runVaultMaintWithClient(ctx, rt, parsed.Common, jsonOut, func(client vaultMaintClient) int {
		res, rErr := client.RewrapVaultInteractive(ctx, parsed.Req)
		if rErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, rErr)
		}
		return assetfmt.RenderVaultRewrap(rt, res, jsonOut)
	})
}

func runVaultReencrypt(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.VaultLeafSpec("reencrypt")
	parsed, err := assetfmt.ParseVaultReencryptArgs(args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, parsed.Common, err, helpOf(i18n.KeyCLIHelpVaultMaint))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	return runVaultMaintWithClient(ctx, rt, parsed.Common, jsonOut, func(client vaultMaintClient) int {
		rep, rErr := client.ReencryptVaultInteractive(ctx, parsed.Req)
		if rErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, rErr)
		}
		return assetfmt.RenderVaultReencrypt(rt, parsed.Store, rep, jsonOut)
	})
}

func runVaultClone(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.VaultLeafSpec("clone")
	parsed, err := assetfmt.ParseVaultDirOpArgs(spec, args, "dest", "overwrite")
	lr := assetfmt.FinishLeafParse(rt, spec, args, parsed.Common, err, helpOf(i18n.KeyCLIHelpVaultMaint))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	if parsed.DirRaw == "" {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "creds clone"), i18n.Str("flag", "--dest")))
	}
	destDir, err := assetfmt.ResolveLocalDirPath(rt, "--dest", parsed.DirRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	cloneReq, err := engine.NewVaultCloneRequest(engine.VaultCloneRequestSpec{DestDir: destDir, Overwrite: parsed.BoolFlag})
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, domi18n.WrapSentinel(clikit.ErrUsage, err))
	}
	return runVaultMaintWithClient(ctx, rt, parsed.Common, jsonOut, func(client vaultMaintClient) int {
		rep, cErr := client.CloneVault(ctx, engine.VaultCloneCallRequest{Store: parsed.Store, Request: cloneReq})
		if cErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, cErr)
		}
		return assetfmt.RenderVaultClone(rt, parsed.Store, rep, jsonOut)
	})
}

func runVaultRestore(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.VaultLeafSpec("restore")
	parsed, err := assetfmt.ParseVaultDirOpArgs(spec, args, "src", "force")
	lr := assetfmt.FinishLeafParse(rt, spec, args, parsed.Common, err, helpOf(i18n.KeyCLIHelpVaultMaint))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	if parsed.DirRaw == "" {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "creds restore"), i18n.Str("flag", "--src")))
	}
	srcDir, err := assetfmt.ResolveLocalDirPath(rt, "--src", parsed.DirRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	restoreReq, err := engine.NewVaultRestoreRequest(engine.VaultRestoreRequestSpec{SourceDir: srcDir, Force: parsed.BoolFlag})
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, domi18n.WrapSentinel(clikit.ErrUsage, err))
	}
	return runVaultMaintWithClient(ctx, rt, parsed.Common, jsonOut, func(client vaultMaintClient) int {
		rep, rErr := client.RestoreVault(ctx, engine.VaultRestoreCallRequest{Store: parsed.Store, Request: restoreReq})
		if rErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, rErr)
		}
		return assetfmt.RenderVaultRestore(rt, parsed.Store, rep, jsonOut)
	})
}

func runVaultPrune(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.VaultLeafSpec("prune")
	var common clikit.CommonFlags
	var store string
	var dryRun bool
	_, err := assetfmt.ParseSpecFlags(spec, args, false, &common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "dry-run":
			dryRun = occ.BoolVal
		case "store":
			store = strings.TrimSpace(occ.Value)
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
		return nil
	})
	lr := assetfmt.FinishLeafParse(rt, spec, args, common, err, helpOf(i18n.KeyCLIHelpVaultMaint))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	pruneReq, err := engine.NewVaultPruneRequest(engine.VaultPruneRequestSpec{DryRun: dryRun})
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, domi18n.WrapSentinel(clikit.ErrUsage, err))
	}
	return runVaultMaintWithClient(ctx, rt, common, jsonOut, func(client vaultMaintClient) int {
		rep, pErr := client.PruneVault(ctx, engine.VaultPruneCallRequest{Store: store, Request: pruneReq})
		if pErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, pErr)
		}
		return assetfmt.RenderVaultPrune(rt, store, rep, jsonOut)
	})
}

func runVaultMaintWithClient(
	ctx context.Context,
	rt *clikit.Runtime,
	common clikit.CommonFlags,
	jsonOut bool,
	fn func(client vaultMaintClient) int,
) int {
	initOpts := rt.EffectiveInitOptionsFromCommon(common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[vaultMaintClient](clients.Vault, "VaultMaintClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return fn(client)
	})
}
