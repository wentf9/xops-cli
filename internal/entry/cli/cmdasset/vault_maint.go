package cmdasset

import (
	"context"
	"io"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func runVaultInspect(ctx context.Context, rt *clikit.Runtime, args []string) int {
	common, store, err := parseVaultStoreFlag(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(common.JSON)
	return runVaultMaintWithClient(ctx, rt, common, jsonOut, func(client clikit.VaultMaintenanceClient) int {
		rep, iErr := client.InspectVault(ctx, engine.VaultInspectRequest{Store: store})
		if iErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, iErr)
		}
		return assetfmt.RenderVaultInspect(rt, store, rep, jsonOut)
	})
}

func runVaultRewrap(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := assetfmt.ParseVaultRewrapArgs(rt, args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if parsed.Common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(parsed.Common.JSON)
	return runVaultMaintWithClient(ctx, rt, parsed.Common, jsonOut, func(client clikit.VaultMaintenanceClient) int {
		res, rErr := client.RewrapVaultInteractive(ctx, parsed.Req)
		if rErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, rErr)
		}
		return assetfmt.RenderVaultRewrap(rt, res, jsonOut)
	})
}

func runVaultReencrypt(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := assetfmt.ParseVaultReencryptArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if parsed.Common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(parsed.Common.JSON)
	return runVaultMaintWithClient(ctx, rt, parsed.Common, jsonOut, func(client clikit.VaultMaintenanceClient) int {
		rep, rErr := client.ReencryptVaultInteractive(ctx, parsed.Req)
		if rErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, rErr)
		}
		return assetfmt.RenderVaultReencrypt(rt, parsed.Store, rep, jsonOut)
	})
}

func runVaultClone(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := assetfmt.ParseVaultDirOpArgs(args, "dest", "overwrite")
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if parsed.Common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(parsed.Common.JSON)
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
	return runVaultMaintWithClient(ctx, rt, parsed.Common, jsonOut, func(client clikit.VaultMaintenanceClient) int {
		rep, cErr := client.CloneVault(ctx, engine.VaultCloneCallRequest{Store: parsed.Store, Request: cloneReq})
		if cErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, cErr)
		}
		return assetfmt.RenderVaultClone(rt, parsed.Store, rep, jsonOut)
	})
}

func runVaultRestore(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := assetfmt.ParseVaultDirOpArgs(args, "src", "force")
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if parsed.Common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(parsed.Common.JSON)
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
	return runVaultMaintWithClient(ctx, rt, parsed.Common, jsonOut, func(client clikit.VaultMaintenanceClient) int {
		rep, rErr := client.RestoreVault(ctx, engine.VaultRestoreCallRequest{Store: parsed.Store, Request: restoreReq})
		if rErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, rErr)
		}
		return assetfmt.RenderVaultRestore(rt, parsed.Store, rep, jsonOut)
	})
}

func runVaultPrune(ctx context.Context, rt *clikit.Runtime, args []string) int {
	var common clikit.CommonFlags
	var store string
	var dryRun bool
	err := assetfmt.ParseLongFlagsWithBool(args, &common, "dry-run", &dryRun, func(name, val, rawTok string) error {
		if name == "store" {
			store = strings.TrimSpace(val)
			return nil
		}
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	})
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(common.JSON)
	pruneReq, err := engine.NewVaultPruneRequest(engine.VaultPruneRequestSpec{DryRun: dryRun})
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, domi18n.WrapSentinel(clikit.ErrUsage, err))
	}
	return runVaultMaintWithClient(ctx, rt, common, jsonOut, func(client clikit.VaultMaintenanceClient) int {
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
	fn func(client clikit.VaultMaintenanceClient) int,
) int {
	initOpts := rt.EffectiveInitOptions(common.ConfigFile, common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireVaultMaintenanceClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return fn(client)
	})
}
