package cmdasset

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RunVault 执行 `xops creds` 与 `xops vault` 凭据库全生命周期与安全回收子命令族。
func RunVault(ctx context.Context, rt *clikit.Runtime, args []string) int {
	d := rt.PrepareSubcommand("vault", args, VaultHelpText)
	if d.Handled {
		return d.ExitCode
	}
	rt, sub, rest := d.RT, d.Sub, d.Rest
	switch sub {
	case "status":
		return runVaultStatus(ctx, rt, rest)
	case "init":
		return runVaultInitOrUnlock(ctx, rt, true, rest)
	case "unlock":
		return runVaultInitOrUnlock(ctx, rt, false, rest)
	case "lock":
		return runVaultLock(ctx, rt, rest)
	case "doctor":
		return runVaultDoctor(ctx, rt, rest)
	case "refs":
		return runVaultRefs(ctx, rt, rest)
	case "delete", "rm":
		return runVaultDelete(ctx, rt, rest)
	case "gc":
		return runVaultGC(ctx, rt, rest)
	case "enroll-key":
		return runVaultEnrollKey(ctx, rt, rest)
	case "enroll-password":
		return runVaultEnrollPassword(ctx, rt, rest)
	case "set-node-privilege":
		return runVaultSetNodePrivilege(ctx, rt, rest)
	case "rotate":
		return runVaultRotate(ctx, rt, rest)
	default:
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", rest)), i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "vault"), i18n.BoundStr("sub", sub)))
	}
}

func runVaultStatus(ctx context.Context, rt *clikit.Runtime, args []string) int {
	common, err := assetfmt.ParseCommonOnly(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(common.JSON)
	initOpts := rt.EffectiveInitOptions(common.ConfigFile, common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireVaultClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		st, err := client.VaultStatus(ctx, engine.VaultOpRequest{})
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderVaultStatus(rt, st, jsonOut)
	})
}

func runVaultInitOrUnlock(ctx context.Context, rt *clikit.Runtime, isInit bool, args []string) int {
	sub := "unlock"
	if isInit {
		sub = "init"
	}
	common, err := assetfmt.ParseCommonOnly(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(common.JSON)
	req, err := buildInteractiveVaultReq(sub, isInit)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptions(common.ConfigFile, common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireVaultClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		if isInit {
			err = client.VaultInitInteractive(ctx, req)
		} else {
			err = client.VaultUnlockInteractive(ctx, req)
		}
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderVaultActionOK(rt, sub, jsonOut)
	})
}

func buildInteractiveVaultReq(sub string, isInit bool) (engine.InteractiveVaultOpRequest, error) {
	titleID := i18n.KeyInteractVaultUnlockTitle
	if isInit {
		titleID = i18n.KeyInteractVaultInitTitle
	}
	prompt, err := assetfmt.NewVaultSecretPrompt(titleID, i18n.KeyInteractVaultMasterPrompt, "vault")
	if err != nil {
		return engine.InteractiveVaultOpRequest{}, err
	}
	req := engine.InteractiveVaultOpRequest{Prompt: prompt, ScopeSummary: "vault " + sub}
	if isInit {
		confirm, cErr := assetfmt.NewVaultSecretPrompt(i18n.KeyInteractVaultConfirmTitle, i18n.KeyInteractVaultConfirmPrompt, "vault")
		if cErr != nil {
			return engine.InteractiveVaultOpRequest{}, cErr
		}
		req.ConfirmPrompt = algebraic.Some(confirm)
	}
	return req, nil
}

func runVaultLock(ctx context.Context, rt *clikit.Runtime, args []string) int {
	common, err := assetfmt.ParseCommonOnly(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(common.JSON)
	initOpts := rt.EffectiveInitOptions(common.ConfigFile, common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireVaultClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		if err := client.VaultLock(ctx, engine.VaultOpRequest{ScopeSummary: "vault lock"}); err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderVaultLocked(rt, jsonOut)
	})
}

func runVaultDoctor(ctx context.Context, rt *clikit.Runtime, args []string) int {
	common, skipProbe, err := parseVaultDoctorFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(common.JSON)
	initOpts := rt.EffectiveInitOptions(common.ConfigFile, common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireVaultClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		rep, err := client.VaultDoctor(ctx, engine.VaultDoctorRequest{SkipSecretProbe: skipProbe})
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderVaultDoctor(rt, rep, jsonOut)
	})
}

func parseVaultDoctorFlags(args []string) (clikit.CommonFlags, bool, error) {
	var common clikit.CommonFlags
	skipProbe := false
	err := assetfmt.ParseLongFlags(args, &common, func(_ *clikit.FlagCursor, tok string) error {
		name, inlineVal, hasEq, isLong := clikit.ParseLongFlagName(tok)
		if isLong && name == "skip-probe" {
			v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
			skipProbe = v
			return err
		}
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
	})
	return common, skipProbe, err
}
