package cmdasset

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type migrateFlags struct {
	common       clikit.CommonFlags
	fromStore    string
	fromSet      bool
	toStore      string
	toSet        bool
	deleteSource bool
	setDefault   bool
	dryRun       bool
	expRevRaw    string
}

type vaultMigrateClient interface {
	MigrateSecrets(ctx context.Context, req engine.MigrateSecretsRequest) (engine.MigrateSecretsResult, error)
}

var _ vaultMigrateClient = (*engine.VaultFacade)(nil)

func runVaultMigrate(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.VaultLeafSpec("migrate")
	f, err := parseMigrateFlags(spec, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.common, err, helpOf(i18n.KeyCLIHelpVaultMigrate))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	req, err := buildMigrateReq(f)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, cErr := clikit.RequireCap[vaultMigrateClient](clients.Vault, "VaultSecretClient")
		if cErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, cErr)
		}
		res, runErr := client.MigrateSecrets(ctx, req)
		return renderVaultMigrateResult(rt, req, res, runErr, jsonOut)
	})
}

func parseMigrateFlags(spec cliflag.CommandSpec, args []string) (migrateFlags, error) {
	var f migrateFlags
	_, err := assetfmt.ParseSpecFlags(spec, args, false, &f.common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "from":
			f.fromStore = occ.Value
			f.fromSet = true
		case "to":
			f.toStore = occ.Value
			f.toSet = true
		case "delete-source":
			f.deleteSource = occ.BoolVal
		case "set-default":
			f.setDefault = occ.BoolVal
		case "dry-run":
			f.dryRun = occ.BoolVal
		case "expected-revision":
			f.expRevRaw = occ.Value
		default:
			return assetfmt.UnknownFlagErr(occ)
		}
		return nil
	})
	return f, err
}

func buildMigrateReq(f migrateFlags) (engine.MigrateSecretsRequest, error) {
	fromStore, err := parseRequiredStoreFlag("--from", f.fromSet, f.fromStore)
	if err != nil {
		return engine.MigrateSecretsRequest{}, err
	}
	toStore, err := parseRequiredStoreFlag("--to", f.toSet, f.toStore)
	if err != nil {
		return engine.MigrateSecretsRequest{}, err
	}
	if fromStore == toStore {
		return engine.MigrateSecretsRequest{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIVaultMigrateSameStore, i18n.BoundStr("store", fromStore))
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return engine.MigrateSecretsRequest{}, err
	}
	summary := "vault migrate " + fromStore + " -> " + toStore
	if f.dryRun {
		summary += " (dry-run)"
	}
	return engine.MigrateSecretsRequest{
		FromStore:        fromStore,
		ToStore:          toStore,
		DeleteSource:     f.deleteSource,
		SetDefault:       f.setDefault,
		DryRun:           f.dryRun,
		ExpectedRevision: expRev,
		ScopeSummary:     summary,
	}, nil
}

func parseRequiredStoreFlag(flagName string, isSet bool, raw string) (string, error) {
	if !isSet {
		return "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "creds migrate"), i18n.Str("flag", flagName))
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", flagName), i18n.BoundStr("value", raw))
	}
	if _, err := secret.NewRef(trimmed, "item"); err != nil {
		return "", i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", flagName), i18n.BoundStr("value", raw))
	}
	return trimmed, nil
}
