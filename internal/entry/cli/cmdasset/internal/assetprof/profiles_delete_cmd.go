package assetprof

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type profileDeleteClient interface {
	DeleteProfile(ctx context.Context, req engine.DeleteAssetRequest) (engine.MutationResult, error)
}

var _ profileDeleteClient = (*engine.InventoryFacade)(nil)

type profileDeleteFlags struct {
	common    clikit.CommonFlags
	expRevRaw string
	delUnused bool
	reqUnref  bool
	pos       []string
}

func runProfileDelete(ctx context.Context, rt *clikit.Runtime, args []string, helpText func(*i18n.Localizer) string) int {
	spec := assetfmt.HostsProfileLeafSpec("delete")
	f, err := parseProfileDeleteFlags(spec, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.common, err, helpText)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	if len(f.pos) != 1 || strings.TrimSpace(f.pos[0]) == "" {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "hosts profile delete"), i18n.Int("count", 1), i18n.Str("usage", "<id>")))
	}
	pid, err := inventory.ParseProfileID(f.pos[0])
	if err != nil {
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.WrapS(
				clikit.ErrUsage, err, i18n.KeyCLIInvalidField,
				i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldProfileID)),
				i18n.BoundStr("value", f.pos[0]),
			),
		)
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	req := engine.DeleteAssetRequest{
		ID: pid.String(), ExpectedRevision: expRev,
		DeleteUnusedSecrets: f.delUnused, RequireSecretsUnreferenced: f.reqUnref,
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, cErr := clikit.RequireCap[profileDeleteClient](clients.Inventory, "ProfileClient")
		if cErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, cErr)
		}
		res, dErr := client.DeleteProfile(ctx, req)
		if dErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, dErr)
		}
		return RenderProfileMutation(rt, "delete_profile", i18n.KeyCLIHostsProfileDeleted, pid, res, jsonOut)
	})
}

func parseProfileDeleteFlags(spec cliflag.CommandSpec, args []string) (profileDeleteFlags, error) {
	var f profileDeleteFlags
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &f.common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "expected-revision":
			f.expRevRaw = occ.Value
		case "delete-unused-secrets":
			f.delUnused = occ.BoolVal
		case "require-unreferenced":
			f.reqUnref = occ.BoolVal
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
		return nil
	})
	f.pos = pos
	return f, err
}
