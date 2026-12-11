package assetprof

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type defaultIdentityClient interface {
	SetDefaultIdentity(ctx context.Context, req engine.SetDefaultIdentityRequest) (engine.MutationResult, error)
}

var _ defaultIdentityClient = (*engine.InventoryFacade)(nil)

func RunHostsDefaultIdentity(ctx context.Context, rt *clikit.Runtime, args []string, helpText func(*i18n.Localizer) string) int {
	spec := assetfmt.HostsLeafSpec("default-identity")
	f, err := parseDefaultIdentityFlags(spec, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.common, err, helpText)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	identOpt, expRev, err := validateDefaultIdentityFlags(f)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, cErr := clikit.RequireCap[defaultIdentityClient](clients.Inventory, "IdentityMutationClient")
		if cErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, cErr)
		}
		res, sErr := client.SetDefaultIdentity(ctx, engine.SetDefaultIdentityRequest{
			IdentityID: identOpt, ExpectedRevision: expRev,
		})
		if sErr != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, sErr)
		}
		return RenderDefaultIdentityResult(rt, identOpt, res, jsonOut)
	})
}

type defaultIdentityFlags struct {
	common    clikit.CommonFlags
	clear     bool
	expRevRaw string
	pos       []string
}

func parseDefaultIdentityFlags(spec cliflag.CommandSpec, args []string) (defaultIdentityFlags, error) {
	var f defaultIdentityFlags
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &f.common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "clear":
			f.clear = occ.BoolVal
		case "expected-revision":
			f.expRevRaw = occ.Value
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
		return nil
	})
	f.pos = pos
	return f, err
}

func validateDefaultIdentityFlags(f defaultIdentityFlags) (algebraic.Option[inventory.IdentityID], algebraic.Option[engine.Revision], error) {
	if (f.clear && len(f.pos) > 0) || (!f.clear && (len(f.pos) != 1 || strings.TrimSpace(f.pos[0]) == "")) {
		return algebraic.None[inventory.IdentityID](), algebraic.None[engine.Revision](), i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsDefaultIdentityUsage)
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return algebraic.None[inventory.IdentityID](), algebraic.None[engine.Revision](), err
	}
	if f.clear {
		return algebraic.None[inventory.IdentityID](), expRev, nil
	}
	id, err := inventory.ParseIdentityID(f.pos[0])
	if err != nil {
		return algebraic.None[inventory.IdentityID](), algebraic.None[engine.Revision](), i18n.WrapS(
			clikit.ErrUsage, err, i18n.KeyCLIInvalidField,
			i18n.Str("field", "IdentityID"), i18n.BoundStr("value", f.pos[0]),
		)
	}
	return algebraic.Some(id), expRev, nil
}
