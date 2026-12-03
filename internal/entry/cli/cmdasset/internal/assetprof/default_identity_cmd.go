package assetprof

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RunHostsSetDefaultIdentity 执行 `xops hosts set-default-identity (<identity_id> | --clear) [--expected-revision <rev>]`。
func RunHostsSetDefaultIdentity(ctx context.Context, rt *clikit.Runtime, args []string, helpText func(*i18n.Localizer) string) int {
	f, err := parseDefaultIdentityFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, helpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	identOpt, expRev, err := validateDefaultIdentityFlags(f)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, cErr := RequireInventoryProfileClient(runner)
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

func parseDefaultIdentityFlags(args []string) (defaultIdentityFlags, error) {
	var f defaultIdentityFlags
	err := assetfmt.ParseLongFlags(args, &f.common, func(cur *clikit.FlagCursor, tok string) error {
		if strings.HasPrefix(tok, "--") {
			name, inlineVal, hasEq := clikit.SplitLongFlag(tok)
			switch name {
			case "clear":
				v, pErr := clikit.ParseOptionalBool(name, inlineVal, hasEq)
				f.clear = v
				return pErr
			case "expected-revision":
				val, pErr := cur.ConsumeLongValue(name, inlineVal, hasEq)
				f.expRevRaw = val
				return pErr
			default:
				return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
			}
		}
		if strings.HasPrefix(tok, "-") && tok != "-" {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
		}
		f.pos = append(f.pos, tok)
		return nil
	})
	return f, err
}

func validateDefaultIdentityFlags(f defaultIdentityFlags) (algebraic.Option[inventory.IdentityID], algebraic.Option[engine.Revision], error) {
	if (f.clear && len(f.pos) > 0) || (!f.clear && len(f.pos) != 1) {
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
		return algebraic.None[inventory.IdentityID](), algebraic.None[engine.Revision](), i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "IdentityID"), i18n.BoundStr("value", f.pos[0]))
	}
	return algebraic.Some(id), expRev, nil
}
