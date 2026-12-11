package cmdasset

import (
	"context"

	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetconfig"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func RunInit(ctx context.Context, rt *clikit.Runtime, args []string) int {
	return assetconfig.RunInit(ctx, rt, args, helpOf(i18n.KeyCLIHelpConfigInit))
}

func RunConfig(ctx context.Context, rt *clikit.Runtime, args []string) int {
	d := rt.PrepareSubcommand("config", args, ConfigHelpText)
	if d.Handled {
		return d.ExitCode
	}
	rt, sub, rest := d.RT, d.Sub, d.Rest
	switch sub {
	case "init":
		return assetconfig.RunInit(ctx, rt, rest, helpOf(i18n.KeyCLIHelpConfigInit))
	case "import":
		return assetconfig.RunImport(ctx, rt, rest, helpOf(i18n.KeyCLIHelpConfigImport))
	case "formats":
		return assetconfig.RunFormats(rt, rest, helpOf(i18n.KeyCLIHelpConfigFormats))
	case "schema":
		return assetconfig.RunSchema(rt, rest, helpOf(i18n.KeyCLIHelpConfigSchema))
	default:
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(clispec.Config(), rest), i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "config"), i18n.BoundStr("sub", sub)))
	}
}
