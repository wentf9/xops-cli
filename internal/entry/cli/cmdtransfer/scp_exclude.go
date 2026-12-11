package cmdtransfer

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func checkSingleSCPUploadExclusions(
	ctx context.Context,
	clients clikit.EngineClients,
	parsed scpArgs,
	targetHost string,
) (int, error) {
	urc, err := clikit.RequireCap[selectionResolverClient](clients.Inventory, "UnifiedResolverClient")
	if err != nil {
		return clikit.ExitGeneral, err
	}
	selRes, err := urc.ResolveSelection(ctx, engine.SelectionRequest{
		Targets:         []string{targetHost},
		ExcludeNodes:    parsed.excludeNodes,
		ExcludeTags:     parsed.excludeTags,
		CLIOptions:      parsed.cliOpts,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	})
	if err != nil {
		if errors.Is(err, engine.ErrInvalidRequest) {
			return clikit.ExitUsage, err
		}
		return clikit.ExitSSHError, err
	}
	if len(selRes.Items()) == 0 {
		return clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecSelectorInvalid)
	}
	return clikit.ExitOK, nil
}
