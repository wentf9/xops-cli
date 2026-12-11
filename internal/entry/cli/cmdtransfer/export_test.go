package cmdtransfer

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

type TestBatchTargetResolverFunc = func(
	ctx context.Context,
	clients clikit.EngineClients,
	req engine.SelectionRequest,
) ([]engine.BatchSCPTarget, map[inventory.NodeID]string, int, error)

func RunSCPWithBatchResolverForTest(
	ctx context.Context,
	rt *clikit.Runtime,
	args []string,
	resolveFn TestBatchTargetResolverFunc,
) int {
	return runSCPWithBatchResolver(ctx, rt, args, resolveFn)
}
