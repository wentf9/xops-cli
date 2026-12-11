package cmdtransfer

import (
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

type localBundleClient interface {
	UpsertManagedNodeBundle()
}

func BadRemember(eng *engine.Engine, inv clikit.InventoryClient, nm clikit.NodeMutationClient, local localBundleClient) {
	eng.Inventory().UpsertManagedNodeBundle() // want `seamguard\[SG-01\]: .*RememberOrchestrator`
	inv.UpsertManagedNodeBundle()             // want `seamguard\[SG-01\]: .*RememberOrchestrator`
	nm.UpsertManagedNodeBundle()              // want `seamguard\[SG-01\]: .*RememberOrchestrator`
	local.UpsertManagedNodeBundle()           // want `seamguard\[SG-01\]: .*RememberOrchestrator`
}
