package cmdssh

import (
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/internal/sshlaunch"
)

type localBundleClient interface {
	UpsertManagedNodeBundle()
}

func BadInterfaceCalls(
	sc clikit.SSHClient,
	mc sshlaunch.MasterClient,
	pf sshlaunch.PolicyForwardsClient,
	is sshlaunch.InteractiveSessionClient,
	local localBundleClient,
) {
	sc.StartControlMaster()
	mc.StartControlMaster()
	pf.ActivateSSHPolicyForwards() // want `seamguard\[SG-02\]: .*internal/entry/internal/sshlaunch`
	is.InteractiveSSH()            // want `seamguard\[SG-02\]: .*internal/entry/internal/sshlaunch`
	sshlaunch.StartControlMaster(sc)
	local.UpsertManagedNodeBundle() // want `seamguard\[SG-01\]: .*RememberOrchestrator`
}
