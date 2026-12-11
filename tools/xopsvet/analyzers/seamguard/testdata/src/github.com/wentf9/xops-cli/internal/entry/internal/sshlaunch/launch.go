package sshlaunch

import "github.com/wentf9/xops-cli/core/engine"

type MasterClient interface {
	StartControlMaster()
}

type PolicyForwardsClient interface {
	ActivateSSHPolicyForwards()
}

type InteractiveSessionClient interface {
	InteractiveSSH()
}

// StartControlMaster 是外部入站包合法调用的包级编排接缝。
func StartControlMaster(c MasterClient) {
	c.StartControlMaster()
}

// Launch 位于规范属主包 internal/entry/internal/sshlaunch，允许调用底层引擎与窄接口接缝。
func Launch(eng *engine.Engine, mc MasterClient, pf PolicyForwardsClient, is InteractiveSessionClient) {
	eng.Session().InteractiveSSH()
	eng.Session().StartControlMaster()
	eng.Session().ActivateSSHPolicyForwards()
	mc.StartControlMaster()
	pf.ActivateSSHPolicyForwards()
	is.InteractiveSSH()
}
