package muxdaemon

import "github.com/wentf9/xops-cli/internal/entry/internal/sshlaunch"

type DaemonClient interface {
	StartControlMaster()
}

func DirectCallAllowed(c DaemonClient) {
	c.StartControlMaster()
	sshlaunch.StartControlMaster(c)
}
