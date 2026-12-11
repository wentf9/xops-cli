package remotecanon

import "github.com/wentf9/xops-cli/core/ports"

func ReadLinkAllowed(rfs ports.RemoteFSPort) {
	_, _ = rfs.ReadLink("/a")
}
