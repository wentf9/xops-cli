package baduc

import "github.com/wentf9/xops-cli/core/ports"

func Bypass(rfs ports.RemoteFSPort) {
	_, _ = rfs.ReadLink("/a") // want `seamguard\[SG-11\]: .*core/internal/usecase/internal/remotecanon`
}
