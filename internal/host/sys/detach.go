package sys

import (
	"context"

	"github.com/wentf9/xops-cli/internal/host/sys/internal/detachrt"
)

type (
	DetachedMuxSpawnerSpec   = detachrt.SpawnerSpec
	DetachedSpawnArgsSpec    = detachrt.SpawnArgsSpec
	DetachedFixedArgs        = detachrt.FixedSpawnArgs
	DetachedDynamicArgs      = detachrt.DynamicSpawnArgs
	DetachedInteractiveStdio = detachrt.InteractiveStdio
	DetachedSpawnRequest     = detachrt.SpawnRequest
	DetachedSpawnResult      = detachrt.SpawnResult
	DetachedMuxSpawner       = detachrt.Spawner
	DetachedHandshakeConn    = detachrt.HandshakeConn
	DetachController         = detachrt.DetachController
)

const MaxDetachedHandshakeBytes = detachrt.MaxDetachedHandshakeBytes

func NewDetachedMuxSpawner(spec DetachedMuxSpawnerSpec) (*DetachedMuxSpawner, error) {
	return detachrt.NewSpawner(spec)
}

func ConnectDetachedHandshake(ctx context.Context, socketPath string) (*DetachedHandshakeConn, error) {
	return detachrt.ConnectHandshake(ctx, socketPath)
}

func NewDetachController() *DetachController {
	return detachrt.NewDetachController()
}

func DetachSelf() error {
	return detachrt.DetachSelf()
}
