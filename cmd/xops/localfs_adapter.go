package main

import (
	"github.com/wentf9/xops-cli/cmd/xops/internal/cmdwire"
	"github.com/wentf9/xops-cli/core/ports"
)

type scopedLocalFSAdapter = cmdwire.ScopedLocalFSAdapter

func newScopedLocalFSAdapter(fsPort ports.ScopedRootFS) *scopedLocalFSAdapter {
	return cmdwire.NewScopedLocalFSAdapter(fsPort)
}
