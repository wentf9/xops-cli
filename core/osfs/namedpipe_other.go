//go:build !windows

package osfs

import (
	"context"
	"net"

	"github.com/wentf9/xops-cli/core/ports"
)

func DialWindowsNamedPipeVerified(ctx context.Context, _ string) (net.Conn, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	return nil, ports.ErrUnsupported
}
