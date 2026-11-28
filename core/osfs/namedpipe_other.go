//go:build !windows

package osfs

import (
	"context"
	"net"

	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
)

// DialWindowsNamedPipeVerified 在非 Windows 平台上固定返回 ports.ErrUnsupported。
func DialWindowsNamedPipeVerified(ctx context.Context, _ string) (net.Conn, error) {
	return nil, osfsutil.PickIf[error](ctx == nil, ports.ErrNilContext, ports.ErrUnsupported)
}
