//go:build !unix && !windows

package x11

import (
	"context"
	"net"
	"strconv"

	"github.com/wentf9/xops-cli/core/ports"
)

func dialDisplayPlatform(ctx context.Context, disp Display) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: x11DialTimeout}
	switch disp.Kind() {
	case DisplayKindTCP:
		addr := net.JoinHostPort(disp.Host(), strconv.Itoa(int(disp.TCPPort())))
		return dialNetDisplay(ctx, dialer, "tcp", addr)
	case DisplayKindUnixLocal, DisplayKindUnixPath:
		return nil, ports.ErrUnsupported
	default:
		return nil, invalidDisplayErr()
	}
}
