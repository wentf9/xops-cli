//go:build unix && !linux

package x11

import (
	"context"
	"net"
	"strconv"
)

func dialDisplayPlatform(ctx context.Context, disp Display) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: x11DialTimeout}
	switch disp.Kind() {
	case DisplayKindUnixLocal:
		return dialNetDisplay(ctx, dialer, "unix", disp.unixSocketPath())
	case DisplayKindUnixPath:
		return dialNetDisplay(ctx, dialer, "unix", disp.SocketPath())
	case DisplayKindTCP:
		addr := net.JoinHostPort(disp.Host(), strconv.Itoa(int(disp.TCPPort())))
		return dialNetDisplay(ctx, dialer, "tcp", addr)
	default:
		return nil, invalidDisplayErr()
	}
}
