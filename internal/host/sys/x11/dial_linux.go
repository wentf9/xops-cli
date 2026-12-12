//go:build linux

package x11

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"strconv"
	"syscall"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

func dialDisplayPlatform(ctx context.Context, disp Display) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: x11DialTimeout}
	switch disp.Kind() {
	case DisplayKindUnixLocal:
		sockPath := disp.unixSocketPath()
		return dialLinuxUnixWithAbstractFallback(ctx, dialer, sockPath, "\x00"+sockPath)
	case DisplayKindUnixPath:
		return dialNetDisplay(ctx, dialer, "unix", disp.SocketPath())
	case DisplayKindTCP:
		addr := net.JoinHostPort(disp.Host(), strconv.Itoa(int(disp.TCPPort())))
		return dialNetDisplay(ctx, dialer, "tcp", addr)
	default:
		return nil, invalidDisplayErr()
	}
}

func dialLinuxUnixWithAbstractFallback(
	ctx context.Context,
	dialer *net.Dialer,
	fsPath string,
	abstractPath string,
) (net.Conn, error) {
	conn, err := dialer.DialContext(ctx, "unix", fsPath)
	if err == nil {
		return conn, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if shouldFallbackToLinuxAbstract(err) {
		absConn, absErr := dialer.DialContext(ctx, "unix", abstractPath)
		if absErr == nil {
			return absConn, nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, domi18n.WrapSentinel(ports.ErrDialFailed, absErr)
	}
	return nil, domi18n.WrapSentinel(ports.ErrDialFailed, err)
}

func shouldFallbackToLinuxAbstract(err error) bool {
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, fs.ErrNotExist)
}
