//go:build unix

package mux

import (
	"context"
	"net"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/nativemux"
	"github.com/wentf9/xops-cli/core/ports"
)

func (c *MuxTransportConn) nativeClientDeps() nativemux.ClientDeps {
	return nativemux.ClientDeps{
		LifeNursery: c.lifeNursery,
		IsAlive:     c.IsAlive,
		DialUnix: func(ctx context.Context) (*net.UnixConn, error) {
			conn, _, err := c.mux.dialVerified(ctx, c.ctrlPath)
			if err != nil && ctx.Err() == nil {
				c.alive.Store(false)
			}
			return conn, err
		},
		MasterPID: c.masterPID,
		Endpoint:  c.endpoint.String(),
		Terminal:  c.mux.terminal,
		EmitDiag:  c.mux.emitDiag,
	}
}

func (c *MuxTransportConn) openNativeSession(_ context.Context) (ports.RemoteSession, error) {
	return nativemux.NewRemoteSession(c.nativeClientDeps())
}

func (c *MuxTransportConn) openNativeRemoteFS(ctx context.Context) (ports.RemoteFSPort, error) {
	return nativemux.OpenRemoteFS(ctx, c.nativeClientDeps())
}

func (c *MuxTransportConn) openNativeStdioForward(ctx context.Context, target netaddr.HostPort) (net.Conn, error) {
	return nativemux.OpenStdioForward(ctx, c.nativeClientDeps(), target)
}
