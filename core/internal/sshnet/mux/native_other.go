//go:build !unix

package mux

import (
	"context"
	"net"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/ports"
)

type nativeServerState struct{}

const (
	nativeCNewSession  uint32 = 0x10000002
	nativeCNewStdioFwd uint32 = 0x10000008
)

func (c *MuxTransportConn) openNativeSession(_ context.Context) (ports.RemoteSession, error) {
	return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxExtNotNegotiated)
}

func (c *MuxTransportConn) openNativeRemoteFS(_ context.Context) (ports.RemoteFSPort, error) {
	return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxExtNotNegotiated)
}

func (c *MuxTransportConn) openNativeStdioForward(_ context.Context, _ netaddr.HostPort) (net.Conn, error) {
	return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxExtNotNegotiated)
}

func (*nativeServerState) dispatchPacket(_ context.Context, _ *muxServerState, conn net.Conn, msgType uint32, body []byte) (bool, bool, error) {
	if msgType != nativeCNewSession && msgType != nativeCNewStdioFwd {
		return false, false, nil
	}
	rd := muxstream.NewReader(body)
	reqID, err := rd.ReadUint32()
	if err != nil {
		return true, true, err
	}
	_ = muxstream.WriteStatusReply(conn, muxstream.SPermissionDenied, reqID, "native SCM_RIGHTS mux is unsupported on this platform")
	muxstream.GracefulHalfClose(conn, muxstream.DefaultHalfCloseDrainTimeout)
	return true, true, nil
}
