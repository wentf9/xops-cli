//go:build !unix

package nativemux

import (
	"context"
	"net"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/ports"
)

// NewRemoteSession 在非 Unix 平台固定失败关闭返回 ports.ErrUnsupported。
func NewRemoteSession(_ ClientDeps) (ports.RemoteSession, error) {
	return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxExtNotNegotiated)
}

// OpenStdioForward 在非 Unix 平台固定失败关闭返回 ports.ErrUnsupported。
func OpenStdioForward(_ context.Context, _ ClientDeps, _ netaddr.HostPort) (net.Conn, error) {
	return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxExtNotNegotiated)
}

// OpenRemoteFS 在非 Unix 平台固定失败关闭返回 ports.ErrUnsupported。
func OpenRemoteFS(_ context.Context, _ ClientDeps) (ports.RemoteFSPort, error) {
	return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxExtNotNegotiated)
}

// DispatchPacket 在非 Unix 平台拦截原生会话与 stdio 转发并回送 MUX_S_PERMISSION_DENIED。
func DispatchPacket(_ context.Context, conn net.Conn, msgType uint32, body []byte, _ ServerHooks) (bool, bool, error) {
	if msgType != CNewSession && msgType != CNewStdioFwd {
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
