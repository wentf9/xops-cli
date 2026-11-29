package mux

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/ports"
)

type forwardEntry struct {
	origKey string
	handle  ports.ForwardHandle
}

func (st *muxServerState) handleAliveCheck(conn net.Conn, body []byte) {
	rd := muxstream.NewReader(body)
	reqID, err := rd.ReadUint32()
	if err != nil {
		return
	}
	if !st.upstream.IsAlive() {
		_ = muxstream.WriteStatusReply(conn, muxstream.SFailure, reqID, "upstream transport closed")
		return
	}
	resp := muxstream.AppendU32(muxstream.AppendU32(nil, reqID), st.owner.selfPID)
	_ = muxstream.WritePacket(conn, muxstream.SAlive, resp)
}

func (st *muxServerState) handleTerminateControl(conn net.Conn, body []byte) {
	rd := muxstream.NewReader(body)
	reqID, err := rd.ReadUint32()
	if err != nil {
		return
	}
	st.stoppedByControl.Store(true)
	st.closeAllForwards()
	_ = muxstream.WriteStatusReply(conn, muxstream.SOK, reqID, "")
	// 先优雅半关闭并排空对端 EOF，再触发 cancelServe，避免 Windows afunix.sys 抢先 RST SOK 帧。
	muxstream.GracefulHalfClose(conn, muxstream.DefaultHalfCloseDrainTimeout)
	st.cancelServe()
}

func (st *muxServerState) handleStopListeningControl(conn net.Conn, body []byte) {
	rd := muxstream.NewReader(body)
	reqID, err := rd.ReadUint32()
	if err != nil {
		return
	}
	st.stoppedByControl.Store(true)
	_ = muxstream.WriteStatusReply(conn, muxstream.SOK, reqID, "")
	muxstream.GracefulHalfClose(conn, muxstream.DefaultHalfCloseDrainTimeout)
	// 仅关闭监听套接字停止接收新连接，保留现有在途会话平滑排空完成后退出。
	st.triggerStopListening()
}

func (st *muxServerState) handleOpenFwd(ctx context.Context, conn net.Conn, body []byte, isTUN bool) {
	reqID, spec, err := decodeFwdPayload(body, isTUN)
	if err != nil {
		_ = muxstream.WriteStatusReply(conn, muxstream.SFailure, reqID, err.Error())
		return
	}
	if st.forwarder == nil {
		_ = muxstream.WriteStatusReply(conn, muxstream.SFailure, reqID, "forwarder unavailable")
		return
	}
	origKey := forwardSpecKey(spec)
	if !isEphemeralTCPBind(spec) && st.hasLiveForward(origKey) {
		_ = muxstream.WriteStatusReply(conn, muxstream.SFailure, reqID, "forward already exists")
		return
	}
	handle, fErr := st.forwarder.StartForward(ctx, st.upstream, spec, ports.DefaultForwardBindOptions())
	if fErr != nil {
		_ = muxstream.WriteStatusReply(conn, muxstream.SFailure, reqID, fErr.Error())
		return
	}
	effKey := effectiveForwardKey(spec, handle.BoundAddr())
	if !st.storeForward(effKey, origKey, handle) {
		_ = handle.Close()
		_ = muxstream.WriteStatusReply(conn, muxstream.SFailure, reqID, "forward already exists")
		return
	}
	st.writeOpenFwdSuccess(conn, reqID, spec, handle.BoundAddr())
}

func decodeFwdPayload(body []byte, isTUN bool) (uint32, ports.ForwardSpec, error) {
	if isTUN {
		return muxstream.DecodeTUNForwardWire(body)
	}
	return muxstream.DecodeForwardWire(body)
}

func (st *muxServerState) writeOpenFwdSuccess(conn net.Conn, reqID uint32, spec ports.ForwardSpec, boundAddr string) {
	if spec.Direction() == ports.ForwardRemote && spec.BindKind() == ports.ForwardEndpointTCP {
		if _, portStr, err := net.SplitHostPort(boundAddr); err == nil {
			if p, pErr := strconv.ParseUint(portStr, 10, 32); pErr == nil && p > 0 {
				body := muxstream.AppendU32(muxstream.AppendU32(nil, reqID), uint32(p))
				_ = muxstream.WritePacket(conn, muxstream.SRemotePort, body)
				return
			}
		}
	}
	_ = muxstream.WriteStatusReply(conn, muxstream.SOK, reqID, "")
}

func (st *muxServerState) handleCloseFwd(conn net.Conn, body []byte, isTUN bool) {
	reqID, spec, err := decodeFwdPayload(body, isTUN)
	if err != nil {
		_ = muxstream.WriteStatusReply(conn, muxstream.SFailure, reqID, err.Error())
		return
	}
	h := st.takeForward(forwardSpecKey(spec), isEphemeralTCPBind(spec))
	if h == nil {
		_ = muxstream.WriteStatusReply(conn, muxstream.SFailure, reqID, "forward not found")
		return
	}
	_ = h.Close()
	_ = muxstream.WriteStatusReply(conn, muxstream.SOK, reqID, "")
}

func (st *muxServerState) handleProxyMode(ctx context.Context, conn net.Conn, body []byte) {
	rd := muxstream.NewReader(body)
	reqID, err := rd.ReadUint32()
	if err != nil {
		return
	}
	if err := muxstream.WritePacket(conn, muxstream.SProxy, muxstream.AppendU32(nil, reqID)); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if st.owner.proxyHandler != nil {
		_ = st.owner.proxyHandler(ctx, conn, st.upstream)
		if ctx.Err() == nil {
			muxstream.GracefulHalfClose(conn, muxstream.DefaultHalfCloseDrainTimeout)
		}
		return
	}
	// 默认代理模式保持双向连接存活直至客户端半关闭/断开或 ControlMaster 停机。
	_, _ = io.Copy(io.Discard, conn)
}

func (st *muxServerState) pruneDeadForwardsLocked() {
	for k, entry := range st.forwards {
		if entry.handle == nil || !entry.handle.IsValid() {
			delete(st.forwards, k)
		}
	}
}

func (st *muxServerState) hasLiveForward(key string) bool {
	st.fwdMu.Lock()
	defer st.fwdMu.Unlock()
	st.pruneDeadForwardsLocked()
	_, ok := st.forwards[key]
	return ok
}

func (st *muxServerState) storeForward(effKey, origKey string, h ports.ForwardHandle) bool {
	st.fwdMu.Lock()
	defer st.fwdMu.Unlock()
	if st.forwards == nil {
		return false
	}
	st.pruneDeadForwardsLocked()
	if _, exists := st.forwards[effKey]; exists {
		return false
	}
	st.forwards[effKey] = forwardEntry{origKey: origKey, handle: h}
	return true
}

func (st *muxServerState) takeForward(reqKey string, allowOrigMatch bool) ports.ForwardHandle {
	st.fwdMu.Lock()
	defer st.fwdMu.Unlock()
	st.pruneDeadForwardsLocked()
	if e, ok := st.forwards[reqKey]; ok {
		delete(st.forwards, reqKey)
		return e.handle
	}
	if allowOrigMatch {
		for k, e := range st.forwards {
			if e.origKey == reqKey {
				delete(st.forwards, k)
				return e.handle
			}
		}
	}
	return nil
}

func (st *muxServerState) closeAllForwards() {
	st.fwdMu.Lock()
	list := make([]ports.ForwardHandle, 0, len(st.forwards))
	for k, e := range st.forwards {
		list = append(list, e.handle)
		delete(st.forwards, k)
	}
	st.fwdMu.Unlock()
	for _, h := range list {
		if h != nil {
			_ = h.Close()
		}
	}
}

func forwardSpecKey(s ports.ForwardSpec) string {
	return s.Direction().String() + ":" + s.BindKind().String() + ":" + s.BindAddr() + "->" + s.TargetKind().String() + ":" + s.TargetAddr()
}

func isEphemeralTCPBind(s ports.ForwardSpec) bool {
	return s.Direction() != ports.ForwardTUN &&
		s.BindKind() == ports.ForwardEndpointTCP &&
		strings.HasSuffix(s.BindAddr(), ":0")
}

func effectiveForwardKey(s ports.ForwardSpec, boundAddr string) string {
	bindAddr := s.BindAddr()
	if isEphemeralTCPBind(s) && boundAddr != "" {
		bindAddr = boundAddr
	}
	return s.Direction().String() + ":" + s.BindKind().String() + ":" + bindAddr + "->" + s.TargetKind().String() + ":" + s.TargetAddr()
}
