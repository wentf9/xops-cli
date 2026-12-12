package mux

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"math"
	"net"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/internal/sshnet/tunframe"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	subsystemOpener interface {
		OpenSubsystem(ctx context.Context, subsystem string) (*chanconn.WatchedConn, error)
	}
	subsystemStreamOpener interface {
		OpenSubsystemStream(ctx context.Context, subsystem string) (io.ReadWriteCloser, error)
	}
)

func (st *muxServerState) dispatchStreamPacket(ctx context.Context, conn net.Conn, msgType uint32, body []byte) (bool, error) {
	switch msgType {
	case muxstream.XOpsCOpenSession:
		st.handleOpenSession(ctx, conn, body)
		return true, nil
	case muxstream.XOpsCOpenSFTP:
		st.handleOpenSFTP(ctx, conn, body)
		return true, nil
	case muxstream.XOpsCDialTCP:
		st.handleDialTCP(ctx, conn, body)
		return true, nil
	case muxstream.XOpsCDialStreamLocal:
		st.handleDialStreamLocal(ctx, conn, body)
		return true, nil
	case muxstream.XOpsCOpenTUN:
		st.handleOpenTUN(ctx, conn, body)
		return true, nil
	case muxstream.XOpsCListenTCP:
		st.handleRemoteListen(ctx, conn, body, false)
		return true, nil
	case muxstream.XOpsCListenStreamLocal:
		st.handleRemoteListen(ctx, conn, body, true)
		return true, nil
	default:
		if handled, stop, err := st.native.dispatchPacket(ctx, st, conn, msgType, body); handled {
			return stop, err
		}
		rd := muxstream.NewReader(body)
		reqID, err := rd.ReadUint32()
		if err != nil {
			return true, err
		}
		return false, st.writeBoundedStatusReply(ctx, conn, muxstream.SFailure, reqID, fmt.Sprintf("unsupported mux message %#x", msgType))
	}
}

func (st *muxServerState) replyStreamFailure(ctx context.Context, conn net.Conn, reqID uint32, reason string) {
	_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SFailure, reqID, reason)
	muxstream.GracefulHalfClose(conn, muxstream.DefaultHalfCloseDrainTimeout)
}

func openUpstreamSubsystem(ctx context.Context, upstream ports.TransportConn, subsystem string) (io.ReadWriteCloser, error) {
	if sso, ok := upstream.(subsystemStreamOpener); ok {
		return sso.OpenSubsystemStream(ctx, subsystem)
	}
	if so, ok := upstream.(subsystemOpener); ok {
		return so.OpenSubsystem(ctx, subsystem)
	}
	return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxRawSubsysUnsup, domi18n.BoundStr("subsystem", subsystem))
}

func (st *muxServerState) handleOpenSFTP(ctx context.Context, conn net.Conn, body []byte) {
	rd := muxstream.NewReader(body)
	reqID, err := rd.ReadUint32()
	if err != nil {
		return
	}
	wc, err := openUpstreamSubsystem(ctx, st.upstream, "sftp")
	if err != nil {
		st.replyStreamFailure(ctx, conn, reqID, err.Error())
		return
	}
	defer func() { _ = wc.Close() }()
	if err := st.writeBoundedStatusReply(ctx, conn, muxstream.SOK, reqID, ""); err != nil {
		return
	}
	_ = muxstream.SpliceStreams(ctx, conn, wc)
}

func (st *muxServerState) handleDialTCP(ctx context.Context, conn net.Conn, body []byte) {
	rd := muxstream.NewReader(body)
	reqID, e1 := rd.ReadUint32()
	host, e2 := rd.ReadString()
	port, e3 := rd.ReadUint32()
	if err := cmp.Or(e1, e2, e3); err != nil {
		st.replyStreamFailure(ctx, conn, reqID, err.Error())
		return
	}
	if port == 0 || port > math.MaxUint16 {
		st.replyStreamFailure(ctx, conn, reqID, fmt.Sprintf("tcp port out of range: %d", port))
		return
	}
	ch, err := netaddr.ParseCanonicalHost(host)
	if err != nil {
		st.replyStreamFailure(ctx, conn, reqID, err.Error())
		return
	}
	hp, err := netaddr.NewHostPort(ch, uint16(port))
	if err != nil {
		st.replyStreamFailure(ctx, conn, reqID, err.Error())
		return
	}
	remote, err := st.upstream.DialTCP(ctx, hp)
	if err != nil {
		st.replyStreamFailure(ctx, conn, reqID, err.Error())
		return
	}
	defer func() { _ = remote.Close() }()
	if err := st.writeBoundedStatusReply(ctx, conn, muxstream.SOK, reqID, ""); err != nil {
		return
	}
	_ = muxstream.SpliceStreams(ctx, conn, remote)
}

func (st *muxServerState) handleDialStreamLocal(ctx context.Context, conn net.Conn, body []byte) {
	rd := muxstream.NewReader(body)
	reqID, e1 := rd.ReadUint32()
	rawPath, e2 := rd.ReadString()
	if err := cmp.Or(e1, e2); err != nil {
		st.replyStreamFailure(ctx, conn, reqID, err.Error())
		return
	}
	rp, err := pathalg.ParseRemotePath(rawPath)
	if err != nil {
		st.replyStreamFailure(ctx, conn, reqID, err.Error())
		return
	}
	remote, err := st.upstream.DialStreamLocal(ctx, rp)
	if err != nil {
		st.replyStreamFailure(ctx, conn, reqID, err.Error())
		return
	}
	defer func() { _ = remote.Close() }()
	if err := st.writeBoundedStatusReply(ctx, conn, muxstream.SOK, reqID, ""); err != nil {
		return
	}
	_ = muxstream.SpliceStreams(ctx, conn, remote)
}

func (st *muxServerState) handleOpenTUN(ctx context.Context, conn net.Conn, body []byte) {
	rd := muxstream.NewReader(body)
	reqID, e1 := rd.ReadUint32()
	modeRaw, e2 := rd.ReadUint32()
	lUnit, e3 := rd.ReadUint32()
	rUnit, e4 := rd.ReadUint32()
	if err := cmp.Or(e1, e2, e3, e4); err != nil {
		st.replyStreamFailure(ctx, conn, reqID, err.Error())
		return
	}
	mode, err := muxstream.WireToTUNMode(modeRaw)
	if err != nil {
		st.replyStreamFailure(ctx, conn, reqID, err.Error())
		return
	}
	if mode != ports.TUNModePointToPoint {
		st.replyStreamFailure(ctx, conn, reqID, domi18n.EF(ports.ErrUnsupported, domi18n.KeyForwardTUNL2Unsupported).Error())
		return
	}
	ts, err := ports.NewTUNSpec(mode, lUnit, rUnit)
	if err != nil {
		st.replyStreamFailure(ctx, conn, reqID, err.Error())
		return
	}
	remote, err := st.upstream.OpenTUN(ctx, ts)
	if err != nil {
		st.replyStreamFailure(ctx, conn, reqID, err.Error())
		return
	}
	defer func() { _ = remote.Close() }()
	if err := st.writeBoundedStatusReply(ctx, conn, muxstream.SOK, reqID, ""); err != nil {
		return
	}
	_ = tunframe.BridgeMux(ctx, conn, remote)
}

func (st *muxServerState) handleOpenSession(ctx context.Context, conn net.Conn, body []byte) {
	rd := muxstream.NewReader(body)
	reqID, err := rd.ReadUint32()
	if err != nil {
		return
	}
	sess, err := st.upstream.OpenSession(ctx)
	if err != nil {
		st.replyStreamFailure(ctx, conn, reqID, err.Error())
		return
	}
	defer func() { _ = sess.Close() }()
	st.activeSessions.Add(1)
	defer st.activeSessions.Add(-1)
	if err := st.writeBoundedStatusReply(ctx, conn, muxstream.SOK, reqID, ""); err != nil {
		return
	}
	muxstream.ServeSessionBridgeWithPolicies(ctx, conn, sess, st.resolvePassengerAgent(ctx), st.resolvePassengerX11(ctx))
}

func (st *muxServerState) resolvePassengerAgent(ctx context.Context) muxstream.SessionAgentResolver {
	return func(requested algebraic.Option[inventory.AgentSpec]) (algebraic.Option[inventory.AgentSpec], error) {
		eff, err := st.forwardAgentPolicy.CheckPassenger(requested)
		if err != nil {
			st.owner.emitDiag(ctx, 2, "mux", st.effectiveEndpoint().String(), "rejected passenger ForwardAgent due to ControlMaster policy")
			return algebraic.None[inventory.AgentSpec](), err
		}
		if !requested.IsSome() && st.forwardAgentPolicy.EffectiveEnabled() {
			st.owner.emitDiag(ctx, 3, "mux", st.effectiveEndpoint().String(), "withheld ForwardAgent for passenger session requesting disabled agent")
		}
		return eff, nil
	}
}

func (st *muxServerState) resolvePassengerX11(ctx context.Context) muxstream.SessionX11Resolver {
	return func(requested algebraic.Option[ports.X11ForwardSpec]) (algebraic.Option[ports.X11ForwardSpec], error) {
		eff, err := st.forwardX11Policy.CheckPassenger(requested)
		if err != nil {
			st.owner.emitDiag(ctx, 2, "mux", st.effectiveEndpoint().String(), "rejected passenger ForwardX11 due to ControlMaster policy")
			return algebraic.None[ports.X11ForwardSpec](), err
		}
		if !requested.IsSome() && st.forwardX11Policy.EffectiveEnabled() {
			st.owner.emitDiag(ctx, 3, "mux", st.effectiveEndpoint().String(), "withheld ForwardX11 for passenger session not requesting X11")
		}
		return eff, nil
	}
}

func (st *muxServerState) handleRemoteListen(ctx context.Context, conn net.Conn, body []byte, isUnix bool) {
	rd := muxstream.NewReader(body)
	reqID, e1 := rd.ReadUint32()
	addr, e2 := rd.ReadString()
	if err := cmp.Or(e1, e2); err != nil {
		st.replyStreamFailure(ctx, conn, reqID, err.Error())
		return
	}
	ln, err := openUpstreamRemoteListener(ctx, st.upstream, isUnix, addr)
	if err != nil {
		st.replyStreamFailure(ctx, conn, reqID, err.Error())
		return
	}
	defer func() { _ = ln.Close() }()
	bound := addr
	if ln.Addr() != nil && ln.Addr().String() != "" {
		bound = ln.Addr().String()
	}
	if err := st.writeBoundedPacket(ctx, conn, muxstream.XOpsSBoundAddr, muxstream.AppendStr(muxstream.AppendU32(nil, reqID), bound)); err != nil {
		return
	}
	muxstream.ServeListenerBridge(ctx, conn, ln)
}

func openUpstreamRemoteListener(ctx context.Context, upstream ports.TransportConn, isUnix bool, addr string) (net.Listener, error) {
	if isUnix {
		rp, err := pathalg.ParseRemotePath(addr)
		if err != nil {
			return nil, err
		}
		return upstream.ListenStreamLocal(ctx, rp)
	}
	return upstream.ListenTCP(ctx, addr)
}
