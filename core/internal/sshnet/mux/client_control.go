package mux

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

func (p ForwardAgentPolicy) EffectiveEnabled() bool {
	if !p.Enabled || p.DisallowForwardAgent {
		return false
	}
	if bound, hasBound := p.BoundAgent.Get(); hasBound {
		if !bound.IsValid() || muxstream.IsDisabledAgentSpec(bound) {
			return false
		}
	}
	return true
}

func (p ForwardAgentPolicy) EffectiveBoundAgent() algebraic.Option[inventory.AgentSpec] {
	if !p.EffectiveEnabled() {
		return algebraic.None[inventory.AgentSpec]()
	}
	bound, hasBound := p.BoundAgent.Get()
	if !hasBound || muxstream.IsDefaultAgentSpec(bound) {
		return algebraic.None[inventory.AgentSpec]()
	}
	return algebraic.Some(bound)
}

func (p ForwardAgentPolicy) CheckPassenger(requested algebraic.Option[inventory.AgentSpec]) (algebraic.Option[inventory.AgentSpec], error) {
	reqSpec, wantsAgent := requested.Get()
	if !wantsAgent {
		return algebraic.None[inventory.AgentSpec](), nil
	}
	if !reqSpec.IsValid() || muxstream.IsDisabledAgentSpec(reqSpec) {
		return algebraic.None[inventory.AgentSpec](), domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "forward_agent"))
	}
	if !p.EffectiveEnabled() {
		return algebraic.None[inventory.AgentSpec](), domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyMuxForwardAgentDisallowed)
	}
	if bound, hasBound := p.EffectiveBoundAgent().Get(); hasBound {
		if muxstream.IsDefaultAgentSpec(reqSpec) || !reqSpec.Equal(bound) {
			return algebraic.None[inventory.AgentSpec](), domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyMuxForwardAgentMismatch)
		}
		return algebraic.Some(bound), nil
	}
	if !muxstream.IsDefaultAgentSpec(reqSpec) {
		return algebraic.None[inventory.AgentSpec](), domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyMuxForwardAgentMismatch)
	}
	defSpec, err := inventory.ParseAgentSpec("default")
	if err != nil {
		return algebraic.None[inventory.AgentSpec](), domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	return algebraic.Some(defSpec), nil
}

func (p ForwardX11Policy) EffectiveEnabled() bool {
	return p.Enabled && !p.DisallowForwardX11
}

func (p ForwardX11Policy) EffectiveAllowTrusted() bool {
	return p.EffectiveEnabled() && p.AllowTrusted
}

func (p ForwardX11Policy) CheckPassenger(requested algebraic.Option[ports.X11ForwardSpec]) (algebraic.Option[ports.X11ForwardSpec], error) {
	reqSpec, wantsX11 := requested.Get()
	if !wantsX11 {
		return algebraic.None[ports.X11ForwardSpec](), nil
	}
	if !reqSpec.IsValid() {
		return algebraic.None[ports.X11ForwardSpec](), domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "forward_x11"))
	}
	if !p.EffectiveEnabled() {
		return algebraic.None[ports.X11ForwardSpec](), domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyMuxForwardX11Disallowed)
	}
	if reqSpec.Trusted() && !p.EffectiveAllowTrusted() {
		return algebraic.None[ports.X11ForwardSpec](), domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyMuxForwardX11Mismatch)
	}
	return algebraic.Some(reqSpec), nil
}

func encodeMasterHelloExts(agentPol ForwardAgentPolicy, x11Pol ForwardX11Policy) map[string]string {
	agentVal := "disabled"
	if agentPol.EffectiveEnabled() {
		if bound, hasBound := agentPol.EffectiveBoundAgent().Get(); hasBound {
			agentVal = "bound:" + bound.String()
		} else {
			agentVal = "enabled"
		}
	}
	x11Val := "disabled"
	if x11Pol.EffectiveEnabled() {
		if x11Pol.EffectiveAllowTrusted() {
			x11Val = "trusted"
		} else {
			x11Val = "untrusted"
		}
	}
	return map[string]string{
		muxstream.ExtXOpsForwardAgent: agentVal,
		muxstream.ExtXOpsForwardX11:   x11Val,
	}
}

func parseMasterForwardX11(exts map[string]string) (ForwardX11Policy, error) {
	raw, ok := exts[muxstream.ExtXOpsForwardX11]
	if !ok {
		return ForwardX11Policy{}, domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "forward_x11"))
	}
	switch raw {
	case "disabled":
		return ForwardX11Policy{}, nil
	case "untrusted":
		return ForwardX11Policy{Enabled: true}, nil
	case "trusted":
		return ForwardX11Policy{Enabled: true, AllowTrusted: true}, nil
	default:
		return ForwardX11Policy{}, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "forward_x11"), domi18n.BoundStr("value", raw))
	}
}

func parseMasterForwardAgent(exts map[string]string) (ForwardAgentPolicy, error) {
	raw, ok := exts[muxstream.ExtXOpsForwardAgent]
	if !ok {
		return ForwardAgentPolicy{}, domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "forward_agent"))
	}
	if raw == "enabled" {
		return ForwardAgentPolicy{Enabled: true}, nil
	}
	if after, isBound := strings.CutPrefix(raw, "bound:"); isBound {
		spec, err := inventory.ParseAgentSpec(after)
		if err != nil {
			return ForwardAgentPolicy{}, domi18n.WrapSentinel(ports.ErrCorruptData, err)
		}
		if muxstream.IsDisabledAgentSpec(spec) {
			return ForwardAgentPolicy{}, domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "forward_agent"))
		}
		if muxstream.IsDefaultAgentSpec(spec) {
			return ForwardAgentPolicy{Enabled: true}, nil
		}
		return ForwardAgentPolicy{Enabled: true, BoundAgent: algebraic.Some(spec)}, nil
	}
	return ForwardAgentPolicy{}, nil
}

func (m *MuxSocket) QueryConnInfo(ctx context.Context, socketPath pathalg.LocalSourcePath) (ports.MuxConnInfo, error) {
	if err := m.checkReady(ctx); err != nil {
		return algebraic.Zero[ports.MuxConnInfo](), err
	}
	ctrlPath, err := toControlSocketPath(socketPath)
	if err != nil {
		return algebraic.Zero[ports.MuxConnInfo](), err
	}
	return m.queryConnInfoByCtrlPath(ctx, ctrlPath)
}

func (m *MuxSocket) queryConnInfoByCtrlPath(ctx context.Context, ctrlPath osfs.ControlSocketPath) (ports.MuxConnInfo, error) {
	var info ports.MuxConnInfo
	_, _, err := m.withClientHello(ctx, ctrlPath, func(conn *net.UnixConn, exts map[string]string) error {
		if !muxstream.ParseXOpsCaps(exts).Has(muxstream.CapXOpsInspect) {
			return domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "inspect"))
		}
		got, qErr := roundTripQueryConnInfo(conn, 1)
		if qErr != nil {
			return qErr
		}
		info = got
		return nil
	})
	if err != nil {
		return algebraic.Zero[ports.MuxConnInfo](), err
	}
	return info, nil
}

func (m *MuxSocket) QueryChannels(ctx context.Context, socketPath pathalg.LocalSourcePath) (ports.ActiveChannelSnapshot, error) {
	if err := m.checkReady(ctx); err != nil {
		return algebraic.Zero[ports.ActiveChannelSnapshot](), err
	}
	ctrlPath, err := toControlSocketPath(socketPath)
	if err != nil {
		return algebraic.Zero[ports.ActiveChannelSnapshot](), err
	}
	return m.queryChannelsByCtrlPath(ctx, ctrlPath)
}

func (m *MuxSocket) queryChannelsByCtrlPath(ctx context.Context, ctrlPath osfs.ControlSocketPath) (ports.ActiveChannelSnapshot, error) {
	var snap ports.ActiveChannelSnapshot
	_, _, err := m.withClientHello(ctx, ctrlPath, func(conn *net.UnixConn, exts map[string]string) error {
		if !muxstream.ParseXOpsCaps(exts).Has(muxstream.CapXOpsInspect) {
			return domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "inspect"))
		}
		got, qErr := roundTripQueryChannels(conn, 1)
		if qErr != nil {
			return qErr
		}
		snap = got
		return nil
	})
	if err != nil {
		return algebraic.Zero[ports.ActiveChannelSnapshot](), err
	}
	return snap, nil
}

func (m *MuxSocket) QueryForwardAgentPolicy(ctx context.Context, socketPath pathalg.LocalSourcePath) (ForwardAgentPolicy, error) {
	if err := m.checkReady(ctx); err != nil {
		return ForwardAgentPolicy{}, err
	}
	ctrlPath, err := toControlSocketPath(socketPath)
	if err != nil {
		return ForwardAgentPolicy{}, err
	}
	var pol ForwardAgentPolicy
	_, _, err = m.withClientHello(ctx, ctrlPath, func(_ *net.UnixConn, exts map[string]string) error {
		parsed, pErr := parseMasterForwardAgent(exts)
		if pErr != nil {
			return pErr
		}
		pol = parsed
		return nil
	})
	if err != nil {
		return ForwardAgentPolicy{}, err
	}
	return pol, nil
}

func (m *MuxSocket) QueryForwardX11Policy(ctx context.Context, socketPath pathalg.LocalSourcePath) (ForwardX11Policy, error) {
	if err := m.checkReady(ctx); err != nil {
		return ForwardX11Policy{}, err
	}
	ctrlPath, err := toControlSocketPath(socketPath)
	if err != nil {
		return ForwardX11Policy{}, err
	}
	var pol ForwardX11Policy
	_, _, err = m.withClientHello(ctx, ctrlPath, func(_ *net.UnixConn, exts map[string]string) error {
		parsed, pErr := parseMasterForwardX11(exts)
		if pErr != nil {
			return pErr
		}
		pol = parsed
		return nil
	})
	if err != nil {
		return ForwardX11Policy{}, err
	}
	return pol, nil
}

func roundTripQueryConnInfo(conn *net.UnixConn, reqID uint32) (ports.MuxConnInfo, error) {
	if err := muxstream.WritePacket(conn, muxstream.XOpsCQueryConnInfo, muxstream.AppendU32(nil, reqID)); err != nil {
		return algebraic.Zero[ports.MuxConnInfo](), err
	}
	respType, respBody, err := muxstream.ReadPacket(conn)
	if err != nil {
		return algebraic.Zero[ports.MuxConnInfo](), err
	}
	if respType != muxstream.XOpsSConnInfo {
		return algebraic.Zero[ports.MuxConnInfo](), muxstream.DecodeServerError(respType, respBody)
	}
	return muxstream.DecodeConnInfoReply(respBody, reqID)
}

func roundTripQueryChannels(conn *net.UnixConn, reqID uint32) (ports.ActiveChannelSnapshot, error) {
	if err := muxstream.WritePacket(conn, muxstream.XOpsCQueryChannels, muxstream.AppendU32(nil, reqID)); err != nil {
		return algebraic.Zero[ports.ActiveChannelSnapshot](), err
	}
	respType, respBody, err := muxstream.ReadPacket(conn)
	if err != nil {
		return algebraic.Zero[ports.ActiveChannelSnapshot](), err
	}
	if respType != muxstream.XOpsSChannels {
		return algebraic.Zero[ports.ActiveChannelSnapshot](), muxstream.DecodeServerError(respType, respBody)
	}
	return muxstream.DecodeChannelsReply(respBody, reqID)
}

func (m *MuxSocket) execControlAction(ctx context.Context, conn *net.UnixConn, req ports.MuxControlRequest, exts map[string]string) (ports.MuxControlResponse, error) {
	pid, err := muxstream.SendAliveCheck(conn, 1)
	if err != nil {
		return algebraic.Zero[ports.MuxControlResponse](), domi18n.WrapSentinel(ports.ErrMuxUnavailable, err)
	}
	if req.Action() == ports.MuxActionCheck {
		return ports.NewMuxControlResponse(true, pid, "check")
	}
	detail, err := sendControlCommand(ctx, conn, 2, req, muxstream.ParseXOpsCaps(exts))
	if err != nil {
		return algebraic.Zero[ports.MuxControlResponse](), err
	}
	return ports.NewMuxControlResponse(true, pid, detail)
}

func sendControlCommand(ctx context.Context, conn *net.UnixConn, reqID uint32, req ports.MuxControlRequest, caps muxstream.XOpsCaps) (string, error) {
	switch req.Action() {
	case ports.MuxActionExit:
		return "exit", roundTripTerminate(conn, reqID)
	case ports.MuxActionStop:
		return "stop", roundTripControlOK(conn, muxstream.CStopListening, muxstream.AppendU32(nil, reqID), reqID)
	case ports.MuxActionForward:
		return sendForwardControl(ctx, conn, reqID, req, true, caps.Has(muxstream.CapXOpsStreamMux))
	case ports.MuxActionCancel:
		return sendForwardControl(ctx, conn, reqID, req, false, caps.Has(muxstream.CapXOpsStreamMux))
	case ports.MuxActionConnInfo:
		if !caps.Has(muxstream.CapXOpsInspect) {
			return "", domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "inspect"))
		}
		info, err := roundTripQueryConnInfo(conn, reqID)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("conninfo endpoint=%s hops=%d", info.Endpoint().String(), info.HopCount()), nil
	case ports.MuxActionChannels:
		if !caps.Has(muxstream.CapXOpsInspect) {
			return "", domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "inspect"))
		}
		snap, err := roundTripQueryChannels(conn, reqID)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("channels sessions=%d forwards=%d", snap.ActiveSessions(), len(snap.Forwards())), nil
	default:
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyMuxControlActionUnsup, domi18n.Str("action", req.Action().String()))
	}
}

func sendForwardControl(ctx context.Context, conn *net.UnixConn, reqID uint32, req ports.MuxControlRequest, isOpen, hasXOps bool) (string, error) {
	fwd, ok := req.Forward().Get()
	if !ok || !fwd.IsValid() {
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ForwardSpec"))
	}
	msgType, body, err := muxstream.EncodeForwardWire(reqID, fwd)
	if err != nil {
		return "", err
	}
	if msgType == muxstream.XOpsCOpenTUNFwd && !hasXOps {
		return "", domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxTUNDynamicUnsup)
	}
	if !isOpen {
		if msgType == muxstream.XOpsCOpenTUNFwd {
			msgType = muxstream.XOpsCCloseTUNFwd
		} else {
			msgType = muxstream.CCloseFwd
		}
	}
	if err := muxstream.WritePacket(conn, msgType, body); err != nil {
		return "", err
	}
	if isOpen {
		// 远程转发协商较慢，改由 ctx 限制应答读截止时间。
		applyContextReadDeadline(ctx, conn)
	}
	respType, respBody, err := muxstream.ReadPacket(conn)
	if err != nil {
		return "", err
	}
	return parseForwardControlReply(respType, respBody, reqID, isOpen)
}

func parseForwardControlReply(respType uint32, respBody []byte, reqID uint32, isOpen bool) (string, error) {
	if respType == muxstream.SOK {
		rd := muxstream.NewReader(respBody)
		gotID, err := rd.ReadUint32()
		if err != nil || gotID != reqID {
			return "", ports.ErrCorruptData
		}
		if isOpen {
			return "forward", nil
		}
		return "cancel", nil
	}
	if respType == muxstream.SRemotePort && isOpen {
		rd := muxstream.NewReader(respBody)
		gotID, e1 := rd.ReadUint32()
		port, e2 := rd.ReadUint32()
		if err := cmp.Or(e1, e2); err != nil || gotID != reqID {
			return "", ports.ErrCorruptData
		}
		return fmt.Sprintf("forward:%d", port), nil
	}
	return "", muxstream.DecodeServerError(respType, respBody)
}

// roundTripTerminate 发送 MUX_C_TERMINATE；原生 OpenSSH 可能在刷出 SOK 前即关闭连接，前置 AliveCheck 后仅零字节帧边界 io.EOF 视为成功，半帧截断仍失败关闭。
func roundTripTerminate(conn *net.UnixConn, reqID uint32) error {
	if err := muxstream.WritePacket(conn, muxstream.CTerminate, muxstream.AppendU32(nil, reqID)); err != nil {
		return err
	}
	respType, respBody, err := muxstream.ReadPacket(conn)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	if respType != muxstream.SOK {
		return muxstream.DecodeServerError(respType, respBody)
	}
	rd := muxstream.NewReader(respBody)
	gotID, err := rd.ReadUint32()
	if err != nil || gotID != reqID {
		return ports.ErrCorruptData
	}
	return nil
}

func roundTripControlOK(conn *net.UnixConn, msgType uint32, body []byte, reqID uint32) error {
	if err := muxstream.WritePacket(conn, msgType, body); err != nil {
		return err
	}
	respType, respBody, err := muxstream.ReadPacket(conn)
	if err != nil {
		return err
	}
	if respType != muxstream.SOK {
		return muxstream.DecodeServerError(respType, respBody)
	}
	rd := muxstream.NewReader(respBody)
	gotID, err := rd.ReadUint32()
	if err != nil || gotID != reqID {
		return ports.ErrCorruptData
	}
	return nil
}

func negotiateProxyMode(conn *net.UnixConn) error {
	if _, err := muxstream.ExchangeClientHello(conn); err != nil {
		return domi18n.WrapSentinel(ports.ErrMuxUnavailable, err)
	}
	if err := muxstream.WritePacket(conn, muxstream.CProxy, muxstream.AppendU32(nil, 1)); err != nil {
		return err
	}
	respType, respBody, err := muxstream.ReadPacket(conn)
	if err != nil {
		return err
	}
	if respType != muxstream.SProxy {
		return muxstream.DecodeServerError(respType, respBody)
	}
	return nil
}
