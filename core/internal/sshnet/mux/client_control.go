package mux

import (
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

// EffectiveEnabled 报告 ControlMaster 当前是否有效启用了 Agent 转发（DisallowForwardAgent 及无效/none 绑定优先封锁）。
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

// EffectiveBoundAgent 返回归一化后的绑定自定义 Agent 规格；
// 若 Master 未启用、未绑定或绑定值为 default/SSH_AUTH_SOCK/$SSH_AUTH_SOCK，一律归一化返回 None（默认无绑定 -A 模式）。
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

// CheckPassenger 按 ControlMaster Agent 转发 5×4 矩阵校验并归一化乘客会话的 ForwardAgent 请求（ADR-019 A2）：
//   - 乘客请求关闭（None / -a）：一律返回 None（不发送 auth-agent-req@openssh.com，不授予 epoch）；
//   - 乘客请求无效或 "none"（大小写不敏感）：失败关闭返回 ports.ErrInvalidArgument；
//   - Master 禁用或 DisallowForwardAgent=true：返回包装 ports.ErrPermissionDenied（KeyMuxForwardAgentDisallowed）的错误；
//   - 无绑定默认 -A Master（Enabled && EffectiveBoundAgent==None）：仅允许默认关键字（default/SSH_AUTH_SOCK/$SSH_AUTH_SOCK，归一化为 "default"），
//     自定义路径拒绝返回 KeyMuxForwardAgentMismatch，防止静默路径漂移与跨会话劫持；
//   - 绑定路径 Master（Enabled && EffectiveBoundAgent==Some(bound)）：仅允许精确等于 bound 的自定义路径，默认或其他自定义路径一律拒绝。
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

func encodeMasterHelloExts(p ForwardAgentPolicy) map[string]string {
	val := "disabled"
	if p.EffectiveEnabled() {
		if bound, hasBound := p.EffectiveBoundAgent().Get(); hasBound {
			val = "bound:" + bound.String()
		} else {
			val = "enabled"
		}
	}
	return map[string]string{muxstream.ExtXOpsForwardAgent: val}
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

// QueryConnInfo 实现 ports.MuxInspectPort，查询活跃 ControlMaster 的只读元信息快照（-O conninfo）；
// 旧版或不支持扩展的原生 OpenSSH ControlMaster 显式返回包装 ports.ErrUnsupported 的错误。
func (m *MuxSocket) QueryConnInfo(ctx context.Context, socketPath pathalg.LocalSourcePath) (ports.MuxConnInfo, error) {
	if err := m.checkReady(ctx); err != nil {
		return muxstream.ZeroVal[ports.MuxConnInfo](), err
	}
	ctrlPath, err := toControlSocketPath(socketPath)
	if err != nil {
		return muxstream.ZeroVal[ports.MuxConnInfo](), err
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
		return muxstream.ZeroVal[ports.MuxConnInfo](), err
	}
	return info, nil
}

// QueryChannels 实现 ports.MuxInspectPort，查询活跃 ControlMaster 的会话数与活跃转发快照（-O channels）；
// 不支持扩展的旧版或原生 OpenSSH ControlMaster 显式返回包装 ports.ErrUnsupported 的错误。
func (m *MuxSocket) QueryChannels(ctx context.Context, socketPath pathalg.LocalSourcePath) (ports.ActiveChannelSnapshot, error) {
	if err := m.checkReady(ctx); err != nil {
		return muxstream.ZeroVal[ports.ActiveChannelSnapshot](), err
	}
	ctrlPath, err := toControlSocketPath(socketPath)
	if err != nil {
		return muxstream.ZeroVal[ports.ActiveChannelSnapshot](), err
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
		return muxstream.ZeroVal[ports.ActiveChannelSnapshot](), err
	}
	return snap, nil
}

// QueryForwardAgentPolicy 探测活跃 ControlMaster 通过 HELLO 通告的 Agent 转发兼容策略（供上层复用预检）。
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

func roundTripQueryConnInfo(conn *net.UnixConn, reqID uint32) (ports.MuxConnInfo, error) {
	if err := muxstream.WritePacket(conn, muxstream.XOpsCQueryConnInfo, muxstream.AppendU32(nil, reqID)); err != nil {
		return muxstream.ZeroVal[ports.MuxConnInfo](), err
	}
	respType, respBody, err := muxstream.ReadPacket(conn)
	if err != nil {
		return muxstream.ZeroVal[ports.MuxConnInfo](), err
	}
	if respType != muxstream.XOpsSConnInfo {
		return muxstream.ZeroVal[ports.MuxConnInfo](), muxstream.DecodeServerError(respType, respBody)
	}
	return muxstream.DecodeConnInfoReply(respBody, reqID)
}

func roundTripQueryChannels(conn *net.UnixConn, reqID uint32) (ports.ActiveChannelSnapshot, error) {
	if err := muxstream.WritePacket(conn, muxstream.XOpsCQueryChannels, muxstream.AppendU32(nil, reqID)); err != nil {
		return muxstream.ZeroVal[ports.ActiveChannelSnapshot](), err
	}
	respType, respBody, err := muxstream.ReadPacket(conn)
	if err != nil {
		return muxstream.ZeroVal[ports.ActiveChannelSnapshot](), err
	}
	if respType != muxstream.XOpsSChannels {
		return muxstream.ZeroVal[ports.ActiveChannelSnapshot](), muxstream.DecodeServerError(respType, respBody)
	}
	return muxstream.DecodeChannelsReply(respBody, reqID)
}

// execControlAction 在已建立 HELLO 的本地 Unix 连接上执行单个 PROTOCOL.mux v4 控制动作。
func (m *MuxSocket) execControlAction(ctx context.Context, conn *net.UnixConn, req ports.MuxControlRequest, exts map[string]string) (ports.MuxControlResponse, error) {
	pid, err := muxstream.SendAliveCheck(conn, 1)
	if err != nil {
		return muxstream.ZeroVal[ports.MuxControlResponse](), domi18n.WrapSentinel(ports.ErrMuxUnavailable, err)
	}
	if req.Action() == ports.MuxActionCheck {
		return ports.NewMuxControlResponse(true, pid, "check")
	}
	detail, err := sendControlCommand(ctx, conn, 2, req, muxstream.ParseXOpsCaps(exts))
	if err != nil {
		return muxstream.ZeroVal[ports.MuxControlResponse](), err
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
		// 开启远程转发（-R / -w）可能经历较慢的上游协商，改由 ctx 与看门狗限制应答等待时间。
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
		if err := muxstream.FirstErr(e1, e2); err != nil || gotID != reqID {
			return "", ports.ErrCorruptData
		}
		return fmt.Sprintf("forward:%d", port), nil
	}
	return "", muxstream.DecodeServerError(respType, respBody)
}

// roundTripTerminate 发送 MUX_C_TERMINATE 并校验应答：
// 原生 OpenSSH ControlMaster 在 mux_master_process_terminate 中可能立即关闭全部通道并退出，
// 在刷出 MUX_S_OK 前即对端优雅关闭连接返回纯边界 io.EOF；因此在已完成前置 SendAliveCheck 确认主控存活后，
// 仅对零字节帧边界 io.EOF 视为终止成功，截断半帧（io.ErrUnexpectedEOF）及显式拒绝帧仍严格失败关闭。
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
