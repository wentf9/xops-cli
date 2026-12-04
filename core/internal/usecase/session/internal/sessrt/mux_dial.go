package sessrt

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// MuxDialOutcome 描述被动客户端 ControlMaster 附着探测的四态结果（ADR-019 v2.2 S3-Q2）。
type MuxDialOutcome uint8

const (
	MuxDialSkipped              MuxDialOutcome = iota // 未启用复用或非被动客户端模式
	MuxDialNoMaster                                   // 目标套接字无存活主进程
	MuxDialIncompatibleFallback                       // auto/autoask 下 ForwardAgent 策略不兼容，需直连回退
	MuxDialAttached                                   // 已核验身份与代理策略兼容并成功附着
)

// IsPassiveClientMuxMode 判断 ControlMaster 生效模式是否属于客户端被动附着模式（no/auto/autoask）。
func IsPassiveClientMuxMode(eff option.ControlMasterMode) bool {
	return eff == option.ControlMasterNo || eff == option.ControlMasterAuto || eff == option.ControlMasterAutoAsk
}

// TryDialMuxClientDetailed 执行带显式 ForwardAgent 规格与 5×4 矩阵判定的被动 ControlMaster 附着探测。
func TryDialMuxClientDetailed(
	ctx context.Context,
	muxPort ports.MuxSocketPort,
	env ports.EnvPort,
	interaction ports.InteractionPort,
	hop plan.HopSpec,
	dig plan.HopDigest,
	requestedAgent algebraic.Option[inventory.AgentSpec],
) (ports.TransportConn, MuxDialOutcome, error) {
	if muxPort == nil || !hop.IsValid() || !dig.IsValid() {
		return nil, MuxDialSkipped, nil
	}
	cp := hop.Transport().ControlPolicy()
	eff := cp.EffectiveMaster()
	if !cp.IsEnabled() || !IsPassiveClientMuxMode(eff) {
		return nil, MuxDialSkipped, nil
	}
	sockPath, err := sessplan.ExpandControlPath(hop, cp.Path(), env)
	if err != nil {
		return nil, MuxDialSkipped, err
	}
	if eff == option.ControlMasterAutoAsk {
		ok, cErr := sessplan.ConfirmAutoAskMuxAttach(ctx, muxPort, interaction, sockPath, hop.NodeID())
		if cErr != nil {
			return nil, MuxDialSkipped, cErr
		}
		if !ok {
			return nil, MuxDialNoMaster, nil
		}
	}
	conn, err := muxPort.DialMux(ctx, sockPath, dig, hop.Endpoint())
	if errors.Is(err, ports.ErrNotFound) || errors.Is(err, ports.ErrMuxUnavailable) {
		return nil, MuxDialNoMaster, nil
	}
	if err != nil {
		return nil, MuxDialSkipped, err
	}
	return verifyMuxClientConnDetailed(conn, dig, hop.Endpoint(), eff, requestedAgent)
}

func verifyMuxClientConnDetailed(
	conn ports.TransportConn,
	dig plan.HopDigest,
	ep netaddr.Endpoint,
	eff option.ControlMasterMode,
	requestedAgent algebraic.Option[inventory.AgentSpec],
) (ports.TransportConn, MuxDialOutcome, error) {
	verified, ok, vErr := sessplan.VerifyDialedMuxConn(conn, dig, ep)
	if vErr != nil || !ok {
		return nil, MuxDialSkipped, vErr
	}
	if faErr := sessplan.CheckMuxForwardAgentCompat(verified, requestedAgent); faErr != nil {
		_ = sessplan.CloseClosers(verified)
		if (eff == option.ControlMasterAuto || eff == option.ControlMasterAutoAsk) &&
			(errors.Is(faErr, ports.ErrPermissionDenied) || errors.Is(faErr, ports.ErrUnsupported)) {
			return nil, MuxDialIncompatibleFallback, nil
		}
		return nil, MuxDialSkipped, faErr
	}
	return verified, MuxDialAttached, nil
}

// PrepareSessionMuxOrPlan 在 Pool.WithLease 前按精确解析后的 ForwardAgent 规格执行被动复用预检（ADR-019 v2.2 S3-Q2）：
//   - 兼容命中返回非 nil muxConn（不污染 Pool 缓存）；
//   - 不兼容回退或无主进程但携带自定义非默认 AgentSpec 时通过 WithoutLeafControlPolicy 剥离末跳 ControlPolicy 直连（100% 复用堡垒机前缀）。
func PrepareSessionMuxOrPlan(
	ctx context.Context,
	muxPort ports.MuxSocketPort,
	env ports.EnvPort,
	interaction ports.InteractionPort,
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	forwardAgent algebraic.Option[inventory.AgentSpec],
) (ports.TransportConn, plan.SealedConnectionPlan, error) {
	cp := targetHop.Transport().ControlPolicy()
	if muxPort == nil || !cp.IsEnabled() || !IsPassiveClientMuxMode(cp.EffectiveMaster()) {
		return nil, connPlan, nil
	}
	leafDig, ok := connPlan.HopDigestAt(connPlan.Len() - 1)
	if !ok || !leafDig.IsValid() {
		return nil, connPlan, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "leaf_hop_digest"))
	}
	muxConn, out, err := TryDialMuxClientDetailed(ctx, muxPort, env, interaction, targetHop, leafDig, forwardAgent)
	if err != nil {
		return nil, connPlan, err
	}
	if out == MuxDialAttached {
		return muxConn, connPlan, nil
	}
	if out == MuxDialIncompatibleFallback || (out == MuxDialNoMaster && sessplan.IsCustomAgentSpec(forwardAgent)) {
		directPlan, pErr := connPlan.WithoutLeafControlPolicy()
		if pErr != nil {
			return nil, connPlan, pErr
		}
		return nil, directPlan, nil
	}
	return nil, connPlan, nil
}

// PreparePrivilegedStreamTransport 在提权交互/Raw-TTY 模式下执行原生 OpenSSH ControlMaster 兼容预检：
// 若被动附着命中 DirectTTYRemoteSession（UsesDirectNativeTTY==true），ControlMaster=auto/autoask 关闭 muxConn
// 并经 WithoutLeafControlPolicy 回退至独立池租约；显式 ControlMaster=yes 或 -S 失败关闭返回 ports.ErrUnsupported。
func PreparePrivilegedStreamTransport(
	ctx context.Context,
	muxPort ports.MuxSocketPort,
	env ports.EnvPort,
	interaction ports.InteractionPort,
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	wantPTY bool,
) (ports.TransportConn, plan.SealedConnectionPlan, error) {
	muxConn, leasePlan, err := PrepareSessionMuxOrPlan(ctx, muxPort, env, interaction, connPlan, targetHop, forwardAgent)
	if err != nil || muxConn == nil || !wantPTY {
		return muxConn, leasePlan, err
	}
	sess, pErr := muxConn.OpenSession(ctx)
	if pErr != nil {
		_ = muxConn.Close()
		return nil, connPlan, pErr
	}
	isDirect := ports.UsesDirectNativeTTY(sess)
	_ = sess.Close()
	if !isDirect {
		return muxConn, leasePlan, nil
	}
	_ = muxConn.Close()
	eff := targetHop.Transport().ControlPolicy().EffectiveMaster()
	if eff == option.ControlMasterAuto || eff == option.ControlMasterAutoAsk {
		directPlan, dErr := connPlan.WithoutLeafControlPolicy()
		if dErr != nil {
			return nil, connPlan, dErr
		}
		return nil, directPlan, nil
	}
	return nil, connPlan, domi18n.WrapS(sessplan.ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyUCSessPrivDirectTTYUnsupported)
}

// DialVerifiedMuxConn 经 MuxSocketPort.DialMux 附着活跃 ControlMaster 并核验 (HopDigest, Endpoint) 与 ForwardAgent 兼容性。
func DialVerifiedMuxConn(
	ctx context.Context,
	muxPort ports.MuxSocketPort,
	interaction ports.InteractionPort,
	nodeID string,
	sockPath pathalg.LocalSourcePath,
	targetHop plan.HopSpec,
	leafDigest plan.HopDigest,
	effMaster option.ControlMasterMode,
	requestedAgent algebraic.Option[inventory.AgentSpec],
) (ports.TransportConn, error) {
	if effMaster == option.ControlMasterAsk || effMaster == option.ControlMasterAutoAsk {
		if err := sessplan.ConfirmMuxMaster(ctx, interaction, nodeID, domi18n.NewMessage(domi18n.KeyInteractMuxAttachBody)); err != nil {
			return nil, err
		}
	}
	conn, err := muxPort.DialMux(ctx, sockPath, leafDigest, targetHop.Endpoint())
	if err != nil {
		return nil, err
	}
	verified, _, vErr := sessplan.VerifyDialedMuxConn(conn, leafDigest, targetHop.Endpoint())
	if vErr != nil {
		return nil, vErr
	}
	if faErr := sessplan.CheckMuxForwardAgentCompat(verified, requestedAgent); faErr != nil {
		_ = sessplan.CloseClosers(verified)
		return nil, faErr
	}
	return verified, nil
}
