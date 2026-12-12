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

type MuxDialOutcome uint8

const (
	MuxDialSkipped MuxDialOutcome = iota
	MuxDialNoMaster
	MuxDialIncompatibleFallback
	MuxDialAttached
)

func IsPassiveClientMuxMode(eff option.ControlMasterMode) bool {
	return eff == option.ControlMasterNo || eff == option.ControlMasterAuto || eff == option.ControlMasterAutoAsk
}

func TryDialMuxClientDetailed(
	ctx context.Context,
	muxPort ports.MuxSocketPort,
	env ports.EnvPort,
	interaction ports.InteractionPort,
	hop plan.HopSpec,
	dig plan.HopDigest,
	requestedAgent algebraic.Option[inventory.AgentSpec],
	requestedX11 algebraic.Option[ports.X11ForwardSpec],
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
	return verifyMuxClientConnDetailed(conn, dig, hop.Endpoint(), eff, requestedAgent, requestedX11)
}

func verifyMuxClientConnDetailed(
	conn ports.TransportConn,
	dig plan.HopDigest,
	ep netaddr.Endpoint,
	eff option.ControlMasterMode,
	requestedAgent algebraic.Option[inventory.AgentSpec],
	requestedX11 algebraic.Option[ports.X11ForwardSpec],
) (ports.TransportConn, MuxDialOutcome, error) {
	verified, ok, vErr := sessplan.VerifyDialedMuxConn(conn, dig, ep)
	if vErr != nil || !ok {
		return nil, MuxDialSkipped, vErr
	}
	if compatErr := checkMuxForwardCompat(verified, requestedAgent, requestedX11); compatErr != nil {
		_ = sessplan.CloseClosers(verified)
		if (eff == option.ControlMasterAuto || eff == option.ControlMasterAutoAsk) &&
			(errors.Is(compatErr, ports.ErrPermissionDenied) || errors.Is(compatErr, ports.ErrUnsupported)) {
			return nil, MuxDialIncompatibleFallback, nil
		}
		return nil, MuxDialSkipped, compatErr
	}
	return verified, MuxDialAttached, nil
}

func checkMuxForwardCompat(
	conn ports.TransportConn,
	requestedAgent algebraic.Option[inventory.AgentSpec],
	requestedX11 algebraic.Option[ports.X11ForwardSpec],
) error {
	if err := sessplan.CheckMuxForwardAgentCompat(conn, requestedAgent); err != nil {
		return err
	}
	return sessplan.CheckMuxForwardX11Compat(conn, requestedX11)
}

func PrepareSessionMuxOrPlan(
	ctx context.Context,
	muxPort ports.MuxSocketPort,
	env ports.EnvPort,
	interaction ports.InteractionPort,
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	forwardX11 algebraic.Option[ports.X11ForwardSpec],
) (ports.TransportConn, plan.SealedConnectionPlan, error) {
	cp := targetHop.Transport().ControlPolicy()
	if muxPort == nil || !cp.IsEnabled() || !IsPassiveClientMuxMode(cp.EffectiveMaster()) {
		return nil, connPlan, nil
	}
	leafDig, ok := connPlan.HopDigestAt(connPlan.Len() - 1)
	if !ok || !leafDig.IsValid() {
		return nil, connPlan, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "leaf_hop_digest"))
	}
	muxConn, out, err := TryDialMuxClientDetailed(ctx, muxPort, env, interaction, targetHop, leafDig, forwardAgent, forwardX11)
	if err != nil {
		return nil, connPlan, err
	}
	if out == MuxDialAttached {
		return muxConn, connPlan, nil
	}
	if out == MuxDialIncompatibleFallback ||
		(out == MuxDialNoMaster && (sessplan.IsCustomAgentSpec(forwardAgent) || sessplan.NeedsDirectMuxFallbackOnNoMaster(targetHop, forwardX11))) {
		directPlan, pErr := connPlan.WithoutLeafControlPolicy()
		if pErr != nil {
			return nil, connPlan, pErr
		}
		return nil, directPlan, nil
	}
	return nil, connPlan, nil
}

// Native OpenSSH DirectTTY cannot host privileged streams: auto/autoask falls back via WithoutLeafControlPolicy; explicit yes/-S returns ErrUnsupported.
func PreparePrivilegedStreamTransport(
	ctx context.Context,
	muxPort ports.MuxSocketPort,
	env ports.EnvPort,
	interaction ports.InteractionPort,
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	forwardX11 algebraic.Option[ports.X11ForwardSpec],
	wantPTY bool,
) (ports.TransportConn, plan.SealedConnectionPlan, error) {
	muxConn, leasePlan, err := PrepareSessionMuxOrPlan(ctx, muxPort, env, interaction, connPlan, targetHop, forwardAgent, forwardX11)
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
	requestedX11 algebraic.Option[ports.X11ForwardSpec],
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
	if compatErr := checkMuxForwardCompat(verified, requestedAgent, requestedX11); compatErr != nil {
		_ = sessplan.CloseClosers(verified)
		return nil, compatErr
	}
	return verified, nil
}
