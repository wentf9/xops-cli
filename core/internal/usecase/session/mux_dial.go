package session

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sesspriv"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:syncclosure
//xops:borrowed
func (s *Service) WithMuxConn(ctx context.Context, req MuxRequest, fn func(ctx context.Context, conn ports.TransportConn) error) error {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateServiceAndCtx(ctx); err != nil {
		return err
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	leafDigest, ok := req.Plan.HopDigestAt(req.Plan.Len() - 1)
	if !ok || !leafDigest.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "leaf_hop_digest"))
	}
	return runMuxAuthorized[security.CapTunnel](ctx, s, req, "mux_dial", security.RiskModerate, nil, func(
		authCtx context.Context,
		targetHop plan.HopSpec,
		nodeID string,
		sockPath pathalg.LocalSourcePath,
		effMaster option.ControlMasterMode,
	) error {
		reqAgent, aErr := resolveMuxRequestAgent(req.ForwardAgent, targetHop, s.cfg.Env)
		if aErr != nil {
			return aErr
		}
		conn, err := sessrt.DialVerifiedMuxConn(authCtx, s.cfg.MuxSocket, s.cfg.Interaction, nodeID, sockPath, targetHop, leafDigest, effMaster, reqAgent)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		return fn(authCtx, conn)
	})
}

func resolveMuxRequestAgent(explicit algebraic.Option[inventory.AgentSpec], hop plan.HopSpec, env ports.EnvPort) (algebraic.Option[inventory.AgentSpec], error) {
	if explicit.IsSome() {
		return explicit, nil
	}
	return sessplan.ResolveHopDefaultForwardAgent(hop, env)
}

func TryDialMuxClient(
	ctx context.Context,
	muxPort ports.MuxSocketPort,
	env ports.EnvPort,
	interaction ports.InteractionPort,
	hop plan.HopSpec,
	dig plan.HopDigest,
) (ports.TransportConn, bool, error) {
	reqAgent, err := sessplan.ResolveHopDefaultForwardAgent(hop, env)
	if err != nil {
		return nil, false, err
	}
	return TryDialMuxClientWithForwardAgent(ctx, muxPort, env, interaction, hop, dig, reqAgent)
}

func TryDialMuxClientWithForwardAgent(
	ctx context.Context,
	muxPort ports.MuxSocketPort,
	env ports.EnvPort,
	interaction ports.InteractionPort,
	hop plan.HopSpec,
	dig plan.HopDigest,
	requestedAgent algebraic.Option[inventory.AgentSpec],
) (ports.TransportConn, bool, error) {
	conn, outcome, err := sessrt.TryDialMuxClientDetailed(ctx, muxPort, env, interaction, hop, dig, requestedAgent)
	return conn, outcome == sessrt.MuxDialAttached, err
}

func (s *Service) prepareSessionTransport(
	ctx context.Context,
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	forwardAgent algebraic.Option[inventory.AgentSpec],
) (ports.TransportConn, plan.SealedConnectionPlan, error) {
	return sessrt.PrepareSessionMuxOrPlan(ctx, s.cfg.MuxSocket, s.cfg.Env, s.cfg.Interaction, connPlan, targetHop, forwardAgent)
}

func (s *Service) runSessionOnMuxConn(
	ctx context.Context,
	muxConn ports.TransportConn,
	spec sessionRunSpec,
	targetHop plan.HopSpec,
	hostLabel string,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	authBinding security.OperationBinding,
	emitter *sessplan.OperationEmitter,
	onConnected func() error,
) (execution.ExecutionOutcome, error) {
	defer func() { _ = muxConn.Close() }()
	if s.cfg.Gate.IsHalted() || s.cfg.Pool.IsHalted() {
		return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "gate_halted", gate.ErrGateHalted), gate.ErrGateHalted
	}
	if s.cfg.Pool.IsClosed() {
		return sessplan.NotStartedOutcome(execution.StartPhaseDial, "pool_closed", pool.ErrPoolClosed), pool.ErrPoolClosed
	}
	var channels ports.ActiveChannelSnapshotProvider
	if prov, ok := muxConn.(ports.ActiveChannelSnapshotProvider); ok {
		channels = prov
	}
	out, err := s.runSessionWithOpener(ctx, muxConn, muxConn, channels, spec, targetHop, hostLabel, forwardAgent, authBinding, emitter, onConnected)
	if spec.spillPlan.Enabled && spec.spillResult != nil {
		*spec.spillResult = sesspriv.PerformPostExecRemoteSpill(ctx, muxConn, authBinding, s.enforceStrictPaths(), spec.spillPlan, spec.spillCap)
	}
	return out, err
}

func (s *Service) validateMuxBaseCall(ctx context.Context, connPlan plan.SealedConnectionPlan, risk algebraic.Option[security.RiskLevel]) error {
	if err := s.validateBaseCall(ctx, connPlan, RequestTTYUnset, risk); err != nil {
		return err
	}
	if s.cfg.MuxSocket == nil {
		return domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "MuxSocketPort"))
	}
	return nil
}

func (s *Service) prepareMuxOp(ctx context.Context, req MuxRequest) (zh plan.HopSpec, nodeID string, zp pathalg.LocalSourcePath, eff option.ControlMasterMode, err error) {
	if err = s.validateMuxBaseCall(ctx, req.Plan, req.Risk); err != nil {
		return zh, "", zp, option.ControlMasterNo, err
	}
	return sessplan.PrepareMuxOpTarget(req.Plan, req.NodeID, req.SocketPath, s.cfg.Env)
}
