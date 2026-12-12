package session

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	ControlMasterRequest = sessapi.ControlMasterRequest
	ControlMasterInfo    = sessapi.ControlMasterInfo
	ControlMasterStatus  = sessapi.ControlMasterStatus
)

type muxResource interface {
	pool.ManagedResource
	touchDelta(ctx context.Context, delta int)
}

type managedMuxAdapter struct {
	inner *sessrt.ManagedMuxMaster
}

func (a *managedMuxAdapter) IsValid() bool { return a != nil && a.inner.IsValid() }
func (a *managedMuxAdapter) Close() error {
	if a == nil {
		return nil
	}
	return a.inner.Close()
}
func (a *managedMuxAdapter) touchDelta(ctx context.Context, delta int) {
	if a != nil {
		a.inner.TouchDelta(ctx, delta)
	}
}
func (a *managedMuxAdapter) snapshot(hs pool.HandleStatus) ControlMasterStatus {
	return sessapi.NewControlMasterStatus(
		hs, a.inner.SocketPath(), a.inner.EffectiveMaster(),
		a.inner.EffectivePersist(), hs.Active() && a.inner.IsValid(), a.inner.ServeErr(),
	)
}

func (s *Service) StartControlMaster(ctx context.Context, req ControlMasterRequest) (ControlMasterInfo, error) {
	defer sessplan.CloseStream(req.OperationStream)
	zero := algebraic.Zero[ControlMasterInfo]()
	if err := s.validateMuxBaseCall(ctx, req.Plan, req.Risk); err != nil {
		return zero, err
	}
	targetHop, nodeID, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return zero, err
	}
	cp := targetHop.Transport().ControlPolicy()
	effMaster, effPersist := cp.EffectiveMaster(), cp.EffectivePersist()
	if effMaster == option.ControlMasterNo || effMaster == option.ControlMasterUnset {
		return zero, domi18n.EF(ErrControlMasterDisabled, domi18n.KeyUCSessMuxDisabledInfo, domi18n.Str("mode", effMaster.String()))
	}
	sockPath, err := sessplan.ExpandControlPath(targetHop, cp.Path(), s.cfg.Env)
	if err != nil {
		return zero, err
	}
	serveRes, err := sessrt.BuildMuxServeOptions(sessrt.MuxServeOptionsInput{
		Plan: req.Plan, TargetHop: targetHop, NodeID: nodeID, Policy: req.Policy,
		ForwardAgent: req.ForwardAgent, IdentityAgent: req.IdentityAgent, ExplicitForwardAgent: req.ExplicitForwardAgent,
		ForwardX11: req.ForwardX11, ForwardX11Trusted: req.ForwardX11Trusted, ExplicitForwardX11: req.ExplicitForwardX11,
		ForwardBindOptions: req.ForwardBindOptions, ForcedMuxForwardBindOptions: s.cfg.ForcedMuxForwardBindOptions,
		DisallowForwardAgent: s.cfg.DisallowForwardAgent, DisallowForwardX11: s.cfg.DisallowForwardX11,
		DisallowNativeMux: s.cfg.DisallowNativeMux,
		EffPersist:        effPersist, Env: s.cfg.Env,
	})
	if serveRes.ForwardAgent.DiagnosticMsg != "" {
		sessplan.EmitDiagnostic(ctx, s.cfg.DiagnosticSink, 1, "session", nodeID, serveRes.ForwardAgent.DiagnosticMsg)
	}
	if serveRes.ForwardX11.DiagnosticMsg != "" {
		sessplan.EmitDiagnostic(ctx, s.cfg.DiagnosticSink, 1, "session", nodeID, serveRes.ForwardX11.DiagnosticMsg)
	}
	if err != nil {
		return zero, err
	}
	baseRisk := security.RiskModerate.Join(req.Risk.OrElse(security.RiskSafe))
	extra := buildMuxStartExtraParams(&baseRisk, serveRes.ForwardAgent, serveRes.ForwardX11)
	gateReq, err := sessplan.BuildMuxGateReq[security.CapTunnel](req.Plan, targetHop, nodeID, "mux_master_start", sockPath, effMaster, baseRisk, extra, req.Approver, req.OperationStream)
	if err != nil {
		return zero, err
	}
	var info ControlMasterInfo
	if _, _, gateErr := runAuthorized[security.CapTunnel](ctx, s, req.Plan.PlanDigest(), nodeID, "mux_master_start", gateReq, req.OperationStream, false,
		func(authCtx context.Context, binding security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			return nil, s.execStartControlMaster(authCtx, req.Plan, nodeID, binding, sockPath, effMaster, effPersist, serveRes.Options, &info)
		}); gateErr != nil {
		if h, ok := info.Handle().Get(); ok && h.IsValid() {
			_ = pool.ReleaseHandle[plan.KindMux](s.cfg.Pool, h)
		}
		return zero, gateErr
	}
	return info, nil
}

func buildMuxStartExtraParams(
	baseRisk *security.RiskLevel,
	faRes sessplan.ForwardAgentResolution,
	fx11Res sessplan.ForwardX11Resolution,
) map[string]string {
	if !faRes.Enabled && !fx11Res.Enabled {
		return nil
	}
	extra := make(map[string]string, 4)
	if faRes.ElevateDangerous {
		*baseRisk = baseRisk.Join(security.RiskDangerous)
	}
	if faRes.Enabled {
		extra["forward_agent"] = "enabled"
		sessplan.AppendForwardAgentParams(extra, faRes.AgentSpec)
	}
	if fx11Res.ElevateDangerous {
		*baseRisk = baseRisk.Join(security.RiskDangerous)
	}
	sessplan.AppendForwardX11Params(extra, fx11Res)
	if len(extra) == 0 {
		return nil
	}
	return extra
}

func (s *Service) execStartControlMaster(
	authCtx context.Context,
	connPlan plan.SealedConnectionPlan,
	nodeID string,
	binding security.OperationBinding,
	sockPath pathalg.LocalSourcePath,
	effMaster option.ControlMasterMode,
	effPersist option.ControlPersistSpec,
	serveOpts ports.MuxServeOptions,
	outInfo *ControlMasterInfo,
) error {
	if reused, rInfo, rErr := s.tryReuseControlMaster(authCtx, nodeID, sockPath, effMaster, effPersist); rErr != nil || reused {
		*outInfo = rInfo
		return rErr
	}
	if effMaster == option.ControlMasterAsk || effMaster == option.ControlMasterAutoAsk {
		if err := sessplan.ConfirmMuxMaster(authCtx, s.cfg.Interaction, nodeID, domi18n.NewMessage(domi18n.KeyInteractMuxStartBody)); err != nil {
			return err
		}
	}
	return s.cfg.Pool.WithLease(authCtx, connPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		var master *sessrt.ManagedMuxMaster
		h, err := pool.RegisterLeaseHandleWith[plan.KindMux](s.cfg.Pool, lease, binding, func(revokeCtx context.Context, conn ports.TransportConn) (*managedMuxAdapter, error) {
			m, mErr := sessrt.StartManagedMuxMaster(leaseCtx, revokeCtx, conn, s.cfg.MuxSocket, s.cfg.Forwarder, s.cfg.Clock, sockPath, effMaster, effPersist, serveOpts)
			if mErr != nil {
				return nil, mErr
			}
			master = m
			return &managedMuxAdapter{inner: m}, nil
		})
		if err != nil {
			return err
		}
		var doneCh <-chan struct{}
		var waitErr func() error
		if master != nil {
			master.BindAutoRelease(func() { _ = pool.ReleaseHandle[plan.KindMux](s.cfg.Pool, h) })
			doneCh, waitErr = master.Done(), master.WaitErr
		}
		*outInfo = sessapi.NewManagedControlMasterInfo(h, sockPath, effMaster, effPersist, doneCh, waitErr)
		return nil
	})
}

func (s *Service) tryReuseControlMaster(
	ctx context.Context,
	nodeID string,
	sockPath pathalg.LocalSourcePath,
	effMaster option.ControlMasterMode,
	effPersist option.ControlPersistSpec,
) (bool, ControlMasterInfo, error) {
	zero := algebraic.Zero[ControlMasterInfo]()
	if effMaster != option.ControlMasterAuto && effMaster != option.ControlMasterAutoAsk {
		return false, zero, nil
	}
	resp, err := s.cfg.MuxSocket.Probe(ctx, sockPath)
	if errors.Is(err, ports.ErrMuxUnavailable) || errors.Is(err, ports.ErrNotFound) || (err == nil && (!resp.IsValid() || !resp.Alive() || resp.MasterPID() == 0)) {
		return false, zero, nil
	}
	if err != nil {
		return false, zero, err
	}
	if effMaster == option.ControlMasterAutoAsk {
		if err := sessplan.ConfirmMuxMaster(ctx, s.cfg.Interaction, nodeID, domi18n.NewMessage(domi18n.KeyInteractMuxReuseBody)); err != nil {
			return false, zero, err
		}
	}
	closedCh := make(chan struct{})
	close(closedCh)
	return true, sessapi.NewReusedControlMasterInfo(sockPath, resp.MasterPID(), effMaster, effPersist, closedCh), nil
}

func (s *Service) InspectControlMaster(ctx context.Context, handle plan.ManagedHandle[plan.KindMux]) (ControlMasterStatus, error) {
	return inspectManagedHandle[plan.KindMux, ControlMasterStatus](ctx, s, handle)
}
func (s *Service) TouchControlMaster(ctx context.Context, handle plan.ManagedHandle[plan.KindMux]) error {
	return s.TouchControlMasterActivity(ctx, handle, 0)
}
func (s *Service) TouchControlMasterActivity(ctx context.Context, handle plan.ManagedHandle[plan.KindMux], delta int) error {
	if err := s.validateActiveHandleOp(ctx, handle.IsValid()); err != nil {
		return err
	}
	return pool.WithManagedHandle[plan.KindMux, muxResource](ctx, s.cfg.Pool, handle, func(hCtx context.Context, mm muxResource) error { mm.touchDelta(hCtx, delta); return nil })
}
func (s *Service) StopControlMaster(ctx context.Context, handle plan.ManagedHandle[plan.KindMux]) error {
	return releaseManagedHandle[plan.KindMux](ctx, s, handle)
}

func isAutoReusableMuxMode(eff option.ControlMasterMode) bool {
	return eff == option.ControlMasterNo || eff == option.ControlMasterAuto
}

func (s *Service) hasActiveReusableHopMux(ctx context.Context, hop plan.HopSpec) (bool, error) {
	if s == nil || !s.valid || s.cfg.MuxSocket == nil || !hop.IsValid() {
		return false, nil
	}
	cp := hop.Transport().ControlPolicy()
	if !cp.IsEnabled() || !isAutoReusableMuxMode(cp.EffectiveMaster()) {
		return false, nil
	}
	sockPath, err := sessplan.ExpandControlPath(hop, cp.Path(), s.cfg.Env)
	if err != nil {
		return false, err
	}
	resp, err := s.cfg.MuxSocket.Probe(ctx, sockPath)
	if errors.Is(err, ports.ErrNotFound) || errors.Is(err, ports.ErrMuxUnavailable) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return resp.IsValid() && resp.Alive(), nil
}

// HopStoresNeedingVaultUnlock 返回需要真实拨号的跳点所引用的凭据库名。
// leafMuxBypassesChain=true 对应 Session（叶跳活跃复用直连主控可跳过整条跳板链）；
// false 对应 pool.WithLease（逐跳拨号，任一未命中活跃主控的中间跳仍须解锁其凭据库）。
func (s *Service) HopStoresNeedingVaultUnlock(ctx context.Context, connPlan plan.SealedConnectionPlan, leafMuxBypassesChain bool) ([]string, error) {
	if !connPlan.IsValid() || connPlan.Len() == 0 {
		return nil, nil
	}
	hops := connPlan.Hops().Slice()
	if leafMuxBypassesChain {
		active, err := s.hasActiveReusableHopMux(ctx, hops[len(hops)-1])
		if err != nil || active {
			return nil, err
		}
		return connPlan.ReferencedSecretStores(), nil
	}
	var stores []string
	for _, hop := range hops {
		active, err := s.hasActiveReusableHopMux(ctx, hop)
		if err != nil {
			return nil, err
		}
		if active {
			continue
		}
		stores = append(stores, inventory.CollectAuthSecretStores(hop.Auth())...)
	}
	return stores, nil
}
