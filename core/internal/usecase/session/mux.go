package session

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

// ControlMasterRequest 描述启动或附着 ControlMaster（-M / ControlPersist）的强类型输入（P3-T2 / ADR-019 v2.2 S3-Q1）。
// 所有多路复用门控严格从 Plan 末跳的 ControlPolicy.EffectiveMaster() / EffectivePersist() 与单实例策略投影求值。
type ControlMasterRequest struct {
	Plan                 plan.SealedConnectionPlan
	NodeID               string
	Policy               algebraic.Option[option.EffectivePolicy]
	ForwardAgent         algebraic.Option[option.ForwardAgentSpec]
	IdentityAgent        algebraic.Option[option.IdentityAgentSpec]
	ExplicitForwardAgent bool
	ForwardBindOptions   algebraic.Option[ports.ForwardBindOptions]
	Risk                 algebraic.Option[security.RiskLevel]
	Approval             algebraic.Option[gate.ApprovalSubmission]
	OperationStream      *events.OperationStream
}

// ControlMasterInfo 封装 ControlMaster 启动或复用已有主进程的不可变结果；零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type ControlMasterInfo struct {
	handle                algebraic.Option[plan.ManagedHandle[plan.KindMux]]
	socketPath            pathalg.LocalSourcePath
	reusedExisting, valid bool
	masterPID             uint32
	effectiveMaster       option.ControlMasterMode
	effectivePersist      option.ControlPersistSpec
	doneCh                <-chan struct{}
	waitErr               func() error
}

// ControlMasterInfo 零值安全只读访问器与响应式停机等待方法（供 entry/muxdaemon 零轮询阻塞等待）。
func (i ControlMasterInfo) IsValid() bool {
	if !i.valid || !i.socketPath.IsValid() || !i.effectiveMaster.IsSet() {
		return false
	}
	if i.reusedExisting {
		return i.handle.IsNone() && i.masterPID > 0
	}
	h, ok := i.handle.Get()
	return ok && h.IsValid()
}
func (i ControlMasterInfo) IsZero() bool { return !i.IsValid() }
func (i ControlMasterInfo) Handle() algebraic.Option[plan.ManagedHandle[plan.KindMux]] {
	return i.handle
}
func (i ControlMasterInfo) SocketPath() pathalg.LocalSourcePath         { return i.socketPath }
func (i ControlMasterInfo) ReusedExisting() bool                        { return i.IsValid() && i.reusedExisting }
func (i ControlMasterInfo) MasterPID() uint32                           { return i.masterPID }
func (i ControlMasterInfo) EffectiveMaster() option.ControlMasterMode   { return i.effectiveMaster }
func (i ControlMasterInfo) EffectivePersist() option.ControlPersistSpec { return i.effectivePersist }

// Done 返回只读完成信号通道：受管主进程退出并完成监听清理后关闭；复用外部主进程时返回已关闭通道；零值/无效返回 nil。
func (i ControlMasterInfo) Done() <-chan struct{} {
	if !i.IsValid() {
		return nil
	}
	return i.doneCh
}

// Wait 阻塞等待 ControlMaster 退出或 ctx 取消：
//   - 零值/无效时严格失败关闭返回 ErrInvalidRequest；ctx == nil 返回 ErrNilContext；
//   - 复用已有外部主进程时直接按 ctx 状态返回 nil / ctx.Err()；
//   - 正常 -O exit / -O stop 与 ControlPersist 空闲到期（ErrMuxPersistExpired）映射为 nil，其余传输故障原样透传（即使句柄已自动回收）。
func (i ControlMasterInfo) Wait(ctx context.Context) error {
	if ctx == nil {
		return domi18n.WrapSentinel(ErrNilContext, ports.ErrNilContext)
	}
	if !i.IsValid() {
		return domi18n.WrapS(ErrInvalidRequest, ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ControlMasterInfo"))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if i.reusedExisting || i.doneCh == nil {
		return nil
	}
	select {
	case <-i.doneCh:
		if i.waitErr != nil {
			return i.waitErr()
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ControlMasterStatus 表示受管 ControlMaster 句柄的不可变只读状态快照；零值恒无效并失败关闭。
//
//xops:opaque
//xops:failclosed
type ControlMasterStatus struct {
	handleStatus     pool.HandleStatus
	socketPath       pathalg.LocalSourcePath
	effectiveMaster  option.ControlMasterMode
	effectivePersist option.ControlPersistSpec
	active, valid    bool
	err              error
}

func (st ControlMasterStatus) IsValid() bool {
	return st.valid && st.handleStatus.IsValid() && st.socketPath.IsValid()
}
func (st ControlMasterStatus) IsZero() bool                              { return !st.IsValid() }
func (st ControlMasterStatus) HandleStatus() pool.HandleStatus           { return st.handleStatus }
func (st ControlMasterStatus) SocketPath() pathalg.LocalSourcePath       { return st.socketPath }
func (st ControlMasterStatus) EffectiveMaster() option.ControlMasterMode { return st.effectiveMaster }
func (st ControlMasterStatus) EffectivePersist() option.ControlPersistSpec {
	return st.effectivePersist
}
func (st ControlMasterStatus) Active() bool { return st.IsValid() && st.active }
func (st ControlMasterStatus) Err() error   { return st.err }

type muxResource interface {
	pool.ManagedResource
	touchDelta(ctx context.Context, delta int)
}

// managedMuxAdapter 将 sessrt.ManagedMuxMaster 适配为连接池托管资源接口（muxResource / snapshotResource）。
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
	return ControlMasterStatus{
		handleStatus: hs, socketPath: a.inner.SocketPath(), effectiveMaster: a.inner.EffectiveMaster(),
		effectivePersist: a.inner.EffectivePersist(), active: hs.Active() && a.inner.IsValid(),
		err: a.inner.ServeErr(), valid: true,
	}
}

// StartControlMaster 启动受管 ControlMaster（-M / ControlPersist）或在 auto/autoask 模式下复用活跃主进程：
// 严格消费 ControlPolicy.EffectiveMaster() 与 EffectivePersist() 失败关闭投影，绝不绕过 Path 禁用校验。
func (s *Service) StartControlMaster(ctx context.Context, req ControlMasterRequest) (ControlMasterInfo, error) {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateMuxBaseCall(ctx, req.Plan, req.Risk); err != nil {
		return ControlMasterInfo{}, err
	}
	targetHop, nodeID, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return ControlMasterInfo{}, err
	}
	cp := targetHop.Transport().ControlPolicy()
	effMaster, effPersist := cp.EffectiveMaster(), cp.EffectivePersist()
	if effMaster == option.ControlMasterNo || effMaster == option.ControlMasterUnset {
		return ControlMasterInfo{}, domi18n.EF(ErrControlMasterDisabled, domi18n.KeyUCSessMuxDisabledInfo, domi18n.Str("mode", effMaster.String()))
	}
	sockPath, err := sessplan.ExpandControlPath(targetHop, cp.Path(), s.cfg.Env)
	if err != nil {
		return ControlMasterInfo{}, err
	}
	serveOpts, faRes, err := sessrt.BuildMuxServeOptions(sessrt.MuxServeOptionsInput{
		Plan: req.Plan, TargetHop: targetHop, NodeID: nodeID, Policy: req.Policy,
		ForwardAgent: req.ForwardAgent, IdentityAgent: req.IdentityAgent, ExplicitForwardAgent: req.ExplicitForwardAgent,
		ForwardBindOptions: req.ForwardBindOptions, ForcedMuxForwardBindOptions: s.cfg.ForcedMuxForwardBindOptions,
		DisallowForwardAgent: s.cfg.DisallowForwardAgent, DisallowNativeMux: s.cfg.DisallowNativeMux,
		EffPersist: effPersist, Env: s.cfg.Env,
	})
	if faRes.DiagnosticMsg != "" {
		sessplan.EmitDiagnostic(ctx, s.cfg.DiagnosticSink, 1, "session", nodeID, faRes.DiagnosticMsg)
	}
	if err != nil {
		return ControlMasterInfo{}, err
	}
	baseRisk := security.RiskModerate.Join(req.Risk.OrElse(security.RiskSafe))
	var extra map[string]string
	if faRes.ElevateDangerous {
		baseRisk = baseRisk.Join(security.RiskDangerous)
		extra = map[string]string{"forward_agent": "enabled"}
	}
	gateReq, err := sessplan.BuildMuxGateReq[security.CapTunnel](req.Plan, targetHop, nodeID, "mux_master_start", sockPath, effMaster, baseRisk, extra, req.Approval, req.OperationStream)
	if err != nil {
		return ControlMasterInfo{}, err
	}
	var info ControlMasterInfo
	if _, _, gateErr := runAuthorized[security.CapTunnel](ctx, s, req.Plan.PlanDigest(), nodeID, "mux_master_start", gateReq, req.OperationStream, false,
		func(authCtx context.Context, binding security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			return nil, s.execStartControlMaster(authCtx, req.Plan, nodeID, binding, sockPath, effMaster, effPersist, serveOpts, &info)
		}); gateErr != nil {
		if h, ok := info.handle.Get(); ok && h.IsValid() {
			_ = pool.ReleaseHandle[plan.KindMux](s.cfg.Pool, h)
		}
		return ControlMasterInfo{}, gateErr
	}
	return info, nil
}

func (s *Service) execStartControlMaster(authCtx context.Context, connPlan plan.SealedConnectionPlan, nodeID string, binding security.OperationBinding, sockPath pathalg.LocalSourcePath, effMaster option.ControlMasterMode, effPersist option.ControlPersistSpec, serveOpts ports.MuxServeOptions, outInfo *ControlMasterInfo) error {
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
		info := ControlMasterInfo{handle: algebraic.Some(h), socketPath: sockPath, effectiveMaster: effMaster, effectivePersist: effPersist, valid: true}
		if master != nil {
			master.BindAutoRelease(func() { _ = pool.ReleaseHandle[plan.KindMux](s.cfg.Pool, h) })
			info.doneCh, info.waitErr = master.Done(), master.WaitErr
		}
		*outInfo = info
		return nil
	})
}

func (s *Service) tryReuseControlMaster(ctx context.Context, nodeID string, sockPath pathalg.LocalSourcePath, effMaster option.ControlMasterMode, effPersist option.ControlPersistSpec) (bool, ControlMasterInfo, error) {
	if effMaster != option.ControlMasterAuto && effMaster != option.ControlMasterAutoAsk {
		return false, ControlMasterInfo{}, nil
	}
	resp, err := s.cfg.MuxSocket.Probe(ctx, sockPath)
	if errors.Is(err, ports.ErrMuxUnavailable) || errors.Is(err, ports.ErrNotFound) || (err == nil && (!resp.IsValid() || !resp.Alive() || resp.MasterPID() == 0)) {
		return false, ControlMasterInfo{}, nil
	}
	if err != nil {
		return false, ControlMasterInfo{}, err
	}
	if effMaster == option.ControlMasterAutoAsk {
		if err := sessplan.ConfirmMuxMaster(ctx, s.cfg.Interaction, nodeID, domi18n.NewMessage(domi18n.KeyInteractMuxReuseBody)); err != nil {
			return false, ControlMasterInfo{}, err
		}
	}
	closedCh := make(chan struct{})
	close(closedCh)
	return true, ControlMasterInfo{socketPath: sockPath, reusedExisting: true, masterPID: resp.MasterPID(), effectiveMaster: effMaster, effectivePersist: effPersist, doneCh: closedCh, valid: true}, nil
}

// InspectControlMaster / TouchControlMaster / StopControlMaster 提供受管 ControlMaster 句柄的状态快照、活跃续期与有序停机。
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
