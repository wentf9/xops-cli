package session

import (
	"context"
	"errors"
	"io"
	"net"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

// MuxRequest 描述面向 ControlMaster 套接字执行探测（ProbeMux）、只读观测（QueryMuxConnInfo/QueryMuxChannels）、
// stdio 透传（WithMuxProxy/RunMuxProxy）或共享连接复用（WithMuxConn）的通用强类型输入。
type MuxRequest struct {
	Plan            plan.SealedConnectionPlan
	NodeID          string
	SocketPath      algebraic.Option[pathalg.LocalSourcePath]
	ForwardAgent    algebraic.Option[inventory.AgentSpec] // 可选：WithMuxConn 复用兼容性核验所请求的 Agent 转发目标
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// MuxControlRequest 描述向 ControlMaster 发送 `-O` 控制动作（check/forward/cancel/exit/stop/conninfo/channels）的强类型输入。
// 渐进兼容：单条转发可经 Forward 传入，批量多条转发经 Forwards 传入（二者互斥，不可同时非空）。
type MuxControlRequest struct {
	Target               MuxRequest
	Action               ports.MuxControlAction
	Forward              algebraic.Option[ports.ForwardSpec]
	Forwards             []ports.ForwardSpec
	ExitOnForwardFailure bool
}

// ProbeMux 经 CapInspect 门控探测指定 ControlMaster 套接字存活状态与主进程 PID。
func (s *Service) ProbeMux(ctx context.Context, req MuxRequest) (ports.MuxControlResponse, error) {
	defer sessplan.CloseStream(req.OperationStream)
	return runMuxControl[security.CapInspect](ctx, s, req, "mux_probe", security.RiskSafe, nil, func(authCtx context.Context, sockPath pathalg.LocalSourcePath) (ports.MuxControlResponse, error) {
		return s.cfg.MuxSocket.Probe(authCtx, sockPath)
	})
}

// QueryMuxConnInfo 经 CapInspect（RiskSafe）门控查询活跃 ControlMaster 的只读连接元信息快照（-O conninfo / xops mux info），
// 对不支持扩展协议的旧版或原生 OpenSSH Master 原样透传 ports.ErrUnsupported（ADR-019 D2）。
func (s *Service) QueryMuxConnInfo(ctx context.Context, req MuxRequest) (ports.MuxConnInfo, error) {
	defer sessplan.CloseStream(req.OperationStream)
	var out ports.MuxConnInfo
	extra := map[string]string{"action": ports.MuxActionConnInfo.String()}
	err := runMuxAuthorized[security.CapInspect](ctx, s, req, "mux_conninfo", security.RiskSafe, extra, func(authCtx context.Context, _ plan.HopSpec, _ string, sockPath pathalg.LocalSourcePath, _ option.ControlMasterMode) error {
		info, qErr := ports.QueryMuxConnInfo(authCtx, s.cfg.MuxSocket, sockPath)
		if qErr != nil {
			return qErr
		}
		out = info
		return nil
	})
	if err != nil {
		return sessplan.ZeroVal[ports.MuxConnInfo](), err
	}
	return out, nil
}

// QueryMuxChannels 经 CapInspect（RiskSafe）门控查询活跃 ControlMaster 的活跃会话与转发快照（-O channels / xops mux channels），
// 对不支持扩展协议的旧版或原生 OpenSSH Master 原样透传 ports.ErrUnsupported（ADR-019 D2）。
func (s *Service) QueryMuxChannels(ctx context.Context, req MuxRequest) (ports.ActiveChannelSnapshot, error) {
	defer sessplan.CloseStream(req.OperationStream)
	var out ports.ActiveChannelSnapshot
	extra := map[string]string{"action": ports.MuxActionChannels.String()}
	err := runMuxAuthorized[security.CapInspect](ctx, s, req, "mux_channels", security.RiskSafe, extra, func(authCtx context.Context, _ plan.HopSpec, _ string, sockPath pathalg.LocalSourcePath, _ option.ControlMasterMode) error {
		snap, qErr := ports.QueryMuxChannels(authCtx, s.cfg.MuxSocket, sockPath)
		if qErr != nil {
			return qErr
		}
		out = snap
		return nil
	})
	if err != nil {
		return sessplan.ZeroVal[ports.ActiveChannelSnapshot](), err
	}
	return out, nil
}

// ControlMux 向活跃 ControlMaster 发送 -O 控制命令（check/conninfo/channels/forward/cancel/exit/stop）：
//   - check/conninfo/channels 走 CapInspect（RiskSafe），conninfo/channels 经 MuxInspectPort 透传 ErrUnsupported；
//   - 单条或批量 forward/cancel 将全部规格按确定性顺序纳入单份 CapTunnel 聚合审批信封，
//     批量模式对每条提交及 ExitOnForwardFailure 触发的 LIFO 回滚独立经 auth.WithSubAudit 记录逐条审计（ADR-019 D2）。
func (s *Service) ControlMux(ctx context.Context, req MuxControlRequest) (ports.MuxControlResponse, error) {
	defer sessplan.CloseStream(req.Target.OperationStream)
	if err := s.validateServiceAndCtx(ctx); err != nil {
		return sessplan.ZeroVal[ports.MuxControlResponse](), err
	}
	switch req.Action {
	case ports.MuxActionProxy:
		return sessplan.ZeroVal[ports.MuxControlResponse](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "MuxActionProxy"))
	case ports.MuxActionConnInfo:
		return s.controlMuxConnInfo(ctx, req)
	case ports.MuxActionChannels:
		return s.controlMuxChannels(ctx, req)
	case ports.MuxActionForward, ports.MuxActionCancel:
		return s.controlMuxForwards(ctx, req)
	default:
		return s.controlMuxSimple(ctx, req)
	}
}

func (s *Service) controlMuxConnInfo(ctx context.Context, req MuxControlRequest) (ports.MuxControlResponse, error) {
	if _, err := sessplan.NormalizeMuxForwards(req.Action, req.Forward, req.Forwards); err != nil {
		return sessplan.ZeroVal[ports.MuxControlResponse](), err
	}
	extra := map[string]string{"action": req.Action.String()}
	return runMuxControl[security.CapInspect](ctx, s, req.Target, "mux_conninfo", security.RiskSafe, extra, func(authCtx context.Context, sockPath pathalg.LocalSourcePath) (ports.MuxControlResponse, error) {
		info, err := ports.QueryMuxConnInfo(authCtx, s.cfg.MuxSocket, sockPath)
		if err != nil {
			return sessplan.ZeroVal[ports.MuxControlResponse](), err
		}
		return ports.NewMuxControlResponse(true, info.MasterPID(), sessplan.FormatMuxConnInfoDetail(info))
	})
}

func (s *Service) controlMuxChannels(ctx context.Context, req MuxControlRequest) (ports.MuxControlResponse, error) {
	if _, err := sessplan.NormalizeMuxForwards(req.Action, req.Forward, req.Forwards); err != nil {
		return sessplan.ZeroVal[ports.MuxControlResponse](), err
	}
	extra := map[string]string{"action": req.Action.String()}
	return runMuxControl[security.CapInspect](ctx, s, req.Target, "mux_channels", security.RiskSafe, extra, func(authCtx context.Context, sockPath pathalg.LocalSourcePath) (ports.MuxControlResponse, error) {
		snap, err := ports.QueryMuxChannels(authCtx, s.cfg.MuxSocket, sockPath)
		if err != nil {
			return sessplan.ZeroVal[ports.MuxControlResponse](), err
		}
		return ports.NewMuxControlResponse(true, 0, sessplan.FormatMuxChannelsDetail(snap))
	})
}

func (s *Service) controlMuxSimple(ctx context.Context, req MuxControlRequest) (ports.MuxControlResponse, error) {
	if _, err := sessplan.NormalizeMuxForwards(req.Action, req.Forward, req.Forwards); err != nil {
		return sessplan.ZeroVal[ports.MuxControlResponse](), err
	}
	extra := map[string]string{"action": req.Action.String()}
	call := func(authCtx context.Context, sockPath pathalg.LocalSourcePath) (ports.MuxControlResponse, error) {
		muxReq, err := ports.NewMuxControlRequest(req.Action, sockPath, algebraic.None[ports.ForwardSpec]())
		if err != nil {
			return sessplan.ZeroVal[ports.MuxControlResponse](), domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
		return s.cfg.MuxSocket.Control(authCtx, muxReq)
	}
	if req.Action == ports.MuxActionCheck {
		return runMuxControl[security.CapInspect](ctx, s, req.Target, "mux_check", security.RiskSafe, extra, call)
	}
	return runMuxControl[security.CapTunnel](ctx, s, req.Target, "mux_"+req.Action.String(), security.RiskModerate, extra, call)
}

func (s *Service) controlMuxForwards(ctx context.Context, req MuxControlRequest) (ports.MuxControlResponse, error) {
	specs, err := sessplan.NormalizeMuxForwards(req.Action, req.Forward, req.Forwards)
	if err != nil {
		return sessplan.ZeroVal[ports.MuxControlResponse](), err
	}
	extra, defaultRisk := sessplan.BuildBatchMuxForwardGateParams(req.Action, specs, req.ExitOnForwardFailure)
	if len(specs) == 1 {
		spec := specs[0]
		return runMuxControl[security.CapTunnel](ctx, s, req.Target, "mux_"+req.Action.String(), defaultRisk, extra, func(authCtx context.Context, sockPath pathalg.LocalSourcePath) (ports.MuxControlResponse, error) {
			muxReq, rErr := ports.NewMuxControlRequest(req.Action, sockPath, algebraic.Some(spec))
			if rErr != nil {
				return sessplan.ZeroVal[ports.MuxControlResponse](), domi18n.WrapSentinel(ErrInvalidRequest, rErr)
			}
			return s.cfg.MuxSocket.Control(authCtx, muxReq)
		})
	}
	return s.runBatchMuxForwards(ctx, req, specs, extra, defaultRisk)
}

func (s *Service) runBatchMuxForwards(
	ctx context.Context,
	req MuxControlRequest,
	specs []ports.ForwardSpec,
	extra map[string]string,
	defaultRisk security.RiskLevel,
) (ports.MuxControlResponse, error) {
	targetHop, nodeID, sockPath, effMaster, err := s.prepareMuxOp(ctx, req.Target)
	if err != nil {
		return sessplan.ZeroVal[ports.MuxControlResponse](), err
	}
	actionName := "mux_" + req.Action.String()
	effRisk := defaultRisk.Join(req.Target.Risk.OrElse(security.RiskSafe))
	gateReq, err := sessplan.BuildMuxGateReq[security.CapTunnel](req.Target.Plan, targetHop, nodeID, actionName, sockPath, effMaster, effRisk, extra, req.Target.Approval, req.Target.OperationStream)
	if err != nil {
		return sessplan.ZeroVal[ports.MuxControlResponse](), err
	}
	var lastResp ports.MuxControlResponse
	var entered bool
	var emitter *sessplan.OperationEmitter
	startedAt := s.cfg.Clock.Now().UTC().Round(0)
	panicked := true
	var gateErr error
	defer func() {
		if entered {
			errToEmit := gateErr
			if panicked {
				errToEmit = gate.ErrOperationPanicked
			}
			emitter.EmitCompleted(ctx, startedAt, nil, errToEmit)
		}
	}()
	gateErr = gate.WithAuthorized[security.CapTunnel](ctx, s.cfg.Gate, gateReq, func(authCtx context.Context, auth gate.Authorized[security.CapTunnel]) error {
		entered, startedAt = true, s.cfg.Clock.Now().UTC().Round(0)
		emitter = sessplan.NewOperationEmitterFor(req.Target.OperationStream, s.cfg.Clock, auth.TraceID(), auth.OperationID(), nodeID, auth.Capability())
		emitter.EmitStarted(authCtx, actionName, req.Target.Plan.PlanDigest(), gateReq.ScopeSummary())
		var bErr error
		lastResp, bErr = executeBatchMuxItems(authCtx, s.cfg.MuxSocket, auth, req.Target.Plan, targetHop, nodeID, sockPath, req.Action, specs, req.ExitOnForwardFailure)
		return bErr
	})
	panicked = false
	if gateErr != nil {
		return lastResp, gateErr
	}
	if !lastResp.IsValid() {
		return sessplan.ZeroVal[ports.MuxControlResponse](), ErrMuxMasterUnavailable
	}
	return lastResp, nil
}

func executeBatchMuxItems(
	authCtx context.Context,
	muxPort ports.MuxSocketPort,
	auth gate.Authorized[security.CapTunnel],
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	nodeID string,
	sockPath pathalg.LocalSourcePath,
	action ports.MuxControlAction,
	specs []ports.ForwardSpec,
	exitOnFailure bool,
) (ports.MuxControlResponse, error) {
	committed := make([]ports.ForwardSpec, 0, len(specs))
	var lastResp ports.MuxControlResponse
	var partialErrs []error
	for i, sp := range specs {
		resp, itemErr := runAuditedMuxItem(authCtx, muxPort, auth, connPlan, targetHop, nodeID, sockPath, action, "mux_"+action.String()+"_item", i, sp)
		if itemErr == nil {
			committed = append(committed, sp)
			lastResp = resp
			continue
		}
		if action == ports.MuxActionForward && exitOnFailure {
			rbErr := rollbackBatchMuxForwards(authCtx, muxPort, auth, connPlan, targetHop, nodeID, sockPath, committed)
			return sessplan.ZeroVal[ports.MuxControlResponse](), errors.Join(itemErr, rbErr)
		}
		if gate.IsGateError(itemErr) || authCtx.Err() != nil {
			return lastResp, itemErr
		}
		partialErrs = append(partialErrs, itemErr)
	}
	return lastResp, errors.Join(partialErrs...)
}

func rollbackBatchMuxForwards(
	authCtx context.Context,
	muxPort ports.MuxSocketPort,
	auth gate.Authorized[security.CapTunnel],
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	nodeID string,
	sockPath pathalg.LocalSourcePath,
	committed []ports.ForwardSpec,
) error {
	cleanCtx := context.WithoutCancel(authCtx)
	var errs []error
	for i := len(committed) - 1; i >= 0; i-- {
		_, rbErr := runAuditedMuxItem(cleanCtx, muxPort, auth, connPlan, targetHop, nodeID, sockPath, ports.MuxActionCancel, "mux_forward_rollback_item", i, committed[i])
		if rbErr != nil {
			errs = append(errs, rbErr)
		}
	}
	return errors.Join(errs...)
}

func runAuditedMuxItem(
	ctx context.Context,
	muxPort ports.MuxSocketPort,
	auth gate.Authorized[security.CapTunnel],
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	nodeID string,
	sockPath pathalg.LocalSourcePath,
	wireAction ports.MuxControlAction,
	auditAction string,
	idx int,
	spec ports.ForwardSpec,
) (ports.MuxControlResponse, error) {
	binding, err := sessplan.BuildBatchMuxItemBinding(connPlan, targetHop, nodeID, sockPath, wireAction, auditAction, idx, spec)
	if err != nil {
		return sessplan.ZeroVal[ports.MuxControlResponse](), err
	}
	var resp ports.MuxControlResponse
	subErr := auth.WithSubAudit(ctx, binding, auditAction, func(subCtx context.Context) error {
		muxReq, mErr := ports.NewMuxControlRequest(wireAction, sockPath, algebraic.Some(spec))
		if mErr != nil {
			return domi18n.WrapSentinel(ErrInvalidRequest, mErr)
		}
		r, cErr := muxPort.Control(subCtx, muxReq)
		if cErr != nil || !r.IsValid() {
			return sessplan.FirstNonNilErr(cErr, ErrMuxMasterUnavailable)
		}
		resp = r
		return nil
	})
	return resp, subErr
}

//xops:syncclosure
func runMuxAuthorized[C security.Capability](ctx context.Context, s *Service, req MuxRequest, action string, defaultRisk security.RiskLevel, extra map[string]string, run func(authCtx context.Context, targetHop plan.HopSpec, nodeID string, sockPath pathalg.LocalSourcePath, effMaster option.ControlMasterMode) error) error {
	targetHop, nodeID, sockPath, effMaster, err := s.prepareMuxOp(ctx, req)
	if err != nil {
		return err
	}
	effRisk := defaultRisk.Join(req.Risk.OrElse(security.RiskSafe))
	gateReq, err := sessplan.BuildMuxGateReq[C](req.Plan, targetHop, nodeID, action, sockPath, effMaster, effRisk, extra, req.Approval, req.OperationStream)
	if err != nil {
		return err
	}
	_, _, gateErr := runAuthorized[C](ctx, s, req.Plan.PlanDigest(), nodeID, action, gateReq, req.OperationStream, false,
		func(authCtx context.Context, _ security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			return nil, run(authCtx, targetHop, nodeID, sockPath, effMaster)
		})
	return gateErr
}

func runMuxControl[C security.Capability](ctx context.Context, s *Service, req MuxRequest, action string, defaultRisk security.RiskLevel, extra map[string]string, call func(authCtx context.Context, sockPath pathalg.LocalSourcePath) (ports.MuxControlResponse, error)) (ports.MuxControlResponse, error) {
	var resp ports.MuxControlResponse
	if err := runMuxAuthorized[C](ctx, s, req, action, defaultRisk, extra, func(authCtx context.Context, _ plan.HopSpec, _ string, sockPath pathalg.LocalSourcePath, _ option.ControlMasterMode) error {
		r, rErr := call(authCtx, sockPath)
		if rErr != nil || !r.IsValid() {
			return sessplan.FirstNonNilErr(rErr, ErrMuxMasterUnavailable)
		}
		resp = r
		return nil
	}); err != nil {
		return sessplan.ZeroVal[ports.MuxControlResponse](), err
	}
	return resp, nil
}

// WithMuxProxy 以同步作用域闭包打开 ControlMaster `-O proxy`（MuxActionProxy）双向透传连接，
// 退出回调时无条件关闭底层 net.Conn，确保零命令式泄漏。
//
//xops:syncclosure
//xops:borrowed
func (s *Service) WithMuxProxy(ctx context.Context, req MuxRequest, fn func(ctx context.Context, conn net.Conn) error) error {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateServiceAndCtx(ctx); err != nil {
		return err
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	return s.openMuxProxyScope(ctx, req, func(authCtx context.Context, conn net.Conn) error { return fn(authCtx, conn) })
}

// RunMuxProxy 打开 `-O proxy` 连接并在 conc.RunScoped 监督下完成可关闭 stdin 与 stdout 的双向中继；
// 在 Nursery 作用域内监听 wCtx 同步中止，确保 stdin 真实读错、远端先达 EOF、背压写阻塞或 ctx 取消
// 均即时关闭 conn 与 stdin 并忠实传播非关闭故障与取消错误（0 死锁、0 goleak，适配真实 *os.File 的 fs.ErrClosed）。
func (s *Service) RunMuxProxy(ctx context.Context, req MuxRequest, stdin io.ReadCloser, stdout io.Writer) error {
	defer sessplan.CloseStream(req.OperationStream)
	return s.openMuxProxyScope(ctx, req, func(pCtx context.Context, conn net.Conn) error {
		return sessrt.RunMuxProxyLoop(pCtx, conn, stdin, stdout)
	})
}

//xops:syncclosure
func (s *Service) openMuxProxyScope(ctx context.Context, req MuxRequest, run func(ctx context.Context, conn net.Conn) error) error {
	return runMuxAuthorized[security.CapTunnel](ctx, s, req, "mux_proxy", security.RiskModerate, nil, func(authCtx context.Context, _ plan.HopSpec, _ string, sockPath pathalg.LocalSourcePath, _ option.ControlMasterMode) error {
		conn, err := s.cfg.MuxSocket.OpenProxy(authCtx, sockPath)
		if err != nil || conn == nil {
			return sessplan.FirstNonNilErr(err, ErrMuxMasterUnavailable)
		}
		defer func() { _ = conn.Close() }()
		return run(authCtx, conn)
	})
}
