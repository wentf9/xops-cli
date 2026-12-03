package session

import (
	"context"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// ServiceConfig 重导出会话执行用例服务 Service 的显式出站依赖配置。
type ServiceConfig = sessapi.ServiceConfig

// ExecutionInheritanceSpec 重导出 6 级启动配置继承链规格（CLI > PlaybookStep > PlaybookSettings > Node > Global > server）。
type ExecutionInheritanceSpec = sessplan.ExecutionInheritanceSpec

// ExecRequest 重导出单次远端命令执行用例的强类型输入。
type ExecRequest = sessapi.ExecRequest

// InteractiveRequest 重导出交互式远端 Shell 会话用例的强类型输入。
type InteractiveRequest = sessapi.InteractiveRequest

// Service 是 XOps v2 全量会话、提权、探测、持久 PTY、隧道转发与多路复用控制面用例服务；
// 零值恒未初始化并严格失败关闭。
//
//xops:opaque
//xops:failclosed
type Service struct {
	cfg   ServiceConfig
	valid bool
}

// NewService 校验必填依赖（Gate、Pool、Clock）与可选 DefaultExecution 并构造会话执行 Service。
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Gate == nil || cfg.Pool == nil || cfg.Pool.IsClosed() || cfg.Clock == nil {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonMissingDep, domi18n.Str("component", "Gate/Pool/Clock"))
	}
	if prof, ok := cfg.DefaultExecution.Get(); ok && !prof.IsValid() {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "DefaultExecution"))
	}
	if fb, ok := cfg.ForcedMuxForwardBindOptions.Get(); ok && !fb.IsValid() {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ForcedMuxForwardBindOptions"))
	}
	return &Service{cfg: cfg, valid: true}, nil
}

// ResolveExecutionProfile 按 6 级继承链（CLI > PlaybookStep > PlaybookSettings > Node > Global > server）
// 求解最终 execution.LaunchProfile；若调用方未显式传入 Global 层，则自动注入 ServiceConfig.DefaultExecution。
func (s *Service) ResolveExecutionProfile(spec ExecutionInheritanceSpec) (execution.LaunchProfile, error) {
	if s == nil || !s.valid {
		return sessplan.ZeroVal[execution.LaunchProfile](), ErrServiceNotInitialized
	}
	if spec.Global.IsNone() {
		spec.Global = s.cfg.DefaultExecution
	}
	return sessplan.ResolveLaunchProfile(spec)
}

// CanSuspendProcessGroup 委托 TerminalPort 执行 POSIX 孤儿进程组安全挂起判定（INV-E1）；
// 未初始化、未配置 TerminalPort 或底层异常时严格失败关闭返回 (security.VerdictDeny, error)。
func (s *Service) CanSuspendProcessGroup() (security.Verdict, error) {
	if s == nil || !s.valid {
		return security.VerdictDeny, ErrServiceNotInitialized
	}
	if s.cfg.Terminal == nil {
		return security.VerdictDeny, domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "TerminalPort"))
	}
	v, err := s.cfg.Terminal.CanSuspendProcessGroup()
	if err != nil || !v.IsValid() {
		return security.VerdictDeny, sessplan.FirstNonNilErr(err, ports.ErrInvalidArgument)
	}
	return v.Normalize(), nil
}

// Exec 执行单条远端命令（严格按 gate.WithAuthorized 包裹 pool.WithLease），
// 接入 6 级 execution 启动配置继承链、内存期 CommandTexts 黑名单校验、SendEnv 过滤、
// 按策略决定 PTY/流模式并向可选 OperationStream 发射完整事件序列与确定性 EOF。
func (s *Service) Exec(ctx context.Context, req ExecRequest) (execution.ExecutionOutcome, error) {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateBaseCall(ctx, req.Plan, req.RequestTTY, req.Risk); err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_request", err), err
	}
	effCmd, err := sessplan.ResolveEffectiveCommand(req.Command, req.ExecutionOverride, req.NodeExecution, s.cfg.DefaultExecution)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_command", err), err
	}
	if err := sessplan.ValidateScriptTTY(effCmd, sessplan.TTYMode(req.RequestTTY)); err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_script_tty", err), err
	}
	if err := sessplan.ValidateScriptStdin(effCmd, req.Stdin != nil); err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_script_stdin", err), err
	}
	return s.executeSession(ctx, sessionRunSpec{
		plan: req.Plan, command: algebraic.Some(effCmd), action: "exec", nodeID: req.NodeID, term: req.Term,
		stdin: req.Stdin, stdout: req.Stdout, stderr: req.Stderr, requestTTY: req.RequestTTY,
		forwardAgent: req.ForwardAgent, identityAgent: req.IdentityAgent, explicitForwardAgent: req.ExplicitForwardAgent,
		risk: req.Risk, approval: req.Approval, operationStream: req.OperationStream, summary: effCmd.RedactedSummary(),
	})
}

// Interactive 启动远端交互式 Shell 会话（严格按 gate.WithAuthorized 包裹 pool.WithLease），
// 按 RequestTTY 策略经 TerminalPort.WithRawTerminal + TerminalHandle.Relay 中继交互流与窗口缩放；
// 当携带非 PrivilegePolicyNone 的 PrivilegePolicy 时，经 PrivilegedStreamPort + sessrt.RelayPreparedStream 提权交接（RiskDangerous）。
func (s *Service) Interactive(ctx context.Context, req InteractiveRequest) (execution.ExecutionOutcome, error) {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateBaseCall(ctx, req.Plan, req.RequestTTY, req.Risk); err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_request", err), err
	}
	spec := sessionRunSpec{
		plan: req.Plan, command: algebraic.None[execution.CommandPlan](), action: "shell", nodeID: req.NodeID, term: req.Term,
		stdin: req.Stdin, stdout: req.Stdout, stderr: req.Stderr, requestTTY: req.RequestTTY,
		escapeChar: req.EscapeChar, escapeHelpText: req.EscapeHelpText,
		forwardAgent: req.ForwardAgent, identityAgent: req.IdentityAgent, explicitForwardAgent: req.ExplicitForwardAgent,
		privilegePolicy: req.PrivilegePolicy, privilegeTargetUser: req.PrivilegeTargetUser,
		privilegePasswordRef: req.PasswordRef, promptPassword: req.PromptPassword, privilegeTimeout: req.PrivilegeTimeout,
		risk: req.Risk, approval: req.Approval, operationStream: req.OperationStream, summary: "interactive shell",
	}
	if resolved, streamPort, pErr := s.resolveInteractivePrivilege(spec); pErr != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_privilege_request", pErr), pErr
	} else if resolved.Active {
		return s.runPrivilegedInteractiveSession(ctx, spec, resolved, streamPort)
	}
	return s.executeSession(ctx, spec)
}

func (s *Service) validateServiceAndCtx(ctx context.Context) error {
	switch {
	case s == nil || !s.valid:
		return ErrServiceNotInitialized
	case ctx == nil:
		return ErrNilContext
	default:
		return ctx.Err()
	}
}

func (s *Service) validateBaseCall(ctx context.Context, connPlan plan.SealedConnectionPlan, ttyMode RequestTTYMode, risk algebraic.Option[security.RiskLevel]) error {
	if err := s.validateServiceAndCtx(ctx); err != nil {
		return err
	}
	switch {
	case !connPlan.IsValid():
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SealedConnectionPlan"))
	case !ttyMode.IsZero() && !ttyMode.IsValid():
		return ErrInvalidRequestTTY
	case risk.IsSome() && !risk.OrElse(security.RiskUnknown).IsValid():
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel"))
	}
	return nil
}

// runAuthorized 统一封装 gate.WithAuthorized[C]、Outcome 上报与可选 OperationStream 生命周期发射；
// 内部直接消费借用证明 auth（不透传至外部回调），并在 defer 中闭合终态事件确保 panic 路径亦发 OperationCompletedEvent。
//
//xops:syncclosure
func runAuthorized[C security.Capability](ctx context.Context, s *Service, planDigest plan.PlanDigest, nodeID, action string, gateReq gate.GateRequest[C], stream *events.OperationStream, isExec bool, run func(authCtx context.Context, binding security.OperationBinding, emitter *sessplan.OperationEmitter) (execution.ExecutionOutcome, error)) (outcome execution.ExecutionOutcome, entered bool, gateErr error) {
	var emitter *sessplan.OperationEmitter
	var startedAt time.Time
	panicked := true
	defer func() {
		if entered {
			out, err := outcome, gateErr
			if panicked {
				out, err = nil, gate.ErrOperationPanicked
			}
			emitter.EmitCompleted(ctx, startedAt, out, err)
		}
	}()
	gateErr = gate.WithAuthorized[C](ctx, s.cfg.Gate, gateReq, func(authCtx context.Context, auth gate.Authorized[C]) error {
		entered, startedAt = true, s.cfg.Clock.Now().UTC().Round(0)
		emitter = sessplan.NewOperationEmitterFor(stream, s.cfg.Clock, auth.TraceID(), auth.OperationID(), nodeID, auth.Capability())
		emitter.EmitStarted(authCtx, action, planDigest, gateReq.ScopeSummary())
		var runErr error
		if outcome, runErr = run(authCtx, auth.Binding(), emitter); outcome != nil && outcome.IsValid() {
			_ = auth.ReportOutcome(outcome)
		}
		return runErr
	})
	panicked = false
	if !entered {
		return nil, false, gateErr
	}
	if isExec && (outcome == nil || !outcome.IsValid()) {
		outcome = sessplan.OutcomeForAbortedRun(ctx, gateErr)
	}
	return outcome, true, gateErr
}

// registerAuthorizedHandle 在 gate.WithAuthorized 包裹 pool.WithLease 内调用 pool.RegisterLeaseHandleWith
// 登记跨请求托管资源；若门控后置审计失败则立即回滚释放句柄，绝不泄漏池钉选。
func registerAuthorizedHandle[C security.Capability, K plan.HandleKind, R pool.ComparableManagedResource](ctx context.Context, s *Service, connPlan plan.SealedConnectionPlan, nodeID, action string, gateReq gate.GateRequest[C], stream *events.OperationStream, build func(leaseCtx, revokeCtx context.Context, conn ports.TransportConn) (R, error)) (plan.ManagedHandle[K], error) {
	var handle plan.ManagedHandle[K]
	_, _, gateErr := runAuthorized[C](ctx, s, connPlan.PlanDigest(), nodeID, action, gateReq, stream, false,
		func(authCtx context.Context, binding security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			return nil, s.cfg.Pool.WithLease(authCtx, connPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
				var rErr error
				handle, rErr = pool.RegisterLeaseHandleWith[K](s.cfg.Pool, lease, binding, func(revokeCtx context.Context, conn ports.TransportConn) (R, error) {
					return build(leaseCtx, revokeCtx, conn)
				})
				return rErr
			})
		})
	if gateErr != nil {
		if handle.IsValid() {
			_ = pool.ReleaseHandle[K](s.cfg.Pool, handle)
		}
		return sessplan.ZeroVal[plan.ManagedHandle[K]](), gateErr
	}
	return handle, nil
}

type snapshotResource[S any] interface {
	pool.ManagedResource
	snapshot(hs pool.HandleStatus) S
}

func inspectManagedHandle[K plan.HandleKind, S any](ctx context.Context, s *Service, handle plan.ManagedHandle[K]) (st S, err error) {
	if err = s.validateActiveHandleOp(ctx, handle.IsValid()); err != nil {
		return st, err
	}
	hs, err := pool.InspectHandle[K](s.cfg.Pool, handle)
	if err != nil {
		return st, err
	}
	return st, pool.WithManagedHandle[K, snapshotResource[S]](ctx, s.cfg.Pool, handle, func(_ context.Context, res snapshotResource[S]) error { st = res.snapshot(hs); return nil })
}

func (s *Service) validateActiveHandleOp(ctx context.Context, handleValid bool) error {
	switch err := s.validateServiceAndCtx(ctx); {
	case err != nil:
		return err
	case s.cfg.Gate.IsHalted():
		return gate.ErrGateHalted
	case !handleValid:
		return pool.ErrInvalidHandle
	default:
		return nil
	}
}

func releaseManagedHandle[K plan.HandleKind](ctx context.Context, s *Service, handle plan.ManagedHandle[K]) error {
	if err := s.validateServiceAndCtx(ctx); err != nil {
		return err
	}
	if !handle.IsValid() {
		return pool.ErrInvalidHandle
	}
	return pool.ReleaseHandle[K](s.cfg.Pool, handle)
}
