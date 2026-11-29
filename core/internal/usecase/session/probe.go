package session

import (
	"context"
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// ProbeShellRequest 描述远端 2 阶段默认 Shell 方言与解释器探测用例的强类型输入（P3-T2）。
type ProbeShellRequest struct {
	Plan            plan.SealedConnectionPlan
	NodeID          string
	Timeout         algebraic.Option[algebraic.Duration]
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

func (s *Service) probePrivilegeOuterDialect(ctx context.Context, lease *pool.Lease) (execution.LaunchDialect, error) {
	raw, err := s.cfg.ShellProbe.ProbeShell(ctx, lease)
	if err != nil {
		return execution.DialectUnknown, err
	}
	norm, err := sessplan.NormalizeShellProbeResult(raw)
	if err != nil {
		return execution.DialectUnknown, err
	}
	if err := sessplan.ValidatePrivilegeOuterDialect(norm.Dialect()); err != nil {
		return norm.Dialect(), err
	}
	return norm.Dialect(), nil
}

func (s *Service) probeAutoPrivilegeOnLease(ctx context.Context, lease *pool.Lease, hintDialect execution.LaunchDialect) (ports.PrivilegeMethod, execution.LaunchDialect, error) {
	dialect := hintDialect
	if dialect == execution.DialectUnknown && s.cfg.ShellProbe != nil {
		probed, err := s.probePrivilegeOuterDialect(ctx, lease)
		if err != nil {
			return ports.PrivilegeMethodInvalid, execution.DialectUnknown, err
		}
		dialect = probed
	}
	probePlan, err := sessplan.BuildPrivilegeAutoProbePlan(dialect)
	if err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	sess, err := lease.OpenSession(ctx)
	if err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	defer func() { _ = sess.Close() }()
	outBuf := sessplan.NewBoundedBuffer(sessplan.MaxAutoPrivilegeProbeBytes)
	if err := sess.Start(ctx, probePlan, ports.ExecStreams{Stdout: outBuf, Stderr: io.Discard}); err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	if _, err := sess.Wait(ctx); err != nil {
		return ports.PrivilegeMethodInvalid, dialect, err
	}
	method, err := sessplan.ParsePrivilegeAutoProbeOutput(outBuf.String())
	return method, dialect, err
}

// ProbePrivilegeMethod 经 CapInspect 鉴权探测远端可用提权工具并解析为具体三态 ports.PrivilegeMethod（sudo > doas > su），
// 探测不到受支持工具或远端为非 Unix 方言时严格失败关闭。
func (s *Service) ProbePrivilegeMethod(ctx context.Context, req ProbeShellRequest) (ports.PrivilegeMethod, error) {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateProbeCall(ctx, req, false); err != nil {
		return ports.PrivilegeMethodInvalid, err
	}
	targetHop, nodeID, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return ports.PrivilegeMethodInvalid, err
	}
	gateReq, err := sessplan.BuildGateReq[security.CapInspect](sessplan.GateReqInput{
		Plan: req.Plan, TargetHop: targetHop, NodeID: nodeID, Action: "probe_privilege_method",
		Summary: fmt.Sprintf("probe remote privilege method on %s", nodeID),
		Risk:    req.Risk.OrElse(security.RiskSafe), Params: map[string]string{"user": targetHop.Username().String()},
		Approval: req.Approval, Stream: req.OperationStream,
	})
	if err != nil {
		return ports.PrivilegeMethodInvalid, err
	}
	var method ports.PrivilegeMethod
	if _, _, gateErr := runAuthorized[security.CapInspect](ctx, s, req.Plan.PlanDigest(), nodeID, "probe_privilege_method", gateReq, req.OperationStream, false,
		func(authCtx context.Context, _ security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			runCtx, cancel := sessplan.ApplyOptionalTimeout(authCtx, req.Timeout)
			defer cancel()
			return nil, s.cfg.Pool.WithLease(runCtx, req.Plan, func(leaseCtx context.Context, lease *pool.Lease) error {
				var pErr error
				method, _, pErr = s.probeAutoPrivilegeOnLease(leaseCtx, lease, execution.DialectUnknown)
				return pErr
			})
		}); gateErr != nil {
		return ports.PrivilegeMethodInvalid, gateErr
	}
	return method, nil
}

// ProbeShell 通过冻结的 ports.ShellProbePort 执行规范化 2 阶段远端 Shell 探测（完整支持 posix/fish/csh/tcsh/powershell/cmd）：
// 严格经 gate.WithAuthorized[security.CapInspect] 包裹 pool.WithLease，并对探测快照实施二次失败关闭校验（零盲猜回退），
// 且绝不隐式激活持久化 OpenSSH 转发/TUN/remote_command。
func (s *Service) ProbeShell(ctx context.Context, req ProbeShellRequest) (ports.ShellProbeResult, error) {
	defer sessplan.CloseStream(req.OperationStream)
	zr := sessplan.ZeroVal[ports.ShellProbeResult]()
	if err := s.validateProbeCall(ctx, req, true); err != nil {
		return zr, err
	}
	targetHop, nodeID, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return zr, err
	}
	gateReq, err := sessplan.BuildGateReq[security.CapInspect](sessplan.GateReqInput{
		Plan: req.Plan, TargetHop: targetHop, NodeID: nodeID, Action: "probe_shell", Summary: fmt.Sprintf("probe remote shell on %s", nodeID),
		Risk: req.Risk.OrElse(security.RiskSafe), Params: map[string]string{"user": targetHop.Username().String()}, Approval: req.Approval, Stream: req.OperationStream,
	})
	if err != nil {
		return zr, err
	}
	var result ports.ShellProbeResult
	if _, _, gateErr := runAuthorized[security.CapInspect](ctx, s, req.Plan.PlanDigest(), nodeID, "probe_shell", gateReq, req.OperationStream, false,
		func(authCtx context.Context, _ security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			runCtx, cancel := sessplan.ApplyOptionalTimeout(authCtx, req.Timeout)
			defer cancel()
			return nil, s.cfg.Pool.WithLease(runCtx, req.Plan, func(leaseCtx context.Context, lease *pool.Lease) error {
				raw, pErr := s.cfg.ShellProbe.ProbeShell(leaseCtx, lease)
				if pErr == nil {
					result, pErr = sessplan.NormalizeShellProbeResult(raw)
				}
				return pErr
			})
		}); gateErr != nil {
		return zr, gateErr
	}
	return result, nil
}

func (s *Service) validateProbeCall(ctx context.Context, req ProbeShellRequest, requireShellProbe bool) error {
	switch err := s.validateBaseCall(ctx, req.Plan, RequestTTYUnset, req.Risk); {
	case err != nil:
		return err
	case requireShellProbe && s.cfg.ShellProbe == nil:
		return domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "ShellProbePort"))
	case req.Timeout.IsSome() && !req.Timeout.OrElse(sessplan.ZeroVal[algebraic.Duration]()).IsPositive():
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "Timeout"))
	}
	return nil
}
