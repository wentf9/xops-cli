package session

import (
	"context"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sesspriv"
	"github.com/wentf9/xops-cli/core/ports"
)

// ProbeShellRequest 重导出远端 2 阶段默认 Shell 方言与解释器探测用例的强类型输入（P3-T2）。
type ProbeShellRequest = sessapi.ProbeShellRequest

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
				method, _, pErr = sesspriv.ProbeAutoPrivilegeOnLease(leaseCtx, s.cfg.ShellProbe, lease, execution.DialectUnknown)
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
