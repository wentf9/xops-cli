package session

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// LocalShellCommandRequest 重导出显式 CLI/sftpshell 受门控本机零 Shell 命令执行请求。
type LocalShellCommandRequest = sessapi.LocalShellCommandRequest

// ExecLocalCommandInShell 在显式 CLI/sftpshell 边界下受控执行本机零 Shell 命令（!/lexec，ADR-020）：
//   - 强制要求 ExplicitCLI==true 且 s.cfg.Process != nil（MCP 物理置 Process=nil 彻底阻断）；
//   - 复用 sessplan 引号与未加引号 Shell 元字符拦截词法分词，冻结 argv[0] 绝对路径防 PATH TOCTOU；
//   - 强制经 gate.WithAuthorized[security.CapExecute]（恒满足 effRisk >= RiskDangerous + CommandTexts 黑名单校验）
//     并绑定 WorkDir（如 sftpshell 当前 lpwd）后经 ProcessPort.Run 执行。
func (s *Service) ExecLocalCommandInShell(ctx context.Context, req LocalShellCommandRequest) (ports.ProcessResult, error) {
	defer sessplan.CloseStream(req.OperationStream)
	lcPlan, nodeID, err := s.prepareLocalShellCommandCall(ctx, req)
	if err != nil {
		return sessplan.ZeroVal[ports.ProcessResult](), err
	}
	gateReq, err := buildLocalShellGateReq(req, lcPlan, nodeID)
	if err != nil {
		return sessplan.ZeroVal[ports.ProcessResult](), err
	}
	var res ports.ProcessResult
	_, _, gateErr := runAuthorized[security.CapExecute](ctx, s, sessplan.ZeroVal[plan.PlanDigest](), nodeID, "local_shell_command", gateReq, req.OperationStream, false,
		func(authCtx context.Context, _ security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			var rErr error
			res, rErr = s.runAuthorizedLocalShellCommand(authCtx, req, lcPlan)
			if rErr != nil {
				return nil, rErr
			}
			out, _ := execution.NewOutcomeCompleted(res.ExitStatus(), false)
			return out, nil
		})
	if gateErr != nil {
		return sessplan.ZeroVal[ports.ProcessResult](), gateErr
	}
	return res, nil
}

func (s *Service) prepareLocalShellCommandCall(ctx context.Context, req LocalShellCommandRequest) (sessplan.LocalShellCommandPlan, string, error) {
	if err := s.validateServiceAndCtx(ctx); err != nil {
		return sessplan.LocalShellCommandPlan{}, "", err
	}
	if !req.ExplicitCLI {
		return sessplan.LocalShellCommandPlan{}, "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "exec_local_shell_command"), domi18n.Str("state", "non_cli_path"))
	}
	if s.cfg.Process == nil {
		return sessplan.LocalShellCommandPlan{}, "", domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "ProcessPort"))
	}
	if r, ok := req.Risk.Get(); ok && !r.IsValid() {
		return sessplan.LocalShellCommandPlan{}, "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel"))
	}
	lcPlan, err := sessplan.PrepareLocalShellCommand(req.Command, req.WorkDir, s.cfg.Process, req.ResolveExecPath)
	if err != nil {
		return sessplan.LocalShellCommandPlan{}, "", err
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		nodeID = "local"
	}
	return lcPlan, nodeID, nil
}

func buildLocalShellGateReq(req LocalShellCommandRequest, lcPlan sessplan.LocalShellCommandPlan, nodeID string) (gate.GateRequest[security.CapExecute], error) {
	params := map[string]string{"local_command_exec": lcPlan.FrozenExecPath}
	var paths []string
	if wd, ok := lcPlan.WorkDir.Get(); ok && wd.IsValid() {
		params["work_dir"] = wd.String()
		paths = []string{wd.String()}
	}
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability:     security.CapabilityExecute,
		Tool:           "sftpshell",
		Action:         "local_shell_command",
		NodeID:         nodeID,
		CanonicalPaths: paths,
		CommandDigest:  algebraic.Some(lcPlan.BindingDigest),
		Parameters:     params,
	})
	if err != nil {
		return sessplan.ZeroVal[gate.GateRequest[security.CapExecute]](), err
	}
	return gate.NewGateRequest[security.CapExecute](gate.GateRequestSpec[security.CapExecute]{
		Binding:         binding,
		Risk:            security.RiskDangerous.Join(req.Risk.OrElse(security.RiskSafe)),
		ScopeSummary:    "local_shell_command " + lcPlan.FrozenExecPath,
		Paths:           paths,
		CommandTexts:    lcPlan.CheckTexts,
		Approval:        req.Approval,
		OperationStream: req.OperationStream,
	})
}

func (s *Service) runAuthorizedLocalShellCommand(authCtx context.Context, req LocalShellCommandRequest, lcPlan sessplan.LocalShellCommandPlan) (ports.ProcessResult, error) {
	if s.cfg.Gate.MatchesBlockedCommands(lcPlan.CheckTexts) {
		return sessplan.ZeroVal[ports.ProcessResult](), domi18n.WrapS(gate.ErrAuthorizationDenied, ErrInvalidRequest, domi18n.KeyUCSessLocalCmdBlocked)
	}
	maxOut := req.MaxOutputBytes
	if maxOut.IsNone() {
		maxOut = algebraic.Some(sessplan.DefaultLocalCommandMaxOutput)
	}
	procSpec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command:        lcPlan.FrozenExecPath,
		Args:           lcPlan.Args,
		WorkDir:        lcPlan.WorkDir,
		Timeout:        req.Timeout,
		MaxOutputBytes: maxOut,
	})
	if err != nil {
		return sessplan.ZeroVal[ports.ProcessResult](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return s.cfg.Process.Run(authCtx, procSpec, nil)
}
