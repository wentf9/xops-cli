package session

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	LocalShellCommandRequest            = sessapi.LocalShellCommandRequest
	InteractiveLocalShellCommandRequest = sessapi.InteractiveLocalShellCommandRequest
	InteractiveLocalShellRequest        = sessapi.InteractiveLocalShellRequest
)

func (s *Service) ExecLocalCommandInShell(ctx context.Context, req LocalShellCommandRequest) (ports.ProcessResult, error) {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateServiceAndCtx(ctx); err != nil {
		return algebraic.Zero[ports.ProcessResult](), err
	}
	if err := sessplan.ValidateLocalShellBase(req.ExplicitCLI, false, s.cfg.Process, req.Risk, "exec_local_shell_command"); err != nil {
		return algebraic.Zero[ports.ProcessResult](), err
	}
	lcPlan, err := sessplan.PrepareLocalShellCommand(req.Command, req.WorkDir, s.cfg.Process, req.ResolveExecPath)
	if err != nil {
		return algebraic.Zero[ports.ProcessResult](), err
	}
	nodeID := sessplan.NormalizeLocalNodeID(req.NodeID)
	gateReq, err := sessplan.BuildLocalShellGateReq(lcPlan, nodeID, req.Risk, req.Approver, req.OperationStream)
	if err != nil {
		return algebraic.Zero[ports.ProcessResult](), err
	}
	var res ports.ProcessResult
	_, _, gateErr := runAuthorized[security.CapExecute](ctx, s, algebraic.Zero[plan.PlanDigest](), nodeID, "local_shell_command", gateReq, req.OperationStream, false,
		func(authCtx context.Context, _ security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			if bErr := checkLocalBlockedCommands(authCtx, s.cfg.Gate, lcPlan.CheckTexts); bErr != nil {
				return nil, bErr
			}
			procSpec, sErr := sessplan.BuildLocalShellProcessSpec(lcPlan, req.Timeout, req.MaxOutputBytes)
			if sErr != nil {
				return nil, sErr
			}
			var rErr error
			if res, rErr = s.cfg.Process.Run(authCtx, procSpec, nil); rErr != nil {
				return nil, rErr
			}
			out, oErr := execution.NewOutcomeCompleted(res.ExitStatus(), false)
			return out, oErr
		})
	if gateErr != nil {
		return algebraic.Zero[ports.ProcessResult](), gateErr
	}
	return res, nil
}

func (s *Service) RunLocalShellCommand(ctx context.Context, req InteractiveLocalShellCommandRequest) (execution.ExitStatus, error) {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateServiceAndCtx(ctx); err != nil {
		return nil, err
	}
	lcPlan, err := sessplan.PrepareInteractiveLocalShellCommand(sessplan.InteractiveLocalShellCmdInput{
		ExplicitCLI: req.ExplicitCLI, ScopedLocalOnly: req.ScopedLocalOnly, Command: req.Command,
		WorkDir: req.WorkDir, Interactive: req.Interactive, ShellBinary: req.ShellBinary, ShellArgs: req.ShellArgs,
		ResolveExecPath: req.ResolveExecPath, NodeID: req.NodeID, Timeout: req.Timeout,
		Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream, Process: s.cfg.Process,
	})
	if err != nil {
		return nil, err
	}
	stdin := req.Stdin
	if !req.Interactive {
		stdin = nil
	}
	return s.runAuthorizedInteractiveLocal(ctx, lcPlan, ports.InteractiveProcessIO{Stdin: stdin, Stdout: req.Stdout, Stderr: req.Stderr}, req.OperationStream)
}

func (s *Service) RunInteractiveLocalShell(ctx context.Context, req InteractiveLocalShellRequest) (execution.ExitStatus, error) {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateServiceAndCtx(ctx); err != nil {
		return nil, err
	}
	shPlan, err := sessplan.PrepareInteractiveLocalShell(sessplan.InteractiveLocalShellInput{
		ExplicitCLI: req.ExplicitCLI, ScopedLocalOnly: req.ScopedLocalOnly,
		HasStdin: req.Stdin != nil, HasStdout: req.Stdout != nil,
		ShellOverride: req.ShellOverride, ResolveExecPath: req.ResolveExecPath, WorkDir: req.WorkDir,
		NodeID: req.NodeID, Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
		Env: s.cfg.Env, Process: s.cfg.Process,
	})
	if err != nil {
		return nil, err
	}
	return s.runAuthorizedInteractiveLocal(ctx, shPlan, ports.InteractiveProcessIO{Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr}, req.OperationStream)
}

func (s *Service) runAuthorizedInteractiveLocal(
	ctx context.Context,
	p sessplan.InteractiveLocalPlan,
	ioCfg ports.InteractiveProcessIO,
	stream *events.OperationStream,
) (execution.ExitStatus, error) {
	var status execution.ExitStatus
	_, _, gateErr := runAuthorized[security.CapExecute](ctx, s, algebraic.Zero[plan.PlanDigest](), p.NodeID, p.Action, p.GateReq, stream, false,
		func(authCtx context.Context, _ security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			if bErr := checkLocalBlockedCommands(authCtx, s.cfg.Gate, p.CheckTexts); bErr != nil {
				return nil, bErr
			}
			st, rErr := s.cfg.Process.RunInteractive(authCtx, p.ProcSpec, ioCfg)
			if rErr != nil {
				return nil, rErr
			}
			if st == nil || !st.IsValid() {
				return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "exit_status"))
			}
			status = st
			out, oErr := execution.NewOutcomeCompleted(st, false)
			return out, oErr
		})
	if gateErr != nil {
		return nil, gateErr
	}
	return status, nil
}

// checkLocalBlockedCommands checks the immutable policy directly and inspects Gate.IsHalted()
// explicitly so a concurrent Gate.Halt() is never misclassified as ErrAuthorizationDenied (SG-22).
func checkLocalBlockedCommands(authCtx context.Context, g gate.Authorizer, texts []string) error {
	if g == nil {
		return gate.ErrNilAuthorizer
	}
	if g.IsHalted() {
		if err := authCtx.Err(); err != nil {
			return err
		}
		return gate.ErrGateHalted
	}
	if g.Policy().MatchesBlockedCommands(texts) {
		return domi18n.WrapS(gate.ErrAuthorizationDenied, ErrInvalidRequest, domi18n.KeyUCSessLocalCmdBlocked)
	}
	return nil
}
