package session

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sesspriv"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

type sessionRunSpec struct {
	plan                        plan.SealedConnectionPlan
	command                     algebraic.Option[execution.CommandPlan]
	subsystem                   string
	action, nodeID, term        string
	summary                     string
	extraEnv                    map[string]string
	stdin                       io.Reader
	stdout, stderr              io.Writer
	requestTTY                  RequestTTYMode
	escapeChar                  algebraic.Option[option.EscapeCharSpec]
	escapeHelpText              string
	forwardAgent                algebraic.Option[option.ForwardAgentSpec]
	identityAgent               algebraic.Option[option.IdentityAgentSpec]
	explicitForwardAgent        bool
	explicitCLI                 bool
	policy                      option.EffectivePolicy
	executePostAuthLocalCommand bool
	onStarted                   func() error
	privilegePolicy             algebraic.Option[inventory.PrivilegePolicy]
	privilegeTargetUser         algebraic.Option[option.Username]
	privilegePasswordRef        algebraic.Option[secret.Ref]
	promptMode                  ports.PrivilegePromptMode
	privilegeTimeout            algebraic.Option[algebraic.Duration]
	spillPlan                   sesspriv.ResolvedSpillPlan
	spillCap                    *sesspriv.SpillCaptureBuffer
	spillResult                 *RemoteSpillResult
	risk                        algebraic.Option[security.RiskLevel]
	approval                    algebraic.Option[gate.ApprovalSubmission]
	operationStream             *events.OperationStream
}

func (s *Service) executeSession(ctx context.Context, spec sessionRunSpec) (execution.ExecutionOutcome, error) {
	targetHop, nodeID, err := sessplan.ResolvePlanTargetAndNode(spec.plan, spec.nodeID)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_plan", err), err
	}
	faRes, err := s.resolveSessionForwardAgent(ctx, spec, targetHop, nodeID)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "forward_agent_rejected", err), err
	}
	postLC, err := s.preparePostAuthLocalCommand(ctx, spec)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "local_command_invalid", err), err
	}
	gateReq, timeoutOpt, err := sesspriv.BuildSessionGateReq(sesspriv.SessionGateInput{
		Pool: s.cfg.Pool, Plan: spec.plan, TargetHop: targetHop, NodeID: nodeID, Action: spec.action, Summary: spec.summary,
		Command: spec.command, Subsystem: spec.subsystem, ForwardAgent: faRes, SpillEnabled: spec.spillPlan.Enabled,
		Risk: spec.risk, Approval: spec.approval, OperationStream: spec.operationStream,
	})
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_binding", err), err
	}
	out, entered, gateErr := runAuthorized[security.CapExecute](ctx, s, spec.plan.PlanDigest(), nodeID, spec.action, gateReq, spec.operationStream, true,
		func(authCtx context.Context, binding security.OperationBinding, emitter *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			runCtx, cancel := sessplan.ApplyOptionalTimeout(authCtx, timeoutOpt)
			defer cancel()
			if postLC.active {
				return s.runLeasedSessionWithPostAuthLocalCommand(runCtx, spec, targetHop, nodeID, faRes.AgentSpec, binding, emitter, postLC)
			}
			return s.runLeasedSession(runCtx, spec, targetHop, nodeID, faRes.AgentSpec, binding, emitter, nil)
		})
	if !entered {
		return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "authorization_failed", gateErr), gateErr
	}
	return out, gateErr
}

func (s *Service) resolveSessionForwardAgent(ctx context.Context, spec sessionRunSpec, targetHop plan.HopSpec, nodeID string) (sessplan.ForwardAgentResolution, error) {
	faSpec := spec.forwardAgent.OrElse(option.UnsetForwardAgent())
	if spec.forwardAgent.IsNone() && targetHop.Transport().ForwardAgent() {
		faSpec = option.DefaultForwardAgent()
	}
	iaSpec := spec.identityAgent.OrElse(targetHop.Transport().IdentityAgent().OrElse(sessplan.ZeroVal[option.IdentityAgentSpec]()))
	res, err := sessplan.ResolveForwardAgent(faSpec, iaSpec, s.cfg.DisallowForwardAgent, spec.explicitForwardAgent, spec.explicitCLI, targetHop, s.cfg.Env)
	if res.DiagnosticMsg != "" {
		sessplan.EmitDiagnostic(ctx, s.cfg.DiagnosticSink, 1, "session", nodeID, res.DiagnosticMsg)
	}
	return res, err
}

func (s *Service) runLeasedSession(
	ctx context.Context,
	spec sessionRunSpec,
	targetHop plan.HopSpec,
	hostLabel string,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	authBinding security.OperationBinding,
	emitter *sessplan.OperationEmitter,
	onConnected func() error,
) (execution.ExecutionOutcome, error) {
	muxConn, leasePlan, prepErr := s.prepareSessionTransport(ctx, spec.plan, targetHop, forwardAgent)
	if prepErr != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseDial, "mux_dial_failed", prepErr), prepErr
	}
	if muxConn != nil {
		return s.runSessionOnMuxConn(ctx, muxConn, spec, targetHop, hostLabel, forwardAgent, authBinding, emitter, onConnected)
	}
	var outcome execution.ExecutionOutcome
	var enteredLease bool
	leaseErr := s.cfg.Pool.WithLease(ctx, leasePlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		enteredLease = true
		var err error
		outcome, err = s.runSessionWithOpener(leaseCtx, lease, lease, spec, targetHop, hostLabel, forwardAgent, emitter, onConnected)
		if spec.spillPlan.Enabled && spec.spillResult != nil {
			strictVerify := s.cfg.Gate.Profile() != gate.PolicyProfileDirectOperator
			*spec.spillResult = sesspriv.PerformPostExecRemoteSpill(leaseCtx, lease, authBinding, strictVerify, spec.spillPlan, spec.spillCap)
		}
		return err
	})
	if !enteredLease {
		return sessplan.NotStartedOutcome(execution.StartPhaseDial, "lease_failed", leaseErr), leaseErr
	}
	return outcome, leaseErr
}

func (s *Service) runSessionWithOpener(
	ctx context.Context,
	opener ports.SessionOpener,
	channels ports.ActiveChannelSnapshotProvider,
	spec sessionRunSpec,
	targetHop plan.HopSpec,
	hostLabel string,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	emitter *sessplan.OperationEmitter,
	onConnected func() error,
) (execution.ExecutionOutcome, error) {
	if onConnected != nil {
		if err := onConnected(); err != nil {
			return sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "local_command_failed", err), err
		}
	}
	sess, err := opener.OpenSession(ctx)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseSessionOpen, "open_session_failed", err), err
	}
	defer func() { _ = sess.Close() }()
	starter, isShell, cmdPTY, sErr := sessrt.BuildSessionStarter(sess, spec.subsystem, spec.command)
	if sErr != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "subsystem_unsupported", sErr), sErr
	}
	sendEnv := sessplan.MergeSessionEnv(sessplan.FilterSendEnv(targetHop, s.cfg.Env), spec.extraEnv)
	termName := sessplan.ResolvePTYTerm(spec.term, s.cfg.Env)
	localInteractive := (isShell || spec.stdin != nil) && s.cfg.Terminal != nil && s.cfg.Terminal.IsInteractive()
	decision := sessplan.ResolveTTYDecision(sessplan.TTYMode(spec.requestTTY), isShell, cmdPTY, localInteractive)
	escSpec := spec.escapeChar.OrElse(option.DefaultEscapeCharSpec())
	if decision.UseRawTerminal {
		return sessrt.RunRawTerminalSession(ctx, channels, sess, s.cfg.Terminal, starter, sessrt.RawSessionConfig{
			TermName: termName, SendEnv: sendEnv, StderrDst: spec.stderr, Emitter: emitter, WantPTY: decision.RequestPTY,
			ForwardAgent: forwardAgent, EscapeChar: escSpec, EscapeHelpText: spec.escapeHelpText, HostLabel: hostLabel,
			OnStarted: spec.onStarted,
		})
	}
	return s.runStreamSessionWithCancelableStdin(ctx, sess, starter, termName, sendEnv, forwardAgent, spec, emitter, decision.RequestPTY)
}

// runStreamSessionWithCancelableStdin 在非原始终端流模式下按需通过 TerminalPort.WrapCancelableStdin
// 包装真实控制终端标准输入，使远端退出或取消时可确定性唤醒底层阻塞读取而不影响管道或策略 RequestTTY。
func (s *Service) runStreamSessionWithCancelableStdin(
	ctx context.Context,
	sess ports.RemoteSession,
	starter sessrt.SessionStarter,
	termName string,
	sendEnv map[string]string,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	spec sessionRunSpec,
	emitter *sessplan.OperationEmitter,
	wantPTY bool,
) (execution.ExecutionOutcome, error) {
	if s.cfg.Terminal == nil || spec.stdin == nil {
		return sessrt.RunStreamSession(ctx, sess, starter, termName, sendEnv, forwardAgent, spec.stdin, spec.stdout, spec.stderr, emitter, wantPTY, spec.onStarted)
	}
	var (
		outcome execution.ExecutionOutcome
		entered bool
	)
	wrapErr := s.cfg.Terminal.WrapCancelableStdin(ctx, spec.stdin, func(stdin io.Reader) error {
		entered = true
		var runErr error
		outcome, runErr = sessrt.RunStreamSession(ctx, sess, starter, termName, sendEnv, forwardAgent, stdin, spec.stdout, spec.stderr, emitter, wantPTY, spec.onStarted)
		return runErr
	})
	if !entered {
		err := sessplan.FirstNonNilErr(wrapErr, ctx.Err(), ports.ErrClosed)
		return sessplan.NotStartedOutcome(execution.StartPhaseSessionOpen, "cancelable_stdin_failed", err), err
	}
	return outcome, wrapErr
}
