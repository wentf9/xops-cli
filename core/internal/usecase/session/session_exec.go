package session

import (
	"cmp"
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
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sesspriv"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

type sessionRunSpec struct {
	plan                        plan.SealedConnectionPlan
	command                     algebraic.Option[cmdbind.Target]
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
	forwardX11                  algebraic.Option[bool]
	forwardX11Trusted           algebraic.Option[bool]
	forwardX11Timeout           algebraic.Option[algebraic.Duration]
	xauthLocation               algebraic.Option[option.XAuthLocationSpec]
	explicitForwardX11          bool
	explicitCLI                 bool
	policy                      option.EffectivePolicy
	executePostAuthLocalCommand bool
	onStarted                   func() error
	privilegePolicy             algebraic.Option[inventory.PrivilegePolicy]
	privilegeTargetUser         algebraic.Option[option.Username]
	privilegePasswordRef        algebraic.Option[secret.Ref]
	promptMode                  ports.PrivilegePromptMode
	privilegeTimeout            algebraic.Option[algebraic.Duration]
	nodeExecution               algebraic.Option[execution.LaunchProfile]
	spillPlan                   sesspriv.ResolvedSpillPlan
	spillCap                    *sesspriv.SpillCaptureBuffer
	spillResult                 *RemoteSpillResult
	risk                        algebraic.Option[security.RiskLevel]
	approver                    ports.ApprovalPort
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
	fx11Res, err := s.resolveSessionForwardX11(ctx, spec, targetHop, nodeID)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "forward_x11_rejected", err), err
	}
	postLC, err := s.preparePostAuthLocalCommand(ctx, spec)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "local_command_invalid", err), err
	}
	gateReq, timeoutOpt, err := sesspriv.BuildSessionGateReq(sesspriv.SessionGateInput{
		Pool: s.cfg.Pool, Plan: spec.plan, TargetHop: targetHop, NodeID: nodeID, Action: spec.action, Summary: spec.summary,
		Command: spec.command, Subsystem: spec.subsystem, ForwardAgent: faRes, ForwardX11: fx11Res, StrictPaths: s.enforceStrictPaths(),
		SpillEnabled: spec.spillPlan.Enabled, SpillArtifactID: spec.spillPlan.ArtifactID,
		Risk: spec.risk, Approver: spec.approver, OperationStream: spec.operationStream,
	})
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_binding", err), err
	}
	out, entered, gateErr := runAuthorized[security.CapExecute](ctx, s, spec.plan.PlanDigest(), nodeID, spec.action, gateReq, spec.operationStream, true,
		func(authCtx context.Context, binding security.OperationBinding, emitter *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			runCtx, cancel := sessplan.ApplyOptionalTimeout(authCtx, timeoutOpt)
			defer cancel()
			if postLC.active {
				return s.runLeasedSessionWithPostAuthLocalCommand(runCtx, spec, targetHop, nodeID, faRes.AgentSpec, fx11Res.Spec, binding, emitter, postLC)
			}
			return s.runLeasedSession(runCtx, spec, targetHop, nodeID, faRes.AgentSpec, fx11Res.Spec, binding, emitter, nil)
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
	iaSpec := spec.identityAgent.OrElse(targetHop.Transport().IdentityAgent().OrElse(algebraic.Zero[option.IdentityAgentSpec]()))
	res, err := sessplan.ResolveForwardAgent(faSpec, iaSpec, s.cfg.DisallowForwardAgent, spec.explicitForwardAgent, spec.explicitCLI, targetHop, s.cfg.Env)
	if res.DiagnosticMsg != "" {
		sessplan.EmitDiagnostic(ctx, s.cfg.DiagnosticSink, 1, "session", nodeID, res.DiagnosticMsg)
	}
	return res, err
}

func (s *Service) resolveSessionForwardX11(ctx context.Context, spec sessionRunSpec, targetHop plan.HopSpec, nodeID string) (sessplan.ForwardX11Resolution, error) {
	if spec.subsystem != "" {
		return sessplan.ForwardX11Resolution{}, nil
	}
	enabled := spec.forwardX11.OrElse(targetHop.Transport().ForwardX11())
	trusted := false
	if enabled {
		trusted = spec.forwardX11Trusted.OrElse(targetHop.Transport().ForwardX11Trusted())
	}
	res, err := sessplan.ResolveForwardX11(sessplan.ForwardX11PolicyInput{
		Enabled:            enabled,
		Trusted:            trusted,
		Timeout:            spec.forwardX11Timeout,
		XAuthLocation:      spec.xauthLocation,
		DisallowForwardX11: s.cfg.DisallowForwardX11,
		ExplicitRequest:    spec.explicitForwardX11,
		Env:                s.cfg.Env,
	})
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
	forwardX11 algebraic.Option[ports.X11ForwardSpec],
	authBinding security.OperationBinding,
	emitter *sessplan.OperationEmitter,
	onConnected func() error,
) (execution.ExecutionOutcome, error) {
	muxConn, leasePlan, prepErr := s.prepareSessionTransport(ctx, spec.plan, targetHop, forwardAgent, forwardX11)
	if prepErr != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseDial, "mux_dial_failed", prepErr), prepErr
	}
	if muxConn != nil {
		return s.runSessionOnMuxConn(ctx, muxConn, spec, targetHop, hostLabel, forwardAgent, forwardX11, authBinding, emitter, onConnected)
	}
	var outcome execution.ExecutionOutcome
	var enteredLease bool
	leaseErr := s.cfg.Pool.WithLease(ctx, leasePlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		enteredLease = true
		var err error
		outcome, err = s.runSessionWithOpener(leaseCtx, lease, lease, lease, spec, targetHop, hostLabel, forwardAgent, forwardX11, authBinding, emitter, onConnected)
		if spec.spillPlan.Enabled && spec.spillResult != nil {
			*spec.spillResult = sesspriv.PerformPostExecRemoteSpill(leaseCtx, lease, authBinding, s.enforceStrictPaths(), spec.spillPlan, spec.spillCap)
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
	//xops:borrowed
	opener ports.SessionOpener,
	//xops:borrowed
	rfsOpener sesspriv.RemoteFSOpener,
	channels ports.ActiveChannelSnapshotProvider,
	spec sessionRunSpec,
	targetHop plan.HopSpec,
	hostLabel string,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	forwardX11 algebraic.Option[ports.X11ForwardSpec],
	authBinding security.OperationBinding,
	emitter *sessplan.OperationEmitter,
	onConnected func() error,
) (execution.ExecutionOutcome, error) {
	if onConnected != nil {
		if err := onConnected(); err != nil {
			return sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "local_command_failed", err), err
		}
	}
	var boundCmd algebraic.Option[execution.CommandPlan]
	if tgt, hasCmd := spec.command.Get(); hasCmd {
		if err := sesspriv.VerifyWorkDirInLease(ctx, rfsOpener, authBinding, s.enforceStrictPaths(), tgt.WorkDir()); err != nil {
			return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "workdir_scope_escalated", err), err
		}
		cmd, bErr := sessplan.MaterializeSessionCommand(ctx, s.cfg.ShellProbe, opener, tgt)
		if bErr != nil {
			return sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "intent_bind_failed", bErr), bErr
		}
		boundCmd = algebraic.Some(cmd)
	}
	sess, err := opener.OpenSession(ctx)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseSessionOpen, "open_session_failed", err), err
	}
	defer func() { _ = sess.Close() }()
	starter, isShell, cmdPTY, sErr := sessrt.BuildSessionStarter(sess, spec.subsystem, boundCmd)
	if sErr != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "subsystem_unsupported", sErr), sErr
	}
	sendEnv := sessplan.MergeSessionEnv(sessplan.FilterSendEnv(targetHop, s.cfg.Env), spec.extraEnv)
	termName := sessplan.ResolvePTYTerm(spec.term, s.cfg.Env)
	localInteractive := (isShell || spec.stdin != nil) && s.cfg.Terminal != nil && s.cfg.Terminal.IsInteractive()
	decision := sessplan.ResolveTTYDecision(spec.requestTTY, isShell, cmdPTY, localInteractive)
	escSpec := spec.escapeChar.OrElse(option.DefaultEscapeCharSpec())
	if decision.UseRawTerminal {
		return sessrt.RunRawTerminalSession(ctx, channels, sess, s.cfg.Terminal, starter, sessrt.RawSessionConfig{
			TermName: termName, SendEnv: sendEnv, StderrDst: spec.stderr, Emitter: emitter, WantPTY: decision.RequestPTY,
			ForwardAgent: forwardAgent, ForwardX11: forwardX11, EscapeChar: escSpec, EscapeHelpText: spec.escapeHelpText, HostLabel: hostLabel,
			OnStarted: spec.onStarted,
		})
	}
	return s.runStreamSessionWithCancelableStdin(ctx, sess, starter, termName, sendEnv, forwardAgent, forwardX11, spec, emitter, decision.RequestPTY)
}

func (s *Service) runStreamSessionWithCancelableStdin(
	ctx context.Context,
	sess ports.RemoteSession,
	starter sessrt.SessionStarter,
	termName string,
	sendEnv map[string]string,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	forwardX11 algebraic.Option[ports.X11ForwardSpec],
	spec sessionRunSpec,
	emitter *sessplan.OperationEmitter,
	wantPTY bool,
) (execution.ExecutionOutcome, error) {
	if s.cfg.Terminal == nil || spec.stdin == nil {
		return sessrt.RunStreamSession(ctx, sess, starter, termName, sendEnv, forwardAgent, forwardX11, spec.stdin, spec.stdout, spec.stderr, emitter, wantPTY, spec.onStarted)
	}
	var (
		outcome execution.ExecutionOutcome
		entered bool
	)
	wrapErr := s.cfg.Terminal.WrapCancelableStdin(ctx, spec.stdin, func(stdin io.Reader) error {
		entered = true
		var runErr error
		outcome, runErr = sessrt.RunStreamSession(ctx, sess, starter, termName, sendEnv, forwardAgent, forwardX11, stdin, spec.stdout, spec.stderr, emitter, wantPTY, spec.onStarted)
		return runErr
	})
	if !entered {
		err := cmp.Or(wrapErr, ctx.Err(), ports.ErrClosed)
		return sessplan.NotStartedOutcome(execution.StartPhaseSessionOpen, "cancelable_stdin_failed", err), err
	}
	return outcome, wrapErr
}
