package session

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdtexts"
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
	promptPassword              bool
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
	gateReq, timeoutOpt, err := s.buildSessionGateReq(spec, targetHop, nodeID, faRes)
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

func (s *Service) buildSessionGateReq(spec sessionRunSpec, targetHop plan.HopSpec, nodeID string, faRes sessplan.ForwardAgentResolution) (gate.GateRequest[security.CapExecute], algebraic.Option[algebraic.Duration], error) {
	var cmdDigOpt algebraic.Option[security.Digest]
	var timeoutOpt algebraic.Option[algebraic.Duration]
	var cmdTexts []string
	if cmd, hasCmd := spec.command.Get(); hasCmd {
		dig, dErr := cmd.Digest()
		if dErr != nil {
			return sessplan.ZeroVal[gate.GateRequest[security.CapExecute]](), timeoutOpt, dErr
		}
		cmdDigOpt, timeoutOpt, cmdTexts = algebraic.Some(dig), cmd.Timeout(), cmdtexts.FromCommandPlan(cmd)
	} else if spec.subsystem != "" {
		cmdTexts = []string{spec.subsystem}
	}
	effRisk := security.RiskModerate.Join(spec.risk.OrElse(security.RiskSafe))
	if faRes.ElevateDangerous {
		effRisk = effRisk.Join(security.RiskDangerous)
	}
	params := map[string]string{"user": targetHop.Username().String()}
	if spec.subsystem != "" {
		params["subsystem"] = spec.subsystem
	}
	if faRes.Enabled {
		params["forward_agent"] = "enabled"
	}
	var spillPaths []string
	if spec.spillPlan.Enabled {
		params["spill_mode"] = "remote_cache"
		spillPaths = []string{sesspriv.RemoteSpillLexicalPlaceholder}
	}
	req, err := sessplan.BuildGateReq[security.CapExecute](sessplan.GateReqInput{
		Plan: spec.plan, TargetHop: targetHop, NodeID: nodeID, Action: spec.action, Summary: spec.summary, Risk: effRisk,
		CmdDigest: cmdDigOpt, CommandTexts: cmdTexts, Params: params, Paths: spillPaths, RecursivePaths: spillPaths, Approval: spec.approval, Stream: spec.operationStream,
	})
	if err != nil || !spec.spillPlan.Enabled {
		return req, timeoutOpt, err
	}
	canFn := sesspriv.MakeRemoteSpillCanonicalizer(s.cfg.Pool, spec.plan, req.Binding(), nil)
	spillReq, sErr := gate.NewGateRequest[security.CapExecute](gate.GateRequestSpec[security.CapExecute]{
		Binding:         req.Binding(),
		Risk:            req.Risk(),
		ScopeSummary:    req.ScopeSummary(),
		Paths:           spillPaths,
		RecursivePaths:  spillPaths,
		CommandTexts:    cmdTexts,
		Canonicalize:    canFn,
		Approval:        spec.approval,
		OperationStream: spec.operationStream,
	})
	return spillReq, timeoutOpt, sErr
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
	starter, isShell, cmdPTY, sErr := buildSessionStarter(sess, spec)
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
	return sessrt.RunStreamSession(ctx, sess, starter, termName, sendEnv, forwardAgent, spec.stdin, spec.stdout, spec.stderr, emitter, decision.RequestPTY, spec.onStarted)
}

func buildSessionStarter(sess ports.RemoteSession, spec sessionRunSpec) (starter sessrt.SessionStarter, isShell, cmdPTY bool, err error) {
	if spec.subsystem != "" {
		subSess, ok := sess.(ports.SubsystemRemoteSession)
		if !ok {
			return nil, false, false, domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "subsystem"))
		}
		subName := spec.subsystem
		return func(c context.Context, streams ports.ExecStreams) error {
			return subSess.StartSubsystem(c, subName, streams)
		}, false, false, nil
	}
	if cmd, hasCmd := spec.command.Get(); hasCmd {
		return func(c context.Context, streams ports.ExecStreams) error { return sess.Start(c, cmd, streams) }, false, cmd.PTY(), nil
	}
	return sess.StartShell, true, false, nil
}
