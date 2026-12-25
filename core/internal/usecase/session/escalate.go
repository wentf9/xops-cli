package session

import (
	"cmp"
	"context"
	"errors"
	"io"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sesspriv"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

type PrivilegeExecRequest = sessapi.PrivilegeExecRequest

type privExecAttempt struct {
	outcome         execution.ExecutionOutcome
	enteredPool     bool
	enteredLease    bool
	escalatorCalled bool
}

type privExecCtx struct {
	req          PrivilegeExecRequest
	resolved     sesspriv.ResolvedPrivilegePlan
	targetHop    plan.HopSpec
	nodeID       string
	decision     sessplan.TTYDecision
	streamPort   ports.PrivilegedStreamPort
	emitter      *sessplan.OperationEmitter
	authBinding  security.OperationBinding
	spillPlan    sesspriv.ResolvedSpillPlan
	spillCap     *sesspriv.SpillCaptureBuffer
	spillResult  *RemoteSpillResult
	onStartedRan bool
}

func (s *Service) ExecPrivileged(ctx context.Context, req PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
	defer sessplan.CloseStream(req.OperationStream)
	resolved, err := s.resolvePrivilegeCall(ctx, req)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_privilege_request", err), err
	}
	targetHop, nodeID, err := sessplan.ResolvePlanTargetAndNode(req.Plan, req.NodeID)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_plan", err), err
	}
	gateReq, err := sesspriv.BuildPrivilegedGateReq(s.cfg.Gate.Policy(), s.cfg.Pool, s.enforceStrictPaths(), sesspriv.ResolvedSpillPlan{}, req, resolved, targetHop, nodeID)
	if err != nil {
		code := "invalid_binding"
		if errors.Is(err, ErrEscalationScopeChanged) {
			code = "scope_escalated"
		}
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, code, err), err
	}
	out, entered, gateErr := runAuthorized[security.CapExecute](ctx, s, req.Plan.PlanDigest(), nodeID, "exec_privileged", gateReq, req.OperationStream, true,
		func(authCtx context.Context, binding security.OperationBinding, emitter *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			return s.runAuthorizedPrivilegeWithSpill(authCtx, req, resolved, targetHop, nodeID, emitter, binding, sesspriv.ResolvedSpillPlan{}, nil, nil)
		})
	if !entered {
		return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "authorization_failed", gateErr), gateErr
	}
	return out, gateErr
}

func (s *Service) resolvePrivilegeCall(ctx context.Context, req PrivilegeExecRequest) (sesspriv.ResolvedPrivilegePlan, error) {
	switch err := s.validateBaseCall(ctx, req.Plan, req.RequestTTY, req.Risk); {
	case err != nil:
		return sesspriv.ResolvedPrivilegePlan{}, err
	case s.cfg.Escalator == nil:
		return sesspriv.ResolvedPrivilegePlan{}, domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegeEscalationPort"))
	}
	return sesspriv.ResolvePrivilegePlan(sesspriv.PrivilegePlanInput{
		Privilege: req.Privilege, Policy: req.Policy, Command: req.Command, CommandIntent: req.CommandIntent, WorkDir: req.WorkDir, TargetUser: req.TargetUser, Timeout: req.Timeout,
		NodeExecution: req.NodeExecution, ExecutionOverride: req.ExecutionOverride, DefaultExecution: s.cfg.DefaultExecution,
		PasswordRef: req.PasswordRef, PromptMode: req.PromptMode, LexicalScope: req.LexicalScope,
		ForwardAgent: req.ForwardAgent, DisallowForwardAgent: s.cfg.DisallowForwardAgent,
		ForwardX11: req.ForwardX11, DisallowForwardX11: s.cfg.DisallowForwardX11,
		RequestTTY: req.RequestTTY, HasStdin: req.Stdin != nil,
		HasVault: s.cfg.Vault != nil, CanInteract: s.cfg.Interaction != nil && s.cfg.Interaction.CanInteract(),
		HasShellProbe: s.cfg.ShellProbe != nil,
	})
}

func (s *Service) runAuthorizedPrivilegeWithSpill(
	ctx context.Context, req PrivilegeExecRequest, resolved sesspriv.ResolvedPrivilegePlan,
	targetHop plan.HopSpec, nodeID string, emitter *sessplan.OperationEmitter,
	authBinding security.OperationBinding, spillPlan sesspriv.ResolvedSpillPlan,
	spillCap *sesspriv.SpillCaptureBuffer, spillResult *RemoteSpillResult,
) (execution.ExecutionOutcome, error) {
	localInteractive := req.Stdin != nil && s.cfg.Terminal != nil && s.cfg.Terminal.IsInteractive()
	decision := sessplan.ResolveTTYDecision(req.RequestTTY, false, resolved.CommandPTY(), localInteractive)
	streamPort, hasStreamPort := s.cfg.Escalator.(ports.PrivilegedStreamPort)
	useRawStream := !spillPlan.Enabled && decision.UseRawTerminal && hasStreamPort
	ec := &privExecCtx{
		req: req, resolved: resolved, targetHop: targetHop, nodeID: nodeID, decision: decision,
		streamPort: streamPort, emitter: emitter, authBinding: authBinding,
		spillPlan: spillPlan, spillCap: spillCap, spillResult: spillResult,
	}
	privSpec := privpass.Spec{
		Sources:            privpass.CredentialSources{RequestRef: req.PasswordRef, PromptMode: req.PromptMode, TargetHop: targetHop},
		NonInteractive:     resolved.NonInteractive,
		AllowLoginFallback: resolved.AllowsLoginFallback(),
		MethodLabel:        resolved.MethodLabel(),
		NodeID:             nodeID,
		Vault:              s.cfg.Vault,
		Interaction:        s.cfg.Interaction,
		OnVerifiedSecret:   sesspriv.BuildVerifiedPrivilegeCallback(s.cfg.VerifiedPrivilegeHook, nodeID, resolved.TargetUser),
	}
	execRes := privpass.Execute(ctx, privSpec, func(passBox *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[privExecAttempt] {
		if useRawStream {
			return s.runPrivilegedRawCommandAttempt(ctx, ec, passBox, in)
		}
		return s.attemptPrivilegedExecInPool(ctx, ec, passBox, in)
	})
	if !execRes.ErrFromAttempt {
		return sesspriv.FinalizePrestartPrivilegeOutcome(false, false, nil, cmp.Or(execRes.Err, ctx.Err(), ports.ErrClosed))
	}
	if !execRes.Value.escalatorCalled {
		return sesspriv.FinalizePrestartPrivilegeOutcome(execRes.Value.enteredPool, execRes.Value.enteredLease, execRes.Value.outcome, cmp.Or(execRes.Err, ctx.Err(), ports.ErrClosed))
	}
	return execRes.Value.outcome, execRes.Err
}

func rawAttemptErr(out execution.ExecutionOutcome, enteredPool, enteredLease bool, err error) privpass.AttemptResult[privExecAttempt] {
	return privpass.AttemptResult[privExecAttempt]{
		Value: privExecAttempt{outcome: out, enteredPool: enteredPool, enteredLease: enteredLease}, Unretryable: true, Err: err,
	}
}

func (s *Service) checkMuxConnUsable() (execution.ExecutionOutcome, error) {
	if s.cfg.Gate.IsHalted() || s.cfg.Pool.IsHalted() {
		return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "gate_halted", gate.ErrGateHalted), gate.ErrGateHalted
	}
	if s.cfg.Pool.IsClosed() {
		return sessplan.NotStartedOutcome(execution.StartPhaseDial, "pool_closed", pool.ErrPoolClosed), pool.ErrPoolClosed
	}
	return nil, nil
}

func (s *Service) runPrivilegedRawCommandAttempt(
	ctx context.Context, ec *privExecCtx,
	//xops:borrowed
	passBox *secret.SecretBox, in privpass.AttemptInput,
) privpass.AttemptResult[privExecAttempt] {
	muxConn, leasePlan, prepErr := sessrt.PreparePrivilegedStreamTransport(
		ctx, s.cfg.MuxSocket, s.cfg.Env, s.cfg.Interaction, ec.req.Plan, ec.targetHop, ec.req.ForwardAgent, ec.req.ForwardX11, ec.decision.RequestPTY,
	)
	if prepErr != nil {
		return rawAttemptErr(sessplan.NotStartedOutcome(execution.StartPhaseDial, "mux_dial_failed", prepErr), true, false, prepErr)
	}
	if muxConn != nil {
		defer func() { _ = muxConn.Close() }()
		if out, hErr := s.checkMuxConnUsable(); hErr != nil {
			return rawAttemptErr(out, true, false, hErr)
		}
		var channels ports.ActiveChannelSnapshotProvider
		if prov, ok := muxConn.(ports.ActiveChannelSnapshotProvider); ok {
			channels = prov
		}
		return s.runPrivilegedRawCommandOnOpener(ctx, muxConn, muxConn, channels, ec, passBox, in)
	}
	var res privpass.AttemptResult[privExecAttempt]
	var enteredLease bool
	leaseErr := s.cfg.Pool.WithLease(ctx, leasePlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		enteredLease = true
		if out, err := sesspriv.CheckLeaseDirectNativeTTY(leaseCtx, lease, ec.decision.RequestPTY && sesspriv.LeafControlPolicyEnabled(leasePlan)); err != nil {
			res = rawAttemptErr(out, true, true, err)
			return err
		}
		res = s.runPrivilegedRawCommandOnOpener(leaseCtx, lease, lease, lease, ec, passBox, in)
		return res.Err
	})
	if !enteredLease {
		return rawAttemptErr(nil, true, false, leaseErr)
	}
	if res.Err == nil && leaseErr != nil {
		res.Err, res.Unretryable = leaseErr, true
	}
	return res
}

func (s *Service) runPrivilegedRawCommandOnOpener(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	//xops:borrowed
	rfsOpener sesspriv.RemoteFSOpener,
	channels ports.ActiveChannelSnapshotProvider,
	ec *privExecCtx,
	//xops:borrowed
	passBox *secret.SecretBox,
	in privpass.AttemptInput,
) privpass.AttemptResult[privExecAttempt] {
	if err := sesspriv.VerifyWorkDirInLease(ctx, rfsOpener, ec.authBinding, s.enforceStrictPaths(), ec.resolved.Command.WorkDir()); err != nil {
		return rawAttemptErr(sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "workdir_scope_escalated", err), true, true, err)
	}
	privReq, err := sesspriv.MaterializePrivilegeRequest(ctx, s.cfg.ShellProbe, opener, ec.resolved)
	if err != nil {
		return rawAttemptErr(sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "privilege_auto_unavailable", err), true, true, err)
	}
	probedMethod := privReq.Method()
	privStreamReq, err := sesspriv.BuildCommandStreamRequest(privReq)
	if err != nil {
		res := rawAttemptErr(sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_privilege_stream_request", err), true, true, err)
		res.ProbedMethod = probedMethod
		return res
	}
	termName, ptyOpt, err := sesspriv.PreparePrivilegedStreamPTY(s.cfg.Terminal, s.cfg.Env, ec.req.Term, ec.decision.RequestPTY)
	if err != nil {
		res := rawAttemptErr(sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_pty", err), true, true, err)
		res.ProbedMethod = probedMethod
		return res
	}
	sendEnv := sessplan.MergeSessionEnv(sessplan.FilterSendEnv(ec.targetHop, s.cfg.Env), ec.req.ExtraEnv)
	var onStarted func() error
	if ec.req.OnStarted != nil {
		onStarted = func() error { return sesspriv.RunOptionalHookOnce(ec.req.OnStarted, &ec.onStartedRan) }
	}
	rawCfg := sessrt.RawSessionConfig{
		TermName: termName, SendEnv: sendEnv, StderrDst: ec.req.Stderr, Emitter: ec.emitter, WantPTY: ec.decision.RequestPTY,
		ForwardAgent: ec.req.ForwardAgent, ForwardX11: ec.req.ForwardX11, EscapeChar: ec.req.EscapeChar.OrElse(option.DefaultEscapeCharSpec()),
		EscapeHelpText: ec.req.EscapeHelpText, HostLabel: ec.nodeID, OnStarted: onStarted,
	}
	runCtx, cancel := sessplan.ApplyOptionalTimeout(ctx, sesspriv.ResolvePrivilegeTimeout(privReq))
	defer cancel()
	out, unretryable, runErr := s.runPrivilegedStreamOnOpener(
		runCtx, opener, channels, ec.streamPort, privStreamReq, passBox, in.LoginFallbackOnly,
		ports.ExecStreams{PTY: ptyOpt, Env: sendEnv, ForwardAgent: ec.req.ForwardAgent, ForwardX11: ec.req.ForwardX11, OnPrivilegeReady: privpass.BindOnReady(in, probedMethod)},
		true, rawCfg, sessionRunSpec{}, ec.emitter,
	)
	return privpass.AttemptResult[privExecAttempt]{
		Value:        privExecAttempt{outcome: out, enteredPool: true, enteredLease: true, escalatorCalled: true},
		ProbedMethod: probedMethod, Unretryable: unretryable, Err: runErr,
	}
}

func (s *Service) attemptPrivilegedExecInPool(
	ctx context.Context, ec *privExecCtx,
	//xops:borrowed
	passBox *secret.SecretBox, in privpass.AttemptInput,
) privpass.AttemptResult[privExecAttempt] {
	muxConn, leasePlan, prepErr := s.prepareSessionTransport(ctx, ec.req.Plan, ec.targetHop, ec.req.ForwardAgent, ec.req.ForwardX11)
	if prepErr != nil {
		return rawAttemptErr(sessplan.NotStartedOutcome(execution.StartPhaseDial, "mux_dial_failed", prepErr), true, false, prepErr)
	}
	if muxConn != nil {
		defer func() { _ = muxConn.Close() }()
		if out, hErr := s.checkMuxConnUsable(); hErr != nil {
			return rawAttemptErr(out, true, false, hErr)
		}
		return s.runPrivilegedInOpener(ctx, muxConn, muxConn, ec, passBox, in)
	}
	var res privpass.AttemptResult[privExecAttempt]
	var enteredLease bool
	leaseErr := s.cfg.Pool.WithLease(ctx, leasePlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		enteredLease = true
		res = s.runPrivilegedInOpener(leaseCtx, lease, lease, ec, passBox, in)
		return res.Err
	})
	if !enteredLease {
		return rawAttemptErr(nil, true, false, leaseErr)
	}
	if res.Err == nil && leaseErr != nil {
		res.Err, res.Unretryable = leaseErr, true
	}
	return res
}

func (s *Service) runPrivilegedInOpener(
	leaseCtx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	//xops:borrowed
	rfsOpener sesspriv.RemoteFSOpener,
	ec *privExecCtx,
	//xops:borrowed
	passBox *secret.SecretBox,
	in privpass.AttemptInput,
) privpass.AttemptResult[privExecAttempt] {
	attempt := privExecAttempt{enteredPool: true, enteredLease: true}
	if err := sesspriv.VerifyWorkDirInLease(leaseCtx, rfsOpener, ec.authBinding, s.enforceStrictPaths(), ec.resolved.Command.WorkDir()); err != nil {
		attempt.outcome = sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "workdir_scope_escalated", err)
		return privpass.AttemptResult[privExecAttempt]{Value: attempt, Unretryable: true, Err: err}
	}
	privReq, err := sesspriv.MaterializePrivilegeRequest(leaseCtx, s.cfg.ShellProbe, opener, ec.resolved)
	if err != nil {
		attempt.outcome = sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "privilege_auto_unavailable", err)
		return privpass.AttemptResult[privExecAttempt]{Value: attempt, Unretryable: true, Err: err}
	}
	probedMethod := privReq.Method()
	var effBox *secret.SecretBox
	if privpass.ShouldUseBoxForMethod(probedMethod, in.LoginFallbackOnly) {
		effBox = passBox
	}
	onReady := privpass.BindOnReady(in, probedMethod)
	var unretryable bool
	var rErr error
	if s.cfg.Terminal != nil && ec.req.Stdin != nil {
		var enteredWrap bool
		wrapErr := s.cfg.Terminal.WrapCancelableStdin(leaseCtx, ec.req.Stdin, func(stdin io.Reader) error {
			enteredWrap = true
			return s.execPrivilegedWithStdin(leaseCtx, opener, ec, privReq, effBox, stdin, onReady, &attempt, &unretryable)
		})
		if !enteredWrap {
			wErr := cmp.Or(wrapErr, leaseCtx.Err(), ports.ErrClosed)
			attempt.outcome = sessplan.NotStartedOutcome(execution.StartPhaseSessionOpen, "cancelable_stdin_failed", wErr)
			return privpass.AttemptResult[privExecAttempt]{Value: attempt, ProbedMethod: probedMethod, Unretryable: true, Err: wErr}
		}
		rErr = wrapErr
	} else {
		rErr = s.execPrivilegedWithStdin(leaseCtx, opener, ec, privReq, effBox, ec.req.Stdin, onReady, &attempt, &unretryable)
	}
	willActuallyRetry := sesspriv.WillRetryPrivilegeAttempt(in, unretryable, rErr)
	if attempt.escalatorCalled && ec.spillPlan.Enabled && ec.spillResult != nil && !willActuallyRetry {
		strictVerify := s.cfg.Gate.Profile() != gate.PolicyProfileDirectOperator
		*ec.spillResult = sesspriv.PerformPostExecRemoteSpill(leaseCtx, rfsOpener, ec.authBinding, strictVerify, ec.spillPlan, ec.spillCap)
	}
	return privpass.AttemptResult[privExecAttempt]{
		Value: attempt, ProbedMethod: probedMethod, Unretryable: unretryable, Err: rErr,
	}
}

func (s *Service) execPrivilegedWithStdin(
	leaseCtx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	ec *privExecCtx,
	privReq ports.PrivilegeRequest,
	//xops:borrowed
	effBox *secret.SecretBox,
	stdin io.Reader,
	onReady func(bool),
	attempt *privExecAttempt,
	unretryable *bool,
) error {
	streams, err := sesspriv.BuildPrivilegeStreams(
		leaseCtx,
		s.cfg.Terminal,
		s.cfg.Env,
		ec.req.Term,
		ec.req.RequestTTY,
		privReq.Command(),
		ec.targetHop,
		stdin,
		ec.req.Stdout,
		ec.req.Stderr,
		ec.emitter,
	)
	if err != nil {
		*unretryable = true
		attempt.outcome = sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_pty", err)
		return err
	}
	streams.Env, streams.ForwardAgent, streams.ForwardX11, streams.OnPrivilegeReady = sessplan.MergeSessionEnv(streams.Env, ec.req.ExtraEnv), ec.req.ForwardAgent, ec.req.ForwardX11, onReady
	if err := sesspriv.RunOptionalHookOnce(ec.req.OnStarted, &ec.onStartedRan); err != nil {
		*unretryable = true
		attempt.outcome = sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "on_started_failed", err)
		return err
	}
	runCtx, cancel := sessplan.ApplyOptionalTimeout(leaseCtx, sesspriv.ResolvePrivilegeTimeout(privReq))
	defer cancel()
	attempt.escalatorCalled = true
	out, rErr := s.cfg.Escalator.RunPrivileged(runCtx, opener, privReq, effBox, streams)
	attempt.outcome = sesspriv.ClassifyPrivilegeOutcome(runCtx, out, rErr)
	*unretryable = attempt.outcome.Kind() != execution.OutcomeKindNotStarted
	return rErr
}
