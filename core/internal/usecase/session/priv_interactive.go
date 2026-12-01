package session

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sesspriv"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

func (s *Service) resolveInteractivePrivilege(spec sessionRunSpec) (sesspriv.ResolvedInteractivePrivilege, ports.PrivilegedStreamPort, error) {
	resolved, err := sesspriv.ResolveInteractivePrivilege(sesspriv.InteractivePrivilegeInput{
		Policy:         spec.privilegePolicy,
		TargetUser:     spec.privilegeTargetUser,
		PasswordRef:    spec.privilegePasswordRef,
		PromptPassword: spec.promptPassword,
		Timeout:        spec.privilegeTimeout,
		HasVault:       s.cfg.Vault != nil,
		CanInteract:    s.cfg.Interaction != nil && s.cfg.Interaction.CanInteract(),
	})
	if err != nil || !resolved.Active {
		return resolved, nil, err
	}
	if s.cfg.Escalator == nil {
		return sesspriv.ResolvedInteractivePrivilege{}, nil, domi18n.EF(ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegeEscalationPort"))
	}
	streamPort, ok := s.cfg.Escalator.(ports.PrivilegedStreamPort)
	if !ok {
		return sesspriv.ResolvedInteractivePrivilege{}, nil, domi18n.WrapS(ErrPortUnavailable, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privileged_stream"))
	}
	return resolved, streamPort, nil
}

// runPrivilegedInteractiveSession 执行交互式提权 Shell 会话（ADR-020）：
//   - 风险半格恒抬升至 RiskDangerous；
//   - 口令借用置于 pool.WithLease 之外防 LeaseScope 泄漏；
//   - 遇原生 OpenSSH Master（UsesDirectNativeTTY==true）：ControlMaster=auto/autoask 回退直连 pool.WithLease，
//     显式 ControlMaster=yes 或 -S 失败关闭返回 ports.ErrUnsupported；
//   - 预查 termPort.Size() 构造初始 PTYRequest 后调用 WithPrivilegedStream，回调内经 sessrt.RelayPreparedStream 交接。
func (s *Service) runPrivilegedInteractiveSession(
	ctx context.Context,
	spec sessionRunSpec,
	resolved sesspriv.ResolvedInteractivePrivilege,
	streamPort ports.PrivilegedStreamPort,
) (execution.ExecutionOutcome, error) {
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
	gateReq, err := buildPrivilegedInteractiveGateReq(spec, targetHop, nodeID, faRes, resolved)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_binding", err), err
	}
	out, entered, gateErr := runAuthorized[security.CapExecute](ctx, s, spec.plan.PlanDigest(), nodeID, "shell_privileged", gateReq, spec.operationStream, true,
		func(authCtx context.Context, _ security.OperationBinding, emitter *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			return s.runAuthorizedPrivilegedInteractive(authCtx, spec, targetHop, nodeID, faRes.AgentSpec, resolved, streamPort, emitter, postLC)
		})
	if !entered {
		return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "authorization_failed", gateErr), gateErr
	}
	return out, gateErr
}

func buildPrivilegedInteractiveGateReq(
	spec sessionRunSpec,
	targetHop plan.HopSpec,
	nodeID string,
	faRes sessplan.ForwardAgentResolution,
	resolved sesspriv.ResolvedInteractivePrivilege,
) (gate.GateRequest[security.CapExecute], error) {
	effRisk := security.RiskDangerous.Join(spec.risk.OrElse(security.RiskSafe))
	params := map[string]string{"user": targetHop.Username().String()}
	if faRes.Enabled {
		params["forward_agent"] = "enabled"
	}
	sesspriv.AppendInteractivePrivilegeParams(params, resolved)
	return sessplan.BuildGateReq[security.CapExecute](sessplan.GateReqInput{
		Plan: spec.plan, TargetHop: targetHop, NodeID: nodeID, Action: "shell_privileged",
		Summary: resolved.MethodLabel + ": interactive shell", Risk: effRisk,
		Params: params, Approval: spec.approval, Stream: spec.operationStream,
	})
}

func (s *Service) runAuthorizedPrivilegedInteractive(
	ctx context.Context,
	spec sessionRunSpec,
	targetHop plan.HopSpec,
	nodeID string,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	resolved sesspriv.ResolvedInteractivePrivilege,
	streamPort ports.PrivilegedStreamPort,
	emitter *sessplan.OperationEmitter,
	postLC postAuthLocalCmd,
) (execution.ExecutionOutcome, error) {
	if postLC.active {
		return s.runPrivInteractiveWithPostLC(ctx, spec, targetHop, nodeID, forwardAgent, resolved, streamPort, emitter, postLC)
	}
	return s.runPrivInteractiveWithPassword(ctx, spec, targetHop, nodeID, forwardAgent, resolved, streamPort, emitter, nil)
}

func (s *Service) runPrivInteractiveWithPostLC(
	ctx context.Context,
	spec sessionRunSpec,
	targetHop plan.HopSpec,
	nodeID string,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	resolved sesspriv.ResolvedInteractivePrivilege,
	streamPort ports.PrivilegedStreamPort,
	emitter *sessplan.OperationEmitter,
	lc postAuthLocalCmd,
) (execution.ExecutionOutcome, error) {
	var outcome execution.ExecutionOutcome
	_, lcEntered, gateErr := runAuthorized[security.CapExecute](ctx, s, spec.plan.PlanDigest(), lc.nodeID, "local_command", lc.gateReq, nil, false,
		func(lcAuthCtx context.Context, _ security.OperationBinding, _ *sessplan.OperationEmitter) (execution.ExecutionOutcome, error) {
			onConnected := func() error {
				_, rErr := s.runAuthorizedLocalCommand(lcAuthCtx, LocalCommandRequest{ExplicitCLI: true, TunnelDevice: "NONE"}, lc.plan)
				return rErr
			}
			var runErr error
			outcome, runErr = s.runPrivInteractiveWithPassword(ctx, spec, targetHop, nodeID, forwardAgent, resolved, streamPort, emitter, onConnected)
			return outcome, runErr
		})
	if !lcEntered {
		return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "local_command_authorization_failed", gateErr), gateErr
	}
	return outcome, gateErr
}

func (s *Service) runPrivInteractiveWithPassword(
	ctx context.Context,
	spec sessionRunSpec,
	targetHop plan.HopSpec,
	nodeID string,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	resolved sesspriv.ResolvedInteractivePrivilege,
	streamPort ports.PrivilegedStreamPort,
	emitter *sessplan.OperationEmitter,
	onConnected func() error,
) (execution.ExecutionOutcome, error) {
	var outcome execution.ExecutionOutcome
	var enteredTransport bool
	runErr := s.withPasswordSource(ctx, resolved.PasswordRef, resolved.PromptPassword, resolved.MethodLabel, resolved.NonInteractive, nodeID, func(passBox *secret.SecretBox) error {
		enteredTransport = true
		var err error
		outcome, err = s.dispatchPrivilegedInteractiveTransport(ctx, spec, targetHop, nodeID, forwardAgent, resolved, streamPort, passBox, emitter, onConnected)
		return err
	})
	if !enteredTransport {
		err := sessplan.FirstNonNilErr(runErr, ctx.Err(), ports.ErrClosed)
		return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "privilege_prestart_failed", err), err
	}
	return outcome, runErr
}

func (s *Service) dispatchPrivilegedInteractiveTransport(
	ctx context.Context,
	spec sessionRunSpec,
	targetHop plan.HopSpec,
	nodeID string,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	resolved sesspriv.ResolvedInteractivePrivilege,
	streamPort ports.PrivilegedStreamPort,
	//xops:borrowed
	passBox *secret.SecretBox,
	emitter *sessplan.OperationEmitter,
	onConnected func() error,
) (execution.ExecutionOutcome, error) {
	localInteractive := s.cfg.Terminal != nil && s.cfg.Terminal.IsInteractive()
	decision := sessplan.ResolveTTYDecision(sessplan.TTYMode(spec.requestTTY), true, false, localInteractive)
	muxConn, leasePlan, prepErr := s.preparePrivilegedInteractiveTransport(ctx, spec.plan, targetHop, forwardAgent, decision.RequestPTY)
	if prepErr != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseDial, "mux_dial_failed", prepErr), prepErr
	}
	if muxConn != nil {
		defer func() { _ = muxConn.Close() }()
		if s.cfg.Gate.IsHalted() || s.cfg.Pool.IsHalted() {
			return sessplan.NotStartedOutcome(execution.StartPhaseAuthorize, "gate_halted", gate.ErrGateHalted), gate.ErrGateHalted
		}
		var channels ports.ActiveChannelSnapshotProvider
		if prov, ok := muxConn.(ports.ActiveChannelSnapshotProvider); ok {
			channels = prov
		}
		return s.runPrivilegedInteractiveOnOpener(ctx, muxConn, channels, spec, targetHop, nodeID, forwardAgent, decision, resolved, streamPort, passBox, emitter, onConnected)
	}
	var outcome execution.ExecutionOutcome
	var enteredLease bool
	leaseErr := s.cfg.Pool.WithLease(ctx, leasePlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		enteredLease = true
		if out, err := sesspriv.CheckLeaseDirectNativeTTY(leaseCtx, lease, decision.RequestPTY && targetHop.Transport().ControlPolicy().IsEnabled()); err != nil {
			outcome = out
			return err
		}
		var err error
		outcome, err = s.runPrivilegedInteractiveOnOpener(leaseCtx, lease, lease, spec, targetHop, nodeID, forwardAgent, decision, resolved, streamPort, passBox, emitter, onConnected)
		return err
	})
	if !enteredLease {
		return sessplan.NotStartedOutcome(execution.StartPhaseDial, "lease_failed", leaseErr), leaseErr
	}
	return outcome, leaseErr
}

// preparePrivilegedInteractiveTransport 在提权交互 PTY 模式下执行原生 OpenSSH ControlMaster 兼容预检：
// 若被动附着命中 DirectTTYRemoteSession（UsesDirectNativeTTY==true），ControlMaster=auto/autoask 关闭 muxConn
// 并经 WithoutLeafControlPolicy 回退至独立池租约；显式 ControlMaster=yes 或 -S 失败关闭返回 ports.ErrUnsupported。
func (s *Service) preparePrivilegedInteractiveTransport(
	ctx context.Context,
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	wantPTY bool,
) (ports.TransportConn, plan.SealedConnectionPlan, error) {
	muxConn, leasePlan, err := s.prepareSessionTransport(ctx, connPlan, targetHop, forwardAgent)
	if err != nil || muxConn == nil || !wantPTY {
		return muxConn, leasePlan, err
	}
	isDirect, pErr := sesspriv.ProbeOpenerDirectNativeTTY(ctx, muxConn)
	if pErr != nil {
		_ = muxConn.Close()
		return nil, connPlan, pErr
	}
	if !isDirect {
		return muxConn, leasePlan, nil
	}
	_ = muxConn.Close()
	eff := targetHop.Transport().ControlPolicy().EffectiveMaster()
	if eff == option.ControlMasterAuto || eff == option.ControlMasterAutoAsk {
		directPlan, dErr := connPlan.WithoutLeafControlPolicy()
		if dErr != nil {
			return nil, connPlan, dErr
		}
		return nil, directPlan, nil
	}
	return nil, connPlan, domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyUCSessPrivDirectTTYUnsupported)
}

func (s *Service) runPrivilegedInteractiveOnOpener(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	channels ports.ActiveChannelSnapshotProvider,
	spec sessionRunSpec,
	targetHop plan.HopSpec,
	hostLabel string,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	decision sessplan.TTYDecision,
	resolved sesspriv.ResolvedInteractivePrivilege,
	streamPort ports.PrivilegedStreamPort,
	//xops:borrowed
	passBox *secret.SecretBox,
	emitter *sessplan.OperationEmitter,
	onConnected func() error,
) (execution.ExecutionOutcome, error) {
	if onConnected != nil {
		if err := onConnected(); err != nil {
			return sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "local_command_failed", err), err
		}
	}
	privStreamReq, err := sesspriv.MaterializeInteractiveStreamRequest(ctx, s.cfg.ShellProbe, opener, resolved)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "privilege_auto_unavailable", err), err
	}
	termName := sessplan.ResolvePTYTerm(spec.term, s.cfg.Env)
	var initSize ports.TerminalSize
	if decision.RequestPTY && s.cfg.Terminal != nil {
		initSize, _ = s.cfg.Terminal.Size()
	}
	ptyOpt, err := sessplan.PrepareOptionalPTY(decision.RequestPTY, termName, initSize)
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_pty", err), err
	}
	sendEnv := sessplan.MergeSessionEnv(sessplan.FilterSendEnv(targetHop, s.cfg.Env), spec.extraEnv)
	escSpec := spec.escapeChar.OrElse(option.DefaultEscapeCharSpec())
	streams := ports.ExecStreams{PTY: ptyOpt, Env: sendEnv, ForwardAgent: forwardAgent}

	var escapedDisconnect bool
	rawCfg := sessrt.RawSessionConfig{
		TermName: termName, SendEnv: sendEnv, StderrDst: spec.stderr, Emitter: emitter, WantPTY: decision.RequestPTY,
		ForwardAgent: forwardAgent, EscapeChar: escSpec, EscapeHelpText: spec.escapeHelpText, HostLabel: hostLabel,
		OnStarted: spec.onStarted,
	}
	out, runErr := streamPort.WithPrivilegedStream(ctx, opener, privStreamReq, passBox, streams, func(cbCtx context.Context, stream ports.PrivilegedStreamHandle) error {
		return s.relayPreparedAndAwaitExit(cbCtx, channels, stream, decision.UseRawTerminal, rawCfg, spec, emitter, &escapedDisconnect)
	})
	if escapedDisconnect || errors.Is(runErr, sessplan.ErrEscapeDisconnected) {
		escOut, _ := execution.NewOutcomeCompleted(execution.NewExitCode(255), false)
		return escOut, nil
	}
	return sesspriv.ClassifyPrivilegeOutcome(ctx, out, runErr), runErr
}

// relayPreparedAndAwaitExit 在 WithPrivilegedStream 同步回调内完成交互中继并等待远端 exit-status 收敛：
// 中继在 stdout/stderr 收到 EOF 时即返回，此时 sshd 的 exit-status 控制帧可能尚未抵达，
// 显式等待 stream.Wait 可避免外层 teardown 提前中止 Wait 误报 OutcomeUnknown。
func (s *Service) relayPreparedAndAwaitExit(
	cbCtx context.Context,
	channels ports.ActiveChannelSnapshotProvider,
	//xops:borrowed
	stream ports.PrivilegedStreamHandle,
	useRawTerminal bool,
	rawCfg sessrt.RawSessionConfig,
	spec sessionRunSpec,
	emitter *sessplan.OperationEmitter,
	escapedDisconnect *bool,
) error {
	var rErr error
	if useRawTerminal {
		*escapedDisconnect, rErr = sessrt.RelayPreparedStream(cbCtx, channels, stream, s.cfg.Terminal, rawCfg)
		if *escapedDisconnect {
			_ = stream.Signal(context.WithoutCancel(cbCtx), "HUP")
			return sessplan.ErrEscapeDisconnected
		}
	} else {
		rErr = sessrt.RelayPreparedStreamIO(cbCtx, stream, spec.stdin, spec.stdout, spec.stderr, emitter, spec.onStarted)
	}
	if rErr != nil {
		return rErr
	}
	_, waitErr := stream.Wait(cbCtx)
	return waitErr
}
