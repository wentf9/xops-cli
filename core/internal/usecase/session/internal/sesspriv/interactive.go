package sesspriv

import (
	"context"
	"strconv"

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
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privprobe"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

type InteractivePrivilegeInput struct {
	Policy       algebraic.Option[inventory.PrivilegePolicy]
	TargetUser   algebraic.Option[option.Username]
	PasswordRef  algebraic.Option[secret.Ref]
	PromptMode   ports.PrivilegePromptMode
	Timeout      algebraic.Option[algebraic.Duration]
	OuterDialect execution.LaunchDialect
	HasVault     bool
	CanInteract  bool
}

type ResolvedInteractivePrivilege struct {
	Active         bool
	MethodSpec     PrivilegeMethodSpec
	TargetUser     algebraic.Option[option.Username]
	PasswordRef    algebraic.Option[secret.Ref]
	PromptMode     ports.PrivilegePromptMode
	PromptPattern  algebraic.Option[string]
	Timeout        algebraic.Option[algebraic.Duration]
	OuterDialect   execution.LaunchDialect
	NonInteractive bool
}

func ResolveInteractivePrivilege(in InteractivePrivilegeInput) (ResolvedInteractivePrivilege, error) {
	if !in.PromptMode.IsZero() && !in.PromptMode.IsValid() {
		return ResolvedInteractivePrivilege{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PromptMode"))
	}
	pol, hasPol := in.Policy.Get()
	if !hasPol {
		if in.TargetUser.IsSome() || in.PasswordRef.IsSome() || in.PromptMode == ports.PrivilegePromptForce || in.Timeout.IsSome() {
			return ResolvedInteractivePrivilege{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "PrivilegePolicy"))
		}
		return ResolvedInteractivePrivilege{}, nil
	}
	if !pol.IsValid() {
		return ResolvedInteractivePrivilege{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegePolicy"))
	}
	if pol.Method() == inventory.PrivilegePolicyNone {
		if in.TargetUser.IsSome() || in.PasswordRef.IsSome() || in.PromptMode == ports.PrivilegePromptForce || in.Timeout.IsSome() {
			return ResolvedInteractivePrivilege{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegePolicy"))
		}
		return ResolvedInteractivePrivilege{}, nil
	}
	return resolveActiveInteractivePrivilege(in, pol)
}

func resolveActiveInteractivePrivilege(in InteractivePrivilegeInput, pol inventory.PrivilegePolicy) (ResolvedInteractivePrivilege, error) {
	if u, ok := in.TargetUser.Get(); ok && !u.IsValid() {
		return ResolvedInteractivePrivilege{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegeTargetUser"))
	}
	if d, ok := in.Timeout.Get(); ok && !d.IsPositive() {
		return ResolvedInteractivePrivilege{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "PrivilegeTimeout"))
	}
	if err := validatePrivilegeSecretSource(in.PasswordRef, in.PromptMode, pol.NonInteractive(), in.HasVault, in.CanInteract); err != nil {
		return ResolvedInteractivePrivilege{}, err
	}
	methodSpec, err := mapPrivilegePolicyMethod(pol.Method())
	if err != nil {
		return ResolvedInteractivePrivilege{}, err
	}
	if err := validatePolicyPrivilegePreApproval(methodSpec, in.TargetUser, in.Timeout, pol.NonInteractive(), pol.PromptPattern()); err != nil {
		return ResolvedInteractivePrivilege{}, err
	}
	return ResolvedInteractivePrivilege{
		Active:         true,
		MethodSpec:     methodSpec,
		TargetUser:     in.TargetUser,
		PasswordRef:    in.PasswordRef,
		PromptMode:     in.PromptMode,
		PromptPattern:  pol.PromptPattern(),
		Timeout:        in.Timeout,
		OuterDialect:   in.OuterDialect,
		NonInteractive: pol.NonInteractive(),
	}, nil
}

func AppendInteractivePrivilegeParams(params map[string]string, res ResolvedInteractivePrivilege) {
	if !res.Active || params == nil {
		return
	}
	targetUser := "root"
	if u, ok := res.TargetUser.Get(); ok && u.IsValid() {
		targetUser = u.String()
	}
	params["privilege_method"] = res.MethodSpec.Label()
	params["target_user"] = targetUser
	params["non_interactive"] = strconv.FormatBool(res.NonInteractive)
	params["privilege_password_ref"] = formatPrivilegePasswordRef(res.PasswordRef)
	params["privilege_prompt_mode"] = res.PromptMode.BindingString()
	params["prompt_pattern"] = formatPrivilegePromptPattern(res.PromptPattern)
	params["privilege_timeout"] = formatPrivilegeTimeout(res.Timeout)
}

func BuildPrivilegedInteractiveGateReq(
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	nodeID string,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
	stream *events.OperationStream,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	forwardX11 sessplan.ForwardX11Resolution,
	resolved ResolvedInteractivePrivilege,
) (gate.GateRequest[security.CapExecute], error) {
	effRisk := security.EnforceMinRisk(security.RiskDangerous, risk)
	params := map[string]string{"user": targetHop.Username().String()}
	sessplan.AppendForwardAgentParams(params, forwardAgent)
	sessplan.AppendForwardX11Params(params, forwardX11)
	AppendInteractivePrivilegeParams(params, resolved)
	return sessplan.BuildGateReq[security.CapExecute](sessplan.GateReqInput{
		Plan: connPlan, TargetHop: targetHop, NodeID: nodeID, Action: "shell_privileged",
		Summary: resolved.MethodSpec.Label() + ": interactive shell", Risk: effRisk,
		Params: params, Approver: approver, Stream: stream,
	})
}

func MaterializeInteractiveStreamRequest(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
	res ResolvedInteractivePrivilege,
) (ports.PrivilegeStreamRequest, error) {
	method := res.MethodSpec.Method()
	outerDialect := res.OuterDialect
	if outerDialect != execution.DialectUnknown {
		if err := ValidatePrivilegeOuterDialect(outerDialect); err != nil {
			return algebraic.Zero[ports.PrivilegeStreamRequest](), err
		}
	}
	if res.MethodSpec.IsAuto() {
		probedMethod, probedDialect, err := privprobe.ProbeShellAuto(ctx, shellProbe, opener, outerDialect, sessplan.ErrInvalidRequest, sessplan.ErrInvalidProbeResult)
		if err != nil {
			return algebraic.Zero[ports.PrivilegeStreamRequest](), err
		}
		method, outerDialect = probedMethod, probedDialect
	} else if outerDialect == execution.DialectUnknown && shellProbe != nil {
		probed, err := ProbePrivilegeOuterDialect(ctx, shellProbe, opener)
		if err != nil {
			return algebraic.Zero[ports.PrivilegeStreamRequest](), err
		}
		outerDialect = probed
	}
	return ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         method,
		Mode:           ports.PrivilegeStreamModeInteractiveShell,
		TargetUser:     res.TargetUser,
		NonInteractive: res.NonInteractive,
		Timeout:        res.Timeout,
		PromptPattern:  res.PromptPattern,
		OuterDialect:   outerDialect,
	})
}

func FinalizePrestartPrivilegeOutcome(enteredPool, enteredLease bool, outcome execution.ExecutionOutcome, err error) (execution.ExecutionOutcome, error) {
	if outcome != nil && outcome.IsValid() {
		return outcome, err
	}
	phase, code := execution.StartPhaseAuthorize, "privilege_prestart_failed"
	if enteredPool && !enteredLease {
		phase, code = execution.StartPhaseDial, "lease_failed"
	}
	return sessplan.NotStartedOutcome(phase, code, err), err
}

func ProbeOpenerDirectNativeTTY(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
) (bool, error) {
	sess, err := opener.OpenSession(ctx)
	if err != nil {
		return false, err
	}
	direct := ports.UsesDirectNativeTTY(sess)
	_ = sess.Close()
	return direct, nil
}

func CheckLeaseDirectNativeTTY(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	needProbe bool,
) (execution.ExecutionOutcome, error) {
	if !needProbe {
		return nil, nil
	}
	direct, pErr := ProbeOpenerDirectNativeTTY(ctx, opener)
	if pErr != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseSessionOpen, "open_session_failed", pErr), pErr
	}
	if direct {
		uErr := domi18n.WrapS(sessplan.ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyUCSessPrivDirectTTYUnsupported)
		return sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "direct_native_tty_unsupported", uErr), uErr
	}
	return nil, nil
}

func LeafControlPolicyEnabled(leasePlan plan.SealedConnectionPlan) bool {
	leaf, ok := leasePlan.Target()
	return ok && leaf.Transport().ControlPolicy().IsEnabled()
}

func BuildVerifiedPrivilegeCallback(
	hook sessapi.VerifiedPrivilegeHook,
	nodeID string,
	targetUser algebraic.Option[option.Username],
) privpass.VerifiedSecretCallback {
	if hook == nil {
		return nil
	}
	return func(cbCtx context.Context, method ports.PrivilegeMethod, box *secret.SecretBox) error {
		return hook.OnVerifiedPrivilegeSecret(cbCtx, nodeID, method, targetUser, box)
	}
}
