package sesspriv

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

type PrivilegePlanInput struct {
	Privilege            ports.PrivilegeRequest
	Policy               algebraic.Option[inventory.PrivilegePolicy]
	Command              algebraic.Option[execution.CommandPlan]
	CommandIntent        algebraic.Option[execution.CommandIntent]
	WorkDir              algebraic.Option[pathalg.RemotePath]
	TargetUser           algebraic.Option[option.Username]
	Timeout              algebraic.Option[algebraic.Duration]
	NodeExecution        algebraic.Option[execution.LaunchProfile]
	ExecutionOverride    algebraic.Option[execution.LaunchProfile]
	DefaultExecution     algebraic.Option[execution.LaunchProfile]
	PasswordRef          algebraic.Option[secret.Ref]
	PromptMode           ports.PrivilegePromptMode
	LexicalScope         algebraic.Option[security.ScopeSnapshot]
	ForwardAgent         algebraic.Option[inventory.AgentSpec]
	DisallowForwardAgent bool
	ForwardX11           algebraic.Option[ports.X11ForwardSpec]
	DisallowForwardX11   bool
	RequestTTY           option.RequestTTYMode
	HasStdin             bool
	HasVault             bool
	CanInteract          bool
	HasShellProbe        bool
}

type PrivilegeMethodSpec struct {
	auto   bool
	method ports.PrivilegeMethod
}

func AutoPrivilegeMethodSpec() PrivilegeMethodSpec { return PrivilegeMethodSpec{auto: true} }

func ConcretePrivilegeMethodSpec(m ports.PrivilegeMethod) PrivilegeMethodSpec {
	return PrivilegeMethodSpec{method: m}
}

func (s PrivilegeMethodSpec) IsAuto() bool                  { return s.auto }
func (s PrivilegeMethodSpec) Method() ports.PrivilegeMethod { return s.method }
func (s PrivilegeMethodSpec) IsValid() bool                 { return s.auto != s.method.IsValid() }
func (s PrivilegeMethodSpec) Label() string {
	if s.auto {
		return "auto"
	}
	return s.method.String()
}
func (s PrivilegeMethodSpec) AllowsLoginFallback() bool {
	return s.auto || privpass.MethodAllowsLoginFallback(s.method)
}

type ResolvedPrivilegePlan struct {
	MethodSpec     PrivilegeMethodSpec
	Command        cmdbind.Target
	TargetUser     algebraic.Option[option.Username]
	Timeout        algebraic.Option[algebraic.Duration]
	PromptPattern  algebraic.Option[string]
	NonInteractive bool
}

func (r ResolvedPrivilegePlan) MethodLabel() string { return r.MethodSpec.Label() }

func (r ResolvedPrivilegePlan) CommandDigest() (security.Digest, error) {
	return r.Command.Digest(sessplan.ErrInvalidRequest)
}

func (r ResolvedPrivilegePlan) CommandPTY() bool { return r.Command.PTY() }

func (r ResolvedPrivilegePlan) AllowsLoginFallback() bool {
	return r.MethodSpec.AllowsLoginFallback()
}

func ResolvePrivilegePlan(in PrivilegePlanInput) (ResolvedPrivilegePlan, error) {
	if err := validatePrivilegeForwardAgent(in.ForwardAgent, in.DisallowForwardAgent); err != nil {
		return ResolvedPrivilegePlan{}, err
	}
	if err := validatePrivilegeForwardX11(in.ForwardX11, in.DisallowForwardX11); err != nil {
		return ResolvedPrivilegePlan{}, err
	}
	resolved, err := buildResolvedPrivilegePlan(in)
	if err != nil {
		return ResolvedPrivilegePlan{}, err
	}
	if err := validateResolvedPrivilegeCommand(resolved, in.RequestTTY, in.HasStdin); err != nil {
		return ResolvedPrivilegePlan{}, err
	}
	if lex, ok := in.LexicalScope.Get(); ok && !lex.IsValid() {
		return ResolvedPrivilegePlan{}, domi18n.WrapSentinel(sessplan.ErrEscalationScopeChanged, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "LexicalScope")))
	}
	if err := validatePrivilegeSecretSource(in.PasswordRef, in.PromptMode, resolved.NonInteractive, in.HasVault, in.CanInteract); err != nil {
		return ResolvedPrivilegePlan{}, err
	}
	return resolved, nil
}

func validateResolvedPrivilegeCommand(resolved ResolvedPrivilegePlan, reqTTY option.RequestTTYMode, hasStdin bool) error {
	if !resolved.Command.IsValid() {
		return domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CommandPlan"))
	}
	if plan, bound := resolved.Command.Plan(); bound {
		if err := ValidatePrivilegeOuterDialect(plan.Profile().Dialect()); err != nil {
			return err
		}
	}
	if err := sessplan.ValidateScriptKindTTY(resolved.Command.Kind(), resolved.Command.PTY(), reqTTY); err != nil {
		return err
	}
	return sessplan.ValidateScriptKindStdin(resolved.Command.Kind(), hasStdin)
}

func buildResolvedPrivilegePlan(in PrivilegePlanInput) (ResolvedPrivilegePlan, error) {
	if in.Privilege.IsValid() {
		return resolveExplicitPrivilege(in)
	}
	pol, hasPol := in.Policy.Get()
	if !hasPol {
		return ResolvedPrivilegePlan{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegeRequest"))
	}
	if !pol.IsValid() {
		return ResolvedPrivilegePlan{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegePolicy"))
	}
	return resolvePolicyPrivilege(in, pol)
}

func resolveExplicitPrivilege(in PrivilegePlanInput) (ResolvedPrivilegePlan, error) {
	if in.Command.IsSome() {
		return ResolvedPrivilegePlan{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "Privilege"), domi18n.Str("second", "Command"))
	}
	if in.CommandIntent.IsSome() {
		return ResolvedPrivilegePlan{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "Privilege"), domi18n.Str("second", "CommandIntent"))
	}
	if in.TargetUser.IsSome() {
		return ResolvedPrivilegePlan{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "Privilege"), domi18n.Str("second", "TargetUser"))
	}
	if in.Timeout.IsSome() {
		return ResolvedPrivilegePlan{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "Privilege"), domi18n.Str("second", "Timeout"))
	}
	if pol, hasPol := in.Policy.Get(); hasPol {
		if !pol.IsValid() {
			return ResolvedPrivilegePlan{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegePolicy"))
		}
		if pol.Method() == inventory.PrivilegePolicyNone {
			return ResolvedPrivilegePlan{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "exec_privileged"), domi18n.Str("state", "privilege_none"))
		}
	}
	target, err := sessplan.ResolveEffectiveCommandWithWorkDir(
		in.Privilege.Command(), algebraic.None[execution.CommandIntent](), in.WorkDir,
		in.ExecutionOverride, in.NodeExecution, in.DefaultExecution, in.HasShellProbe,
	)
	if err != nil {
		return ResolvedPrivilegePlan{}, err
	}
	return ResolvedPrivilegePlan{
		MethodSpec: ConcretePrivilegeMethodSpec(in.Privilege.Method()), Command: target,
		TargetUser: in.Privilege.TargetUser(), Timeout: in.Privilege.Timeout(),
		PromptPattern: in.Privilege.PromptPattern(), NonInteractive: in.Privilege.NonInteractive(),
	}, nil
}

func resolvePolicyPrivilege(in PrivilegePlanInput, pol inventory.PrivilegePolicy) (ResolvedPrivilegePlan, error) {
	target, err := resolvePolicyCommandOrIntent(in)
	if err != nil {
		return ResolvedPrivilegePlan{}, err
	}
	if u, hasU := in.TargetUser.Get(); hasU && !u.IsValid() {
		return ResolvedPrivilegePlan{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetUser"))
	}
	if d, hasD := in.Timeout.Get(); hasD && !d.IsPositive() {
		return ResolvedPrivilegePlan{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "Timeout"))
	}
	methodSpec, err := mapPrivilegePolicyMethod(pol.Method())
	if err != nil {
		return ResolvedPrivilegePlan{}, err
	}
	if err := validatePolicyPrivilegePreApproval(methodSpec, in.TargetUser, in.Timeout, pol.NonInteractive(), pol.PromptPattern()); err != nil {
		return ResolvedPrivilegePlan{}, err
	}
	if !methodSpec.IsAuto() {
		if boundPlan, ok := target.Plan(); ok {
			if _, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
				Method: methodSpec.Method(), Command: boundPlan, TargetUser: in.TargetUser,
				NonInteractive: pol.NonInteractive(), Timeout: in.Timeout, PromptPattern: pol.PromptPattern(),
			}); err != nil {
				return ResolvedPrivilegePlan{}, domi18n.WrapSentinel(sessplan.ErrInvalidRequest, err)
			}
		}
	}
	return ResolvedPrivilegePlan{
		MethodSpec: methodSpec, Command: target,
		TargetUser: in.TargetUser, Timeout: in.Timeout,
		PromptPattern: pol.PromptPattern(), NonInteractive: pol.NonInteractive(),
	}, nil
}

// Validate method/prompt_pattern/target_user/timeout against ports rules before approval even for auto or unbound CommandIntent.
func validatePolicyPrivilegePreApproval(
	methodSpec PrivilegeMethodSpec,
	targetUser algebraic.Option[option.Username],
	timeout algebraic.Option[algebraic.Duration],
	nonInteractive bool,
	promptPattern algebraic.Option[string],
) error {
	if methodSpec.IsAuto() {
		if promptPattern.IsSome() {
			return domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "auto"), domi18n.Str("second", "prompt_pattern"))
		}
		return nil
	}
	if _, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         methodSpec.Method(),
		Mode:           ports.PrivilegeStreamModeInteractiveShell,
		TargetUser:     targetUser,
		NonInteractive: nonInteractive,
		Timeout:        timeout,
		PromptPattern:  promptPattern,
	}); err != nil {
		return domi18n.WrapSentinel(sessplan.ErrInvalidRequest, err)
	}
	return nil
}

func resolvePolicyCommandOrIntent(in PrivilegePlanInput) (cmdbind.Target, error) {
	if in.Command.IsSome() && in.CommandIntent.IsSome() {
		return algebraic.Zero[cmdbind.Target](), domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "Command"), domi18n.Str("second", "CommandIntent"))
	}
	if in.CommandIntent.IsSome() {
		return sessplan.ResolveEffectiveCommandWithWorkDir(
			algebraic.Zero[execution.CommandPlan](),
			in.CommandIntent,
			in.WorkDir,
			in.ExecutionOverride,
			in.NodeExecution,
			in.DefaultExecution,
			in.HasShellProbe,
		)
	}
	rawCmd, hasCmd := in.Command.Get()
	if !hasCmd || !rawCmd.IsValid() {
		return algebraic.Zero[cmdbind.Target](), domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "Command"))
	}
	return sessplan.ResolveEffectiveCommandWithWorkDir(rawCmd, algebraic.None[execution.CommandIntent](), in.WorkDir, in.ExecutionOverride, in.NodeExecution, in.DefaultExecution, in.HasShellProbe)
}

func mapPrivilegePolicyMethod(m inventory.PrivilegePolicyKind) (PrivilegeMethodSpec, error) {
	switch m {
	case inventory.PrivilegePolicyNone:
		return PrivilegeMethodSpec{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "exec_privileged"), domi18n.Str("state", "privilege_none"))
	case inventory.PrivilegePolicySudo:
		return ConcretePrivilegeMethodSpec(ports.PrivilegeMethodSudo), nil
	case inventory.PrivilegePolicySu:
		return ConcretePrivilegeMethodSpec(ports.PrivilegeMethodSu), nil
	case inventory.PrivilegePolicyDoas:
		return ConcretePrivilegeMethodSpec(ports.PrivilegeMethodDoas), nil
	case inventory.PrivilegePolicyAuto:
		return AutoPrivilegeMethodSpec(), nil
	default:
		return PrivilegeMethodSpec{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegePolicy"))
	}
}

func validatePrivilegeForwardAgent(faOpt algebraic.Option[inventory.AgentSpec], disallow bool) error {
	fa, ok := faOpt.Get()
	if !ok {
		return nil
	}
	if !fa.IsValid() || sessplan.IsDisabledAgentSpec(fa) {
		return domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ForwardAgent"))
	}
	if disallow {
		return domi18n.WrapS(sessplan.ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyUCSessForwardAgentDisallowed)
	}
	return nil
}

func validatePrivilegeForwardX11(fx11Opt algebraic.Option[ports.X11ForwardSpec], disallow bool) error {
	fx11, ok := fx11Opt.Get()
	if !ok {
		return nil
	}
	if !fx11.IsValid() {
		return domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ForwardX11"))
	}
	if disallow {
		return domi18n.WrapS(sessplan.ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyUCSessForwardX11Disallowed)
	}
	return nil
}

func validatePrivilegeSecretSource(passwordRef algebraic.Option[secret.Ref], promptMode ports.PrivilegePromptMode, nonInteractive, hasVault, canInteract bool) error {
	if !promptMode.IsZero() && !promptMode.IsValid() {
		return domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PromptMode"))
	}
	forcePrompt := promptMode == ports.PrivilegePromptForce
	ref, hasRef := passwordRef.Get()
	if (hasRef && !ref.IsValid()) || (hasRef && forcePrompt) || (forcePrompt && nonInteractive) {
		return domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "password_source"))
	}
	if !nonInteractive {
		if hasRef && !hasVault {
			return domi18n.EF(sessplan.ErrPortUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SecretVault"))
		}
		if !hasRef && forcePrompt && !canInteract {
			return domi18n.EF(ports.ErrInteractionUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "InteractionPort"))
		}
	}
	return nil
}
