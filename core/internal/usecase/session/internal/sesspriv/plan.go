package sesspriv

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// PrivilegePlanInput 封装提权执行请求的纯规划求解与校验输入（零 Service 运行态依赖）。
type PrivilegePlanInput struct {
	Privilege            ports.PrivilegeRequest
	Policy               algebraic.Option[inventory.PrivilegePolicy]
	Command              algebraic.Option[execution.CommandPlan]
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
	RequestTTY           sessplan.TTYMode
	HasStdin             bool
	HasVault             bool
	CanInteract          bool
}

// ResolvedPrivilegePlan 保存提权执行请求归一化后的不可变规划结果（支持具体三态与 method=auto）。
type ResolvedPrivilegePlan struct {
	Concrete       algebraic.Option[ports.PrivilegeRequest]
	IsAuto         bool
	MethodLabel    string
	Command        execution.CommandPlan
	TargetUser     algebraic.Option[option.Username]
	Timeout        algebraic.Option[algebraic.Duration]
	PromptPattern  algebraic.Option[string]
	NonInteractive bool
}

// ResolvePrivilegePlan 归一化具体 PrivilegeRequest 或节点 PrivilegePolicy（含 method=auto），
// 并完成 ForwardAgent 合法性/禁转策略、外层方言、脚本/TTY 互斥、LexicalScope 与口令来源的纯校验。
func ResolvePrivilegePlan(in PrivilegePlanInput) (ResolvedPrivilegePlan, error) {
	if err := validatePrivilegeForwardAgent(in.ForwardAgent, in.DisallowForwardAgent); err != nil {
		return ResolvedPrivilegePlan{}, err
	}
	resolved, err := buildResolvedPrivilegePlan(in)
	if err != nil {
		return ResolvedPrivilegePlan{}, err
	}
	if err := ValidatePrivilegeOuterDialect(resolved.Command.Profile().Dialect()); err != nil {
		return ResolvedPrivilegePlan{}, err
	}
	if err := sessplan.ValidateScriptTTY(resolved.Command, in.RequestTTY); err != nil {
		return ResolvedPrivilegePlan{}, err
	}
	if err := sessplan.ValidateScriptStdin(resolved.Command, in.HasStdin); err != nil {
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
	if pol, hasPol := in.Policy.Get(); hasPol && !pol.IsValid() {
		return ResolvedPrivilegePlan{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegePolicy"))
	}
	effCmd, err := sessplan.ResolveEffectiveCommand(in.Privilege.Command(), in.ExecutionOverride, in.NodeExecution, in.DefaultExecution)
	if err != nil {
		return ResolvedPrivilegePlan{}, err
	}
	priv := in.Privilege
	if !effCmd.Equal(in.Privilege.Command()) {
		if priv, err = ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
			Method: in.Privilege.Method(), Command: effCmd, TargetUser: in.Privilege.TargetUser(),
			NonInteractive: in.Privilege.NonInteractive(), Timeout: in.Privilege.Timeout(), PromptPattern: in.Privilege.PromptPattern(),
		}); err != nil {
			return ResolvedPrivilegePlan{}, domi18n.WrapSentinel(sessplan.ErrInvalidRequest, err)
		}
	}
	return ResolvedPrivilegePlan{
		Concrete: algebraic.Some(priv), MethodLabel: priv.Method().String(), Command: effCmd,
		TargetUser: priv.TargetUser(), Timeout: priv.Timeout(), PromptPattern: priv.PromptPattern(), NonInteractive: priv.NonInteractive(),
	}, nil
}

func resolvePolicyPrivilege(in PrivilegePlanInput, pol inventory.PrivilegePolicy) (ResolvedPrivilegePlan, error) {
	rawCmd, hasCmd := in.Command.Get()
	if !hasCmd || !rawCmd.IsValid() {
		return ResolvedPrivilegePlan{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "Command"))
	}
	effCmd, err := sessplan.ResolveEffectiveCommand(rawCmd, in.ExecutionOverride, in.NodeExecution, in.DefaultExecution)
	if err != nil {
		return ResolvedPrivilegePlan{}, err
	}
	if u, hasU := in.TargetUser.Get(); hasU && !u.IsValid() {
		return ResolvedPrivilegePlan{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetUser"))
	}
	if d, hasD := in.Timeout.Get(); hasD && !d.IsPositive() {
		return ResolvedPrivilegePlan{}, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "Timeout"))
	}
	method, isAuto, err := mapPrivilegePolicyMethod(pol.Method())
	if err != nil {
		return ResolvedPrivilegePlan{}, err
	}
	if isAuto {
		return ResolvedPrivilegePlan{
			IsAuto: true, MethodLabel: "auto", Command: effCmd, TargetUser: in.TargetUser,
			Timeout: in.Timeout, PromptPattern: pol.PromptPattern(), NonInteractive: pol.NonInteractive(),
		}, nil
	}
	priv, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: method, Command: effCmd, TargetUser: in.TargetUser,
		NonInteractive: pol.NonInteractive(), Timeout: in.Timeout, PromptPattern: pol.PromptPattern(),
	})
	if err != nil {
		return ResolvedPrivilegePlan{}, domi18n.WrapSentinel(sessplan.ErrInvalidRequest, err)
	}
	return ResolvedPrivilegePlan{
		Concrete: algebraic.Some(priv), MethodLabel: method.String(), Command: effCmd,
		TargetUser: in.TargetUser, Timeout: in.Timeout, PromptPattern: priv.PromptPattern(), NonInteractive: pol.NonInteractive(),
	}, nil
}

func mapPrivilegePolicyMethod(m inventory.PrivilegePolicyKind) (ports.PrivilegeMethod, bool, error) {
	switch m {
	case inventory.PrivilegePolicyNone:
		return ports.PrivilegeMethodInvalid, false, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "exec_privileged"), domi18n.Str("state", "privilege_none"))
	case inventory.PrivilegePolicySudo:
		return ports.PrivilegeMethodSudo, false, nil
	case inventory.PrivilegePolicySu:
		return ports.PrivilegeMethodSu, false, nil
	case inventory.PrivilegePolicyDoas:
		return ports.PrivilegeMethodDoas, false, nil
	case inventory.PrivilegePolicyAuto:
		return ports.PrivilegeMethodInvalid, true, nil
	default:
		return ports.PrivilegeMethodInvalid, false, domi18n.EF(sessplan.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegePolicy"))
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
