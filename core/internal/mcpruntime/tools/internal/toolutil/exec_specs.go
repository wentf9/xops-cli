package toolutil

import (
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

type CommandPlanInput struct {
	Command        string
	WorkDir        string
	Env            map[string]string
	Timeout        algebraic.Option[algebraic.Duration]
	MaxOutputBytes uint64
	PTY            bool
}

func CompileCommandIntent(in CommandPlanInput) (execution.CommandIntent, error) {
	if strings.TrimSpace(in.Command) == "" {
		return algebraic.Zero[execution.CommandIntent](), fmt.Errorf("%w: command must not be empty", protocol.ErrInvalidParams)
	}
	var wdOpt algebraic.Option[pathalg.RemotePath]
	if in.WorkDir != "" {
		wd, err := ParseRemotePathParam("work_dir", in.WorkDir)
		if err != nil {
			return algebraic.Zero[execution.CommandIntent](), err
		}
		wdOpt = algebraic.Some(wd)
	}
	var maxOutOpt algebraic.Option[uint64]
	if in.MaxOutputBytes > 0 {
		maxOutOpt = algebraic.Some(in.MaxOutputBytes)
	}
	intent, err := execution.NewCommandIntent(execution.CommandIntentSpec{
		Kind:           execution.PlanKindCommand,
		Command:        in.Command,
		WorkDir:        wdOpt,
		Env:            in.Env,
		Timeout:        in.Timeout,
		MaxOutputBytes: maxOutOpt,
		PTY:            in.PTY,
	})
	if err != nil {
		return algebraic.Zero[execution.CommandIntent](), fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
	}
	return intent, nil
}

type PrivilegeInput struct {
	Command                  CommandPlanInput
	PrivilegeMethod          algebraic.Option[string]
	TargetUser               string
	NonInteractive           algebraic.Option[bool]
	PasswordRef              string
	NodePrivilege            algebraic.Option[inventory.PrivilegePolicy]
	NodePrivilegePasswordRef algebraic.Option[secret.Ref]
}

type CompiledPrivilegeSpec struct {
	Policy        algebraic.Option[inventory.PrivilegePolicy]
	CommandIntent algebraic.Option[execution.CommandIntent]
	TargetUser    algebraic.Option[option.Username]
	Timeout       algebraic.Option[algebraic.Duration]
	PasswordRef   algebraic.Option[secret.Ref]
}

func BuildPrivilegeReq(in PrivilegeInput) (CompiledPrivilegeSpec, error) {
	intent, err := CompileCommandIntent(in.Command)
	if err != nil {
		return CompiledPrivilegeSpec{}, err
	}
	targetUser, err := parseOptionalTargetUser(in.TargetUser)
	if err != nil {
		return CompiledPrivilegeSpec{}, err
	}
	pwRef, err := resolvePrivilegePasswordRef(in.PasswordRef, in.NodePrivilegePasswordRef)
	if err != nil {
		return CompiledPrivilegeSpec{}, err
	}
	pol, err := compilePrivilegePolicy(in.PrivilegeMethod, in.NonInteractive, in.NodePrivilege)
	if err != nil {
		return CompiledPrivilegeSpec{}, err
	}
	return CompiledPrivilegeSpec{
		Policy: algebraic.Some(pol), CommandIntent: algebraic.Some(intent),
		TargetUser: targetUser, Timeout: in.Command.Timeout, PasswordRef: pwRef,
	}, nil
}

type CompiledBatchPrivilegeSpec struct {
	Privilege   algebraic.Option[inventory.PrivilegePolicy]
	TargetUser  algebraic.Option[option.Username]
	PasswordRef algebraic.Option[secret.Ref]
}

func BuildBatchPrivilegeSpec(
	methodOpt algebraic.Option[string],
	targetUserRaw string,
	nonInteractiveOpt algebraic.Option[bool],
	passwordRefRaw string,
) (CompiledBatchPrivilegeSpec, error) {
	rawMethod, hasMethod := methodOpt.Get()
	if !hasMethod {
		if targetUserRaw != "" || passwordRefRaw != "" || nonInteractiveOpt.IsSome() {
			return CompiledBatchPrivilegeSpec{}, fmt.Errorf("%w: privilege_method is required", protocol.ErrInvalidParams)
		}
		nonePol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})
		if err != nil {
			return CompiledBatchPrivilegeSpec{}, fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
		}
		return CompiledBatchPrivilegeSpec{Privilege: algebraic.Some(nonePol)}, nil
	}
	kind, err := parseActiveBatchPrivilegeKind(rawMethod)
	if err != nil {
		return CompiledBatchPrivilegeSpec{}, err
	}
	targetUser, err := parseOptionalTargetUser(targetUserRaw)
	if err != nil {
		return CompiledBatchPrivilegeSpec{}, err
	}
	pwRef, err := resolvePrivilegePasswordRef(passwordRefRaw, algebraic.None[secret.Ref]())
	if err != nil {
		return CompiledBatchPrivilegeSpec{}, err
	}
	pol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: kind, NonInteractive: nonInteractiveOpt.OrElse(false),
	})
	if err != nil {
		return CompiledBatchPrivilegeSpec{}, fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
	}
	return CompiledBatchPrivilegeSpec{Privilege: algebraic.Some(pol), TargetUser: targetUser, PasswordRef: pwRef}, nil
}

func parseActiveBatchPrivilegeKind(raw string) (inventory.PrivilegePolicyKind, error) {
	if raw == "auto" {
		return inventory.PrivilegePolicyAuto, nil
	}
	method, err := ports.ParsePrivilegeMethod(raw)
	if err != nil {
		return inventory.PrivilegePolicyInvalid, fmt.Errorf("%w: privilege_method is invalid: %w", protocol.ErrInvalidParams, err)
	}
	return concretePrivilegePolicyKind(method), nil
}

func concretePrivilegePolicyKind(m ports.PrivilegeMethod) inventory.PrivilegePolicyKind {
	switch m {
	case ports.PrivilegeMethodSudo:
		return inventory.PrivilegePolicySudo
	case ports.PrivilegeMethodSu:
		return inventory.PrivilegePolicySu
	case ports.PrivilegeMethodDoas:
		return inventory.PrivilegePolicyDoas
	default:
		return inventory.PrivilegePolicyInvalid
	}
}

func parseOptionalTargetUser(raw string) (algebraic.Option[option.Username], error) {
	if raw == "" {
		return algebraic.None[option.Username](), nil
	}
	u, err := option.ParseUsername(raw)
	if err != nil {
		return algebraic.None[option.Username](), fmt.Errorf("%w: target_user is invalid: %w", protocol.ErrInvalidParams, err)
	}
	return algebraic.Some(u), nil
}

func resolvePrivilegePasswordRef(explicit string, nodeFallback algebraic.Option[secret.Ref]) (algebraic.Option[secret.Ref], error) {
	var reqRef algebraic.Option[secret.Ref]
	if explicit != "" {
		ref, err := secret.ParseRef(explicit)
		if err != nil {
			return algebraic.None[secret.Ref](), fmt.Errorf("%w: password_ref is invalid: %w", protocol.ErrInvalidParams, err)
		}
		reqRef = algebraic.Some(ref)
	}
	return ports.ResolveEffectivePrivilegePasswordRef(reqRef, ports.PrivilegePromptDeny, nodeFallback), nil
}

func compilePrivilegePolicy(
	methodOpt algebraic.Option[string],
	nonInteractiveOpt algebraic.Option[bool],
	nodePrivOpt algebraic.Option[inventory.PrivilegePolicy],
) (inventory.PrivilegePolicy, error) {
	rawMethod, hasMethod := methodOpt.Get()
	if !hasMethod {
		return compileInheritedPrivilegePolicy(nonInteractiveOpt, nodePrivOpt)
	}
	if rawMethod == "auto" {
		return compileAutoPrivilegePolicy(nonInteractiveOpt, nodePrivOpt)
	}
	method, err := ports.ParsePrivilegeMethod(rawMethod)
	if err != nil {
		return algebraic.Zero[inventory.PrivilegePolicy](), fmt.Errorf("%w: privilege_method is invalid: %w", protocol.ErrInvalidParams, err)
	}
	pol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: concretePrivilegePolicyKind(method), NonInteractive: nonInteractiveOpt.OrElse(false),
	})
	if err != nil {
		return algebraic.Zero[inventory.PrivilegePolicy](), fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
	}
	return pol, nil
}

func compileInheritedPrivilegePolicy(
	nonInteractiveOpt algebraic.Option[bool],
	nodePrivOpt algebraic.Option[inventory.PrivilegePolicy],
) (inventory.PrivilegePolicy, error) {
	nodePol, hasNodePol := nodePrivOpt.Get()
	if !hasNodePol || !nodePol.IsValid() {
		return algebraic.Zero[inventory.PrivilegePolicy](), fmt.Errorf("%w: privilege_method is required", protocol.ErrInvalidParams)
	}
	if nonInt, hasNonInt := nonInteractiveOpt.Get(); hasNonInt && nonInt != nodePol.NonInteractive() {
		effPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
			Method: nodePol.Method(), NonInteractive: nonInt, PromptPattern: nodePol.PromptPattern(),
		})
		if err != nil {
			return algebraic.Zero[inventory.PrivilegePolicy](), fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
		}
		return effPol, nil
	}
	return nodePol, nil
}

func compileAutoPrivilegePolicy(
	nonInteractiveOpt algebraic.Option[bool],
	nodePrivOpt algebraic.Option[inventory.PrivilegePolicy],
) (inventory.PrivilegePolicy, error) {
	nonInteractive := false
	if v, ok := nonInteractiveOpt.Get(); ok {
		nonInteractive = v
	} else if np, ok := nodePrivOpt.Get(); ok && np.IsValid() && np.Method() == inventory.PrivilegePolicyAuto {
		nonInteractive = np.NonInteractive()
	}
	pol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicyAuto, NonInteractive: nonInteractive,
	})
	if err != nil {
		return algebraic.Zero[inventory.PrivilegePolicy](), fmt.Errorf("%w: %w", protocol.ErrInvalidParams, err)
	}
	return pol, nil
}

func EncodeExecResult(nodeID string, out execution.ExecutionOutcome, stdout, stderr *BoundedBuffer) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		NodeID    string      `json:"node_id"`
		Outcome   OutcomeJSON `json:"outcome"`
		Stdout    string      `json:"stdout"`
		Stderr    string      `json:"stderr"`
		Truncated bool        `json:"truncated"`
	}{nodeID, OutcomeJSON{Outcome: out}, stdout.String(), stderr.String(), stdout.Truncated() || stderr.Truncated()})
}
