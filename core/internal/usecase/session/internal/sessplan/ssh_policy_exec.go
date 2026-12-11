package sessplan

import (
	"context"
	"errors"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

func BuildPolicyForwardBindOptions(pol option.EffectivePolicy) (ports.ForwardBindOptions, error) {
	opts, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          pol.GatewayPorts(),
		StreamLocalBindUnlink: algebraic.Some(pol.StreamLocalBindUnlink()),
		StreamLocalBindMask:   algebraic.Some(pol.StreamLocalBindMask()),
		AddressFamily:         pol.AddressFamily(),
	})
	if err != nil {
		return algebraic.Zero[ports.ForwardBindOptions](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return opts, nil
}

func IsHardForwardActivationError(err error) bool {
	if gate.IsGateError(err) {
		return true
	}
	for _, target := range [...]error{
		context.Canceled,
		context.DeadlineExceeded,
		ports.ErrNilContext,
		ports.ErrAuthFailed,
		ports.ErrSignerUnavailable,
		ports.ErrHostKeyUnknown,
		ports.ErrHostKeyMismatch,
		ports.ErrHostKeyRevoked,
		ports.ErrVaultLocked,
		ports.ErrSecretNotFound,
		ports.ErrInteractionCanceled,
		ports.ErrInteractionUnavailable,
		ErrNilContext,
		ErrInvalidRequest,
		ErrServiceNotInitialized,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

func ValidateExplicitSessionType(st option.SessionTypeMode) error {
	switch st {
	case option.SessionTypeUnset, option.SessionTypeDefault, option.SessionTypeSubsystem:
		return nil
	case option.SessionTypeNone:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "start_session"), domi18n.Str("state", "session_type_none"))
	default:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SessionType"))
	}
}

func ResolveExplicitSSHCommand(
	explicitCmd algebraic.Option[execution.CommandPlan],
	policyRemoteCmd algebraic.Option[string],
	execOverride, nodeExec, defaultExec algebraic.Option[execution.LaunchProfile],
	ttyMode option.RequestTTYMode,
) (algebraic.Option[execution.CommandPlan], string, string, error) {
	if cmd, hasExplicit := explicitCmd.Get(); hasExplicit {
		effCmd, err := ResolveEffectiveCommand(cmd, execOverride, nodeExec, defaultExec)
		if err != nil {
			return algebraic.None[execution.CommandPlan](), "", "", err
		}
		if err := ValidateScriptTTY(effCmd, ttyMode); err != nil {
			return algebraic.None[execution.CommandPlan](), "", "", err
		}
		return algebraic.Some(effCmd), "exec", effCmd.RedactedSummary(), nil
	}
	if rcText, hasRC := policyRemoteCmd.Get(); hasRC {
		prof, err := ResolveLaunchProfile(ExecutionInheritanceSpec{
			CLI: execOverride, Node: nodeExec, Global: defaultExec,
		})
		if err != nil {
			return algebraic.None[execution.CommandPlan](), "", "", err
		}
		cmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
			Kind: execution.PlanKindCommand, Profile: prof, Command: rcText,
		})
		if err != nil {
			return algebraic.None[execution.CommandPlan](), "", "", domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
		return algebraic.Some(cmd), "remote_command", cmd.RedactedSummary(), nil
	}
	return algebraic.None[execution.CommandPlan](), "shell", "interactive shell", nil
}

func ResolveExplicitSubsystemName(subsystem string, explicitCmd algebraic.Option[execution.CommandPlan], policyRC algebraic.Option[string]) (string, error) {
	name := strings.TrimSpace(subsystem)
	if name == "" {
		if cmd, ok := explicitCmd.Get(); ok && cmd.Kind() == execution.PlanKindCommand {
			name = strings.TrimSpace(cmd.Command())
		}
	}
	if name == "" {
		if rc, ok := policyRC.Get(); ok {
			name = strings.TrimSpace(rc)
		}
	}
	if !IsValidSubsystemName(name) {
		return "", domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessSubsystemInvalid, domi18n.BoundStr("subsystem", name))
	}
	return name, nil
}

func CallOptionalHook(fn func() error) error {
	if fn == nil {
		return nil
	}
	return fn()
}
