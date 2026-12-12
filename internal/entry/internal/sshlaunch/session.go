package sshlaunch

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type ExplicitSessionInput struct {
	RemoteCall                  engine.RemoteCall
	Policy                      algebraic.Option[option.EffectivePolicy]
	EffectiveEscapeChar         algebraic.Option[option.EscapeCharSpec]
	Subsystem                   string
	CommandArgs                 []string
	Stdin                       io.Reader
	Stdout                      io.Writer
	Stderr                      io.Writer
	RequestTTY                  engine.RequestTTYMode
	ExplicitForwardAgent        bool
	ExplicitForwardX11          bool
	ExecutePostAuthLocalCommand bool
	OnStarted                   func() error
	PrivilegePolicy             algebraic.Option[inventory.PrivilegePolicy]
	UseNodePrivilegeDefault     bool
	PrivilegeTargetUser         algebraic.Option[option.Username]
	PasswordRef                 algebraic.Option[secret.Ref]
	PromptMode                  engine.PrivilegePromptMode
	PrivilegeTimeout            algebraic.Option[algebraic.Duration]
	Localizer                   *i18n.Localizer
}

type InteractiveTakeoverInput struct {
	TargetSpec string
	NodeID     string
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer
	Localizer  *i18n.Localizer
}

func RenderEscapeHelp(loc *i18n.Localizer, spec option.EscapeCharSpec) string {
	if spec.IsDisabled() {
		return ""
	}
	esc := spec.String()
	if esc == "" {
		esc = "~"
	}
	if loc == nil || !loc.IsValid() {
		if def, err := i18n.DefaultLocalizer(); err == nil && def.IsValid() {
			loc = def
		}
	}
	if loc == nil || !loc.IsValid() {
		return ""
	}
	return loc.T(i18n.KeyCLISSHEscapeHelp, i18n.BoundStr("esc", esc))
}

func ResolveEscapeHelpText(
	loc *i18n.Localizer,
	effEsc algebraic.Option[option.EscapeCharSpec],
	cliOpts option.OptionLayer,
) string {
	if esc, ok := effEsc.Get(); ok {
		return RenderEscapeHelp(loc, esc)
	}
	if esc, ok := cliOpts.EscapeChar().Get(); ok {
		return RenderEscapeHelp(loc, esc)
	}
	return RenderEscapeHelp(loc, option.DefaultEscapeCharSpec())
}

func RunExplicitSession(ctx context.Context, runner any, in ExplicitSessionInput) (execution.ExecutionOutcome, error) {
	escHelp := ResolveEscapeHelpText(in.Localizer, in.EffectiveEscapeChar, in.RemoteCall.CLIOptions)
	if ec, ok := runner.(ExplicitSessionClient); ok {
		return ec.RunExplicitSSHSession(ctx, buildExplicitSessionRequest(in, escHelp))
	}
	if in.Subsystem != "" {
		sc, ok := runner.(SubsystemClient)
		if !ok {
			return nil, engine.ErrUnsupported
		}
		return sc.RunSubsystem(ctx, engine.SubsystemRequest{
			RemoteCall:           in.RemoteCall,
			Subsystem:            in.Subsystem,
			Stdin:                in.Stdin,
			Stdout:               in.Stdout,
			Stderr:               in.Stderr,
			RequestTTY:           in.RequestTTY,
			EscapeChar:           in.RemoteCall.CLIOptions.EscapeChar(),
			EscapeHelpText:       escHelp,
			ExplicitForwardAgent: in.ExplicitForwardAgent,
		})
	}
	if in.PrivilegePolicy.IsSome() || in.UseNodePrivilegeDefault {
		return nil, engine.ErrUnsupported
	}
	rc, ok := runner.(RunSSHClient)
	if !ok {
		return nil, engine.ErrUnsupported
	}
	return rc.RunSSH(ctx, engine.RunSSHRequest{
		Target:                      in.RemoteCall.Target,
		TargetSpec:                  in.RemoteCall.TargetSpec,
		CLIOptions:                  in.RemoteCall.CLIOptions,
		AllowDNSResolve:             true,
		AllowAdHocRules:             true,
		CommandArgs:                 in.CommandArgs,
		Stdin:                       in.Stdin,
		Stdout:                      in.Stdout,
		Stderr:                      in.Stderr,
		RequestTTY:                  in.RequestTTY,
		EscapeChar:                  in.RemoteCall.CLIOptions.EscapeChar(),
		EscapeHelpText:              escHelp,
		ExplicitForwardAgent:        in.ExplicitForwardAgent,
		ExplicitForwardX11:          in.ExplicitForwardX11,
		RememberMode:                in.RemoteCall.RememberMode,
		RememberAllowNonInteractive: in.RemoteCall.RememberAllowNonInteractive,
		RememberAlias:               in.RemoteCall.RememberAlias,
	})
}

func buildExplicitSessionRequest(in ExplicitSessionInput, escHelp string) engine.ExplicitSSHSessionRequest {
	return engine.ExplicitSSHSessionRequest{
		ExplicitCLI:                 true,
		Target:                      in.RemoteCall.Target,
		TargetSpec:                  in.RemoteCall.TargetSpec,
		CLIOptions:                  in.RemoteCall.CLIOptions,
		AllowDNSResolve:             true,
		AllowAdHocRules:             true,
		Policy:                      in.Policy,
		Subsystem:                   in.Subsystem,
		CommandArgs:                 in.CommandArgs,
		Stdin:                       in.Stdin,
		Stdout:                      in.Stdout,
		Stderr:                      in.Stderr,
		RequestTTY:                  in.RequestTTY,
		EscapeHelpText:              escHelp,
		ExplicitForwardAgent:        in.ExplicitForwardAgent,
		ExplicitForwardX11:          in.ExplicitForwardX11,
		ExecutePostAuthLocalCommand: in.ExecutePostAuthLocalCommand,
		OnStarted:                   in.OnStarted,
		PrivilegePolicy:             in.PrivilegePolicy,
		UseNodePrivilegeDefault:     in.UseNodePrivilegeDefault,
		PrivilegeTargetUser:         in.PrivilegeTargetUser,
		PasswordRef:                 in.PasswordRef,
		PromptMode:                  in.PromptMode,
		PrivilegeTimeout:            in.PrivilegeTimeout,
		RememberMode:                in.RemoteCall.RememberMode,
		RememberAllowNonInteractive: in.RemoteCall.RememberAllowNonInteractive,
		RememberAlias:               in.RemoteCall.RememberAlias,
	}
}

func RunInteractiveTakeover(
	ctx context.Context,
	client InteractiveSessionClient,
	in InteractiveTakeoverInput,
) (execution.ExecutionOutcome, error) {
	if client == nil {
		return nil, engine.ErrUnsupported
	}
	target := strings.TrimSpace(in.TargetSpec)
	if target == "" {
		target = strings.TrimSpace(in.NodeID)
	}
	return client.InteractiveSSH(ctx, engine.InteractiveSSHRequest{
		TargetSpec:      target,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
		Stdin:           in.Stdin,
		Stdout:          in.Stdout,
		Stderr:          in.Stderr,
		RequestTTY:      engine.RequestTTYAuto,
		EscapeChar:      algebraic.None[option.EscapeCharSpec](),
		EscapeHelpText:  RenderEscapeHelp(in.Localizer, option.DefaultEscapeCharSpec()),
	})
}
