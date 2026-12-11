package sesspriv

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privprobe"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

func ProbePrivilegeOuterDialect(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
) (execution.LaunchDialect, error) {
	return cmdbind.ProbePrivilegeOuterDialect(ctx, shellProbe, opener, sessplan.ErrInvalidRequest, sessplan.ErrInvalidProbeResult)
}

func ProbeAutoPrivilegeOnLease(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
	hintDialect execution.LaunchDialect,
) (ports.PrivilegeMethod, execution.LaunchDialect, error) {
	return privprobe.ProbeShellAuto(ctx, shellProbe, opener, hintDialect, sessplan.ErrInvalidRequest, sessplan.ErrInvalidProbeResult)
}

func MaterializePrivilegeRequest(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
	resolved ResolvedPrivilegePlan,
) (ports.PrivilegeRequest, error) {
	cmd, err := cmdbind.MaterializeOnOpener(ctx, shellProbe, opener, resolved.Command, true, sessplan.ErrInvalidRequest, sessplan.ErrInvalidProbeResult)
	if err != nil {
		return algebraic.Zero[ports.PrivilegeRequest](), err
	}
	method := resolved.MethodSpec.Method()
	if resolved.MethodSpec.IsAuto() {
		var probedDialect execution.LaunchDialect
		method, probedDialect, err = ProbeAutoPrivilegeOnLease(ctx, shellProbe, opener, cmd.Profile().Dialect())
		if err != nil {
			return algebraic.Zero[ports.PrivilegeRequest](), err
		}
		if cmd, err = ReprojectPrivilegeOuterDialect(cmd, probedDialect); err != nil {
			return algebraic.Zero[ports.PrivilegeRequest](), err
		}
	}
	return ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: method, Command: cmd, TargetUser: resolved.TargetUser,
		NonInteractive: resolved.NonInteractive, Timeout: resolved.Timeout, PromptPattern: resolved.PromptPattern,
	})
}

func BuildCommandStreamRequest(privReq ports.PrivilegeRequest) (ports.PrivilegeStreamRequest, error) {
	return ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:         privReq.Method(),
		Mode:           ports.PrivilegeStreamModeCommand,
		TargetUser:     privReq.TargetUser(),
		NonInteractive: privReq.NonInteractive(),
		Timeout:        privReq.Timeout(),
		PromptPattern:  privReq.PromptPattern(),
		Command:        algebraic.Some(privReq.Command()),
		OuterDialect:   privReq.Command().Profile().Dialect(),
	})
}
