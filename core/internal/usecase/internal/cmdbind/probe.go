package cmdbind

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

func NormalizeShellProbeResult(raw ports.ShellProbeResult, invalidErr error) (ports.ShellProbeResult, error) {
	if !raw.IsValid() || !raw.Dialect().IsValid() || !raw.Interpreter().IsValid() ||
		!raw.LaunchProfile().IsValid() || raw.Dialect() == execution.DialectUnknown ||
		(raw.ProbeStage() != 1 && raw.ProbeStage() != 2) {
		if invalidErr != nil {
			return algebraic.Zero[ports.ShellProbeResult](), domi18n.EF(invalidErr, domi18n.KeyCommonFieldInvalid,
				domi18n.Str("field", "probe_stage"), domi18n.Int("value", int(raw.ProbeStage())))
		}
		return algebraic.Zero[ports.ShellProbeResult](), domi18n.E(domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "probe_stage"), domi18n.Int("value", int(raw.ProbeStage())))
	}
	norm, err := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: raw.Dialect(), Interpreter: raw.Interpreter(), OSFamily: raw.OSFamily(),
		ProbeStage: raw.ProbeStage(), RawBanner: raw.RawBanner(),
	})
	if err != nil {
		return algebraic.Zero[ports.ShellProbeResult](), wrapSentinelIfSet(invalidErr, err)
	}
	return norm, nil
}

func ValidatePrivilegeOuterDialect(dialect execution.LaunchDialect, baseErr error) error {
	switch dialect {
	case execution.DialectUnknown, execution.DialectPOSIX, execution.DialectFish, execution.DialectCsh:
		return nil
	default:
		label := formatPrivDialectLabel(dialect)
		if baseErr != nil {
			return domi18n.WrapS(baseErr, ports.ErrUnsupported, domi18n.KeyExecutionPrivDialectUnsupported, domi18n.Str("dialect", label))
		}
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyExecutionPrivDialectUnsupported, domi18n.Str("dialect", label))
	}
}

func formatPrivDialectLabel(dialect execution.LaunchDialect) string {
	switch dialect {
	case execution.DialectCmd:
		return "Windows/cmd"
	case execution.DialectPowerShell:
		return "Windows/powershell"
	default:
		return dialect.String()
	}
}

func probeDialectOrShell(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
) (ports.ShellProbeResult, error) {
	if dp, ok := shellProbe.(ports.DialectProbePort); ok {
		return dp.ProbeDialect(ctx, opener)
	}
	return shellProbe.ProbeShell(ctx, opener)
}

func ProbePrivilegeOuterDialect(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
	invalidErr, probeInvalidErr error,
) (execution.LaunchDialect, error) {
	raw, err := probeDialectOrShell(ctx, shellProbe, opener)
	if err != nil {
		return execution.DialectUnknown, err
	}
	norm, err := NormalizeShellProbeResult(raw, probeInvalidErr)
	if err != nil {
		return execution.DialectUnknown, err
	}
	if err := ValidatePrivilegeOuterDialect(norm.Dialect(), invalidErr); err != nil {
		return norm.Dialect(), err
	}
	return norm.Dialect(), nil
}

func MaterializeOnOpener(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
	target Target,
	forPrivilege bool,
	invalidErr, probeInvalidErr error,
) (execution.CommandPlan, error) {
	if intent, pending := target.Intent(); pending {
		return bindPendingIntentOnOpener(ctx, shellProbe, opener, intent, forPrivilege, invalidErr, probeInvalidErr)
	}
	plan, ok := target.Plan()
	if !ok {
		return algebraic.Zero[execution.CommandPlan](), fieldValueInvalidErr(invalidErr, "CommandPlan")
	}
	if !forPrivilege {
		return plan, nil
	}
	return reprojectPrivilegePlanOnOpener(ctx, shellProbe, opener, plan, invalidErr, probeInvalidErr)
}

func bindPendingIntentOnOpener(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
	intent execution.CommandIntent,
	forPrivilege bool,
	invalidErr, probeInvalidErr error,
) (execution.CommandPlan, error) {
	if shellProbe == nil {
		bound, err := intent.Bind(execution.DefaultServerLaunchProfile())
		if err != nil {
			return algebraic.Zero[execution.CommandPlan](), wrapSentinelIfSet(invalidErr, err)
		}
		return bound, nil
	}
	var (
		raw ports.ShellProbeResult
		err error
	)
	if intent.Kind() == execution.PlanKindCommand {
		raw, err = probeDialectOrShell(ctx, shellProbe, opener)
	} else {
		raw, err = shellProbe.ProbeShell(ctx, opener)
	}
	if err != nil {
		return algebraic.Zero[execution.CommandPlan](), err
	}
	norm, err := NormalizeShellProbeResult(raw, probeInvalidErr)
	if err != nil {
		return algebraic.Zero[execution.CommandPlan](), err
	}
	if forPrivilege {
		if err := ValidatePrivilegeOuterDialect(norm.Dialect(), invalidErr); err != nil {
			return algebraic.Zero[execution.CommandPlan](), err
		}
	}
	prof := norm.LaunchProfile()
	if intent.Kind() == execution.PlanKindCommand {
		if prof, err = execution.NewLaunchProfile(execution.LaunchProfileSpec{
			Dialect: algebraic.Some(norm.Dialect()), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit,
		}); err != nil {
			return algebraic.Zero[execution.CommandPlan](), wrapSentinelIfSet(invalidErr, err)
		}
	}
	bound, err := intent.Bind(prof)
	if err != nil {
		return algebraic.Zero[execution.CommandPlan](), wrapSentinelIfSet(invalidErr, err)
	}
	return bound, nil
}

func reprojectPrivilegePlanOnOpener(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
	plan execution.CommandPlan,
	invalidErr, probeInvalidErr error,
) (execution.CommandPlan, error) {
	if err := ValidatePrivilegeOuterDialect(plan.Profile().Dialect(), invalidErr); err != nil {
		return algebraic.Zero[execution.CommandPlan](), err
	}
	if plan.Profile().Dialect() != execution.DialectUnknown || shellProbe == nil {
		return plan, nil
	}
	probed, err := ProbePrivilegeOuterDialect(ctx, shellProbe, opener, invalidErr, probeInvalidErr)
	if err != nil {
		return algebraic.Zero[execution.CommandPlan](), err
	}
	reproj, err := plan.WithOuterDialect(probed)
	if err != nil {
		return algebraic.Zero[execution.CommandPlan](), wrapSentinelIfSet(invalidErr, err)
	}
	return reproj, nil
}
