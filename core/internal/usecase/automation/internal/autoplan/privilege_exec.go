package autoplan

import (
	"cmp"
	"context"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privprobe"
	"github.com/wentf9/xops-cli/core/ports"
)

func ProbeAutoPrivilegeMethod(ctx context.Context, opener ports.SessionOpener) (ports.PrivilegeMethod, error) {
	method, _, err := privprobe.ProbeShellAuto(ctx, nil, opener, execution.DialectUnknown, nil, nil)
	return method, err
}

func FinalizePrivilegedOutcome(
	ctx context.Context,
	outcome execution.ExecutionOutcome,
	runErr error,
	enteredPool, enteredLease, escalatorCalled bool,
) (execution.ExecutionOutcome, error) {
	if !escalatorCalled {
		err := cmp.Or(runErr, ctx.Err(), ports.ErrClosed)
		if outcome == nil || !outcome.IsValid() {
			phase, code := execution.StartPhaseRequestRejected, "privilege_prestart_failed"
			if enteredPool && !enteredLease {
				phase, code = execution.StartPhaseDial, "lease_failed"
			}
			outcome = MakeNotStartedOutcome(phase, code, err)
		}
		return outcome, err
	}
	if outcome == nil || !outcome.IsValid() {
		return ClassifyPrivilegeOutcome(ctx, nil, runErr), runErr
	}
	return outcome, runErr
}
