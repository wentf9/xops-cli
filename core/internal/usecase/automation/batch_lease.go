package automation

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

func (s *Service) execCommandWithLease(
	ctx context.Context,
	connPlan plan.SealedConnectionPlan,
	target cmdbind.Target,
	authBinding security.OperationBinding,
	verifyWorkDir bool,
	stdout, stderr io.Writer,
) (execution.ExecutionOutcome, error) {
	targetHop, ok := connPlan.Target()
	if !ok {
		err := domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "target_hop"))
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_plan", err), err
	}
	var outcome execution.ExecutionOutcome
	var enteredLease, started bool
	leaseErr := s.pool.WithLease(ctx, connPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		enteredLease = true
		var err error
		outcome, started, err = s.runCommandInLease(leaseCtx, lease, targetHop, target, authBinding, verifyWorkDir, stdout, stderr)
		return err
	})
	if !enteredLease {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseDial, "lease_failed", leaseErr), leaseErr
	}
	if outcome == nil || !outcome.IsValid() {
		if started {
			return autoplan.ClassifyPostStartOutcome(ctx, nil, leaseErr), leaseErr
		}
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseSessionOpen, "prestart_failed", leaseErr), leaseErr
	}
	return outcome, leaseErr
}

func (s *Service) runCommandInLease(
	ctx context.Context,
	lease *pool.Lease,
	targetHop plan.HopSpec,
	target cmdbind.Target,
	authBinding security.OperationBinding,
	verifyWorkDir bool,
	stdout, stderr io.Writer,
) (execution.ExecutionOutcome, bool, error) {
	if err := verifyCommandWorkDirInLease(ctx, lease, authBinding, verifyWorkDir, target.WorkDir()); err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseAuthorize, "workdir_scope_escalated", err), false, err
	}
	cmd, err := cmdbind.MaterializeOnOpener(ctx, s.shellProbe, lease, target, false, ErrInvalidRequest, ErrInvalidRequest)
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseSessionOpen, "intent_bind_failed", err), false, err
	}
	sess, err := lease.OpenSession(ctx)
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseSessionOpen, "open_session_failed", err), false, err
	}
	defer func() { _ = sess.Close() }()
	if err := sess.Start(ctx, cmd, ports.ExecStreams{Stdin: nil, Stdout: stdout, Stderr: stderr, Env: autoplan.FilterSendEnv(targetHop, s.env)}); err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseRequestRejected, "session_start_failed", err), false, err
	}
	waitOut, waitErr := sess.Wait(ctx)
	return autoplan.ClassifyPostStartOutcome(ctx, waitOut, waitErr), true, waitErr
}

func verifyCommandWorkDirInLease(
	ctx context.Context,
	lease *pool.Lease,
	binding security.OperationBinding,
	enforce bool,
	wdOpt algebraic.Option[pathalg.RemotePath],
) error {
	wd, hasWD := wdOpt.Get()
	if !enforce || !hasWD || !wd.IsValid() {
		return nil
	}
	rfs, err := lease.OpenRemoteFS(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rfs.Close() }()
	return remotecanon.VerifyPathAuthorized(ctx, true, rfs, binding, wd, autoCanonSentinels())
}
