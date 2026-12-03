package automation

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// execCommandWithLease 在 pool.WithLease 作用域内执行单条不可变 CommandPlan，
// 严格执行 WorkDir 写/执行前 TOCTOU 复核，并精确区分 OutcomeNotStarted 与 OutcomeUnknown（严禁重试）。
func (s *Service) execCommandWithLease(ctx context.Context, connPlan plan.SealedConnectionPlan, cmd execution.CommandPlan, authBinding security.OperationBinding, verifyWorkDir bool, stdout, stderr io.Writer) (execution.ExecutionOutcome, error) {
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
		outcome, started, err = s.runCommandInLease(leaseCtx, lease, targetHop, cmd, authBinding, verifyWorkDir, stdout, stderr)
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

func (s *Service) runCommandInLease(ctx context.Context, lease *pool.Lease, targetHop plan.HopSpec, cmd execution.CommandPlan, authBinding security.OperationBinding, verifyWorkDir bool, stdout, stderr io.Writer) (execution.ExecutionOutcome, bool, error) {
	if err := verifyCommandWorkDirInLease(ctx, lease, authBinding, verifyWorkDir, cmd.WorkDir()); err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseAuthorize, "workdir_scope_escalated", err), false, err
	}
	sess, err := lease.OpenSession(ctx)
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseSessionOpen, "open_session_failed", err), false, err
	}
	defer func() { _ = sess.Close() }()
	// PlanKindScript 的脚本载荷由 ports.RemoteSession.Start 经 cmd.StdinPayload() 唯一投递一次，
	// 此处严禁经 streams.Stdin 重复传入，防止真实 SSH/Mux 传输层前置拼接造成脚本双发执行。
	if err := sess.Start(ctx, cmd, ports.ExecStreams{Stdin: nil, Stdout: stdout, Stderr: stderr, Env: autoplan.FilterSendEnv(targetHop, s.env)}); err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseRequestRejected, "session_start_failed", err), false, err
	}
	waitOut, waitErr := sess.Wait(ctx)
	return autoplan.ClassifyPostStartOutcome(ctx, waitOut, waitErr), true, waitErr
}

func verifyCommandWorkDirInLease(ctx context.Context, lease *pool.Lease, binding security.OperationBinding, enforce bool, wdOpt algebraic.Option[pathalg.RemotePath]) error {
	wd, hasWD := wdOpt.Get()
	if !enforce || !hasWD || !wd.IsValid() {
		return nil
	}
	rfs, err := lease.OpenRemoteFS(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rfs.Close() }()
	return autoplan.VerifyRemotePathAuthorized(ctx, true, rfs, binding, wd)
}

func (s *Service) writeNodeOutputsIfConfigured(
	outDirOpt algebraic.Option[pathalg.LocalDir],
	nodeID inventory.NodeID,
	stdout, stderr []byte,
) (algebraic.Option[pathalg.LocalRootedDest], algebraic.Option[pathalg.LocalRootedDest], error) {
	noneDest := algebraic.None[pathalg.LocalRootedDest]()
	outDir, hasOut := outDirOpt.Get()
	if !hasOut {
		return noneDest, noneDest, nil
	}
	// 加固定非保留前缀 "node-"，防止合法 NodeID（如 con/nul/aux/com1）触发 Windows 保留设备名拒绝。
	outDest, e1 := pathalg.ParseLocalRootedDest("node-" + nodeID.String() + ".stdout.log")
	errDest, e2 := pathalg.ParseLocalRootedDest("node-" + nodeID.String() + ".stderr.log")
	if err := autoplan.FirstErr(e1, e2); err != nil {
		return noneDest, noneDest, err
	}
	writeBytes := func(w io.Writer, data []byte) error {
		if len(data) == 0 {
			return nil
		}
		_, err := w.Write(data)
		return err
	}
	err := s.scopedFS.WithRoot(outDir, func(root ports.RootHandle) error {
		if wErr := root.AtomicReplace(outDest, defaultOutFilePerm, func(w io.Writer) error { return writeBytes(w, stdout) }); wErr != nil {
			return wErr
		}
		return root.AtomicReplace(errDest, defaultOutFilePerm, func(w io.Writer) error { return writeBytes(w, stderr) })
	})
	if err != nil {
		return noneDest, noneDest, err
	}
	return algebraic.Some(outDest), algebraic.Some(errDest), nil
}
