package automation

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	"github.com/wentf9/xops-cli/core/ports"
)

func (s *Service) validateBatchPrivilegePorts(req BatchExecRequest, targets []TargetNode, hasPrivilege bool) error {
	if !hasPrivilege {
		return nil
	}
	if s.escalator == nil {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegeEscalationPort"))
	}
	if autoplan.BatchNeedsVault(toTargetMetas(targets), req.Privilege, req.PrivilegePasswordRef) && s.vault == nil {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SecretVault"))
	}
	if req.PromptPrivilegePassword && (s.interaction == nil || !s.interaction.CanInteract()) {
		return domi18n.EF(ports.ErrInteractionUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "InteractionPort"))
	}
	return nil
}

// runBatchSequentialPrompt 在交互式 --prompt-password 模式下一次提示获取提权口令，
// 并在 PromptSecret 同步闭包内执行严格单协程顺序循环（0 n.Go），严守 SecretBox 单协程不变量与 linearlease。
func (s *Service) runBatchSequentialPrompt(
	ctx context.Context,
	req BatchExecRequest,
	jobs []batchJob,
	results []BatchNodeResult,
	maxOut uint64,
	authBinding security.OperationBinding,
	traceID security.TraceID,
	opID security.OperationID,
	cancelRun context.CancelCauseFunc,
) error {
	methodLabel := "privilege"
	if p, ok := req.Privilege.Get(); ok && p.IsValid() {
		methodLabel = p.Method().String()
	}
	tMsg := domi18n.NewMessage(domi18n.KeyInteractPrivilegeTitle)
	bMsg := domi18n.NewMessage(domi18n.KeyInteractPrivilegeBody, domi18n.BoundStr("method", methodLabel), domi18n.BoundStr("node", "batch"))
	promptReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title: tMsg.Canonical(), Prompt: bMsg.Canonical(), Subject: "batch",
		TitleMessage: algebraic.Some(tMsg), BodyMessage: algebraic.Some(bMsg),
	})
	if err != nil {
		return err
	}
	return s.interaction.PromptSecret(ctx, promptReq, func(passBox *secret.SecretBox) error {
		for _, job := range jobs {
			res := s.execBatchNodeWithPass(ctx, req, job, maxOut, authBinding, traceID, opID, passBox, true)
			results[job.index] = res
			if s.gate.IsHalted() {
				cancelRun(gate.ErrGateHalted)
				break
			}
			if req.FailFast && !res.Succeeded() {
				cancelRun(autoplan.FirstErr(res.err, ErrBatchFailed))
				break
			}
		}
		return nil
	})
}

func (s *Service) execBatchPrivilegedWithLease(
	ctx context.Context,
	req BatchExecRequest,
	target TargetNode,
	cmd execution.CommandPlan,
	policy inventory.PrivilegePolicy,
	authBinding security.OperationBinding,
	verifyWorkDir bool,
	stdout, stderr io.Writer,
	//xops:borrowed
	sharedPass *secret.SecretBox,
	useSharedPass bool,
) (execution.ExecutionOutcome, error) {
	targetHop, ok := target.plan.Target()
	if !ok {
		err := domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "target_hop"))
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_plan", err), err
	}
	if s.escalator == nil {
		err := domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegeEscalationPort"))
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "escalator_unavailable", err), err
	}
	if useSharedPass {
		return s.runBatchPrivilegedLeaseWithBox(ctx, req, target, targetHop, cmd, policy, sharedPass, authBinding, verifyWorkDir, stdout, stderr)
	}
	passRef := target.privilegePasswordRef
	if req.PrivilegePasswordRef.IsSome() {
		passRef = req.PrivilegePasswordRef
	}
	var outcome execution.ExecutionOutcome
	var enteredPool bool
	runErr := s.withBatchNodeVaultPassword(ctx, policy, passRef, func(passBox *secret.SecretBox) error {
		enteredPool = true
		var err error
		outcome, err = s.runBatchPrivilegedLeaseWithBox(ctx, req, target, targetHop, cmd, policy, passBox, authBinding, verifyWorkDir, stdout, stderr)
		return err
	})
	if !enteredPool {
		err := autoplan.FirstErr(runErr, ctx.Err(), ports.ErrClosed)
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseRequestRejected, "privilege_prestart_failed", err), err
	}
	return outcome, runErr
}

// withBatchNodeVaultPassword 在 pool.WithLease 外按节点或请求 PasswordRef 借用独立 *secret.SecretBox（0 明文消费）。
//
//xops:syncclosure
//xops:borrowed
func (s *Service) withBatchNodeVaultPassword(
	ctx context.Context,
	policy inventory.PrivilegePolicy,
	passRef algebraic.Option[secret.Ref],
	fn func(passBox *secret.SecretBox) error,
) error {
	if policy.NonInteractive() {
		return fn(nil)
	}
	if ref, hasRef := passRef.Get(); hasRef {
		if s.vault == nil {
			return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SecretVault"))
		}
		return s.vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error { return fn(box) })
	}
	return fn(nil)
}

func (s *Service) runBatchPrivilegedLeaseWithBox(
	ctx context.Context,
	req BatchExecRequest,
	target TargetNode,
	targetHop plan.HopSpec,
	cmd execution.CommandPlan,
	policy inventory.PrivilegePolicy,
	//xops:borrowed
	passBox *secret.SecretBox,
	authBinding security.OperationBinding,
	verifyWorkDir bool,
	stdout, stderr io.Writer,
) (execution.ExecutionOutcome, error) {
	var outcome execution.ExecutionOutcome
	var enteredLease, escalatorCalled bool
	leaseErr := s.pool.WithLease(ctx, target.plan, func(leaseCtx context.Context, lease *pool.Lease) error {
		enteredLease = true
		var err error
		outcome, escalatorCalled, err = s.runBatchPrivilegedInLease(
			leaseCtx, lease, req, targetHop, cmd, policy, passBox, authBinding, verifyWorkDir, stdout, stderr,
		)
		return err
	})
	return finalizePrivilegedOutcome(ctx, outcome, leaseErr, true, enteredLease, escalatorCalled)
}

func (s *Service) runBatchPrivilegedInLease(
	ctx context.Context,
	//xops:borrowed
	lease *pool.Lease,
	req BatchExecRequest,
	targetHop plan.HopSpec,
	cmd execution.CommandPlan,
	policy inventory.PrivilegePolicy,
	//xops:borrowed
	passBox *secret.SecretBox,
	authBinding security.OperationBinding,
	verifyWorkDir bool,
	stdout, stderr io.Writer,
) (execution.ExecutionOutcome, bool, error) {
	if err := verifyCommandWorkDirInLease(ctx, lease, authBinding, verifyWorkDir, cmd.WorkDir()); err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseAuthorize, "workdir_scope_escalated", err), false, err
	}
	reprojCmd, err := s.reprojectBatchPrivilegeDialect(ctx, lease, cmd)
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseSessionOpen, "privilege_dialect_failed", err), false, err
	}
	method, err := resolveBatchPrivilegeMethodInLease(ctx, lease, policy)
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseSessionOpen, "privilege_method_failed", err), false, err
	}
	privReq, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:         method,
		Command:        reprojCmd,
		TargetUser:     req.PrivilegeTargetUser,
		NonInteractive: policy.NonInteractive(),
		Timeout:        reprojCmd.Timeout(),
		PromptPattern:  policy.PromptPattern(),
	})
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_privilege_request", err), false, err
	}
	streams := ports.ExecStreams{
		Stdout: stdout,
		Stderr: stderr,
		Env:    autoplan.FilterSendEnv(targetHop, s.env),
	}
	out, runErr := s.escalator.RunPrivileged(ctx, lease, privReq, passBox, streams)
	return autoplan.ClassifyPrivilegeOutcome(ctx, out, runErr), true, runErr
}

func (s *Service) reprojectBatchPrivilegeDialect(
	ctx context.Context,
	//xops:borrowed
	lease *pool.Lease,
	cmd execution.CommandPlan,
) (execution.CommandPlan, error) {
	if autoplan.IsUnsupportedPrivilegeDialect(cmd.Profile().Dialect()) {
		return autoplan.ZeroVal[execution.CommandPlan](), domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_dialect"))
	}
	if cmd.Profile().Dialect() != execution.DialectUnknown || s.shellProbe == nil {
		return cmd, nil
	}
	res, err := s.shellProbe.ProbeShell(ctx, lease)
	if err != nil {
		return autoplan.ZeroVal[execution.CommandPlan](), err
	}
	if !res.IsValid() || !res.Dialect().IsValid() || res.Dialect() == execution.DialectUnknown {
		return autoplan.ZeroVal[execution.CommandPlan](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "shell_probe_result"))
	}
	if autoplan.IsUnsupportedPrivilegeDialect(res.Dialect()) {
		return autoplan.ZeroVal[execution.CommandPlan](), domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_dialect"))
	}
	reproj, err := cmd.WithOuterDialect(res.Dialect())
	if err != nil {
		return autoplan.ZeroVal[execution.CommandPlan](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return reproj, nil
}

func resolveBatchPrivilegeMethodInLease(
	ctx context.Context,
	//xops:borrowed
	lease *pool.Lease,
	policy inventory.PrivilegePolicy,
) (ports.PrivilegeMethod, error) {
	if m, ok := autoplan.MapConcretePrivilegeMethod(policy.Method()); ok {
		return m, nil
	}
	if policy.Method() != inventory.PrivilegePolicyAuto {
		return ports.PrivilegeMethodInvalid, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege.method"))
	}
	return probePlaybookAutoPrivilege(ctx, lease)
}
