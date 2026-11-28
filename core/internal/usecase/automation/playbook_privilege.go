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
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// validatePlaybookPrivilegePorts 在门控前校验需要提权执行的 Playbook 所需出站端口是否齐备（Fail-Closed）。
func (s *Service) validatePlaybookPrivilegePorts(req PlaybookRequest, hasPrivilege bool) error {
	if !hasPrivilege {
		return nil
	}
	if s.escalator == nil {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegeEscalationPort"))
	}
	if req.PrivilegePasswordRef.IsSome() && s.vault == nil {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SecretVault"))
	}
	if req.PromptPrivilegePassword && (s.interaction == nil || !s.interaction.CanInteract()) {
		return domi18n.EF(ports.ErrInteractionUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "InteractionPort"))
	}
	return nil
}

// execPrivilegedCommandWithLease 在 pool.WithLease 外完成提权口令作用域借用（防 LeaseScope 泄漏），
// 并在租约内执行 WorkDir TOCTOU 复核、auto 提权探测与 ports.PrivilegeEscalationPort.RunPrivileged 调用。
func (rc *playbookRunContext) execPrivilegedCommandWithLease(
	ctx context.Context,
	target TargetNode,
	cmd execution.CommandPlan,
	policy inventory.PrivilegePolicy,
	authBinding security.OperationBinding,
	verifyWorkDir bool,
	stdout, stderr io.Writer,
) (execution.ExecutionOutcome, error) {
	targetHop, ok := target.plan.Target()
	if !ok {
		err := domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "target_hop"))
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_plan", err), err
	}
	if rc.svc.escalator == nil {
		err := domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegeEscalationPort"))
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "escalator_unavailable", err), err
	}
	passRef := rc.resolvePrivilegePasswordRef(target)
	var outcome execution.ExecutionOutcome
	var enteredPool, enteredLease, escalatorCalled bool
	runErr := rc.withPrivilegePassword(ctx, target.nodeID, policy, passRef, func(passBox *secret.SecretBox) error {
		enteredPool = true
		return rc.svc.pool.WithLease(ctx, target.plan, func(leaseCtx context.Context, lease *pool.Lease) error {
			enteredLease = true
			var err error
			outcome, escalatorCalled, err = rc.runPrivilegedInLease(
				leaseCtx, lease, target.nodeID, targetHop, cmd, policy, passBox, authBinding, verifyWorkDir, stdout, stderr,
			)
			return err
		})
	})
	return finalizePrivilegedOutcome(ctx, outcome, runErr, enteredPool, enteredLease, escalatorCalled)
}

func finalizePrivilegedOutcome(
	ctx context.Context,
	outcome execution.ExecutionOutcome,
	runErr error,
	enteredPool, enteredLease, escalatorCalled bool,
) (execution.ExecutionOutcome, error) {
	if !escalatorCalled {
		err := autoplan.FirstErr(runErr, ctx.Err(), ports.ErrClosed)
		if outcome == nil || !outcome.IsValid() {
			phase, code := execution.StartPhaseRequestRejected, "privilege_prestart_failed"
			if enteredPool && !enteredLease {
				phase, code = execution.StartPhaseDial, "lease_failed"
			}
			outcome = autoplan.MakeNotStartedOutcome(phase, code, err)
		}
		return outcome, err
	}
	if outcome == nil || !outcome.IsValid() {
		return autoplan.ClassifyPrivilegeOutcome(ctx, nil, runErr), runErr
	}
	return outcome, runErr
}

func (rc *playbookRunContext) runPrivilegedInLease(
	ctx context.Context,
	lease *pool.Lease,
	nodeID inventory.NodeID,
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
	method, err := rc.resolvePrivilegeMethodInLease(ctx, lease, nodeID, policy)
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseSessionOpen, "privilege_method_failed", err), false, err
	}
	privReq, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:         method,
		Command:        cmd,
		TargetUser:     rc.req.PrivilegeTargetUser,
		NonInteractive: policy.NonInteractive(),
		Timeout:        cmd.Timeout(),
		PromptPattern:  policy.PromptPattern(),
	})
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_privilege_request", err), false, err
	}
	streams := ports.ExecStreams{
		Stdout: stdout,
		Stderr: stderr,
		Env:    autoplan.FilterSendEnv(targetHop, rc.svc.env),
	}
	out, runErr := rc.svc.escalator.RunPrivileged(ctx, lease, privReq, passBox, streams)
	return autoplan.ClassifyPrivilegeOutcome(ctx, out, runErr), true, runErr
}

func (rc *playbookRunContext) resolvePrivilegePasswordRef(target TargetNode) algebraic.Option[secret.Ref] {
	if rc.req.PrivilegePasswordRef.IsSome() {
		return rc.req.PrivilegePasswordRef
	}
	return target.privilegePasswordRef
}

// withPrivilegePassword 在同步作用域闭包内借用可选提权口令 *secret.SecretBox 并透传至回调（0 明文消费）。
//
//xops:syncclosure
//xops:borrowed
func (rc *playbookRunContext) withPrivilegePassword(
	ctx context.Context,
	nodeID inventory.NodeID,
	policy inventory.PrivilegePolicy,
	passRef algebraic.Option[secret.Ref],
	fn func(passBox *secret.SecretBox) error,
) error {
	if policy.NonInteractive() {
		return fn(nil)
	}
	if ref, hasRef := passRef.Get(); hasRef {
		if rc.svc.vault == nil {
			return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SecretVault"))
		}
		return rc.svc.vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error { return fn(box) })
	}
	if !rc.req.PromptPrivilegePassword {
		return fn(nil)
	}
	if rc.svc.interaction == nil || !rc.svc.interaction.CanInteract() {
		return domi18n.EF(ports.ErrInteractionUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "InteractionPort"))
	}
	tMsg := domi18n.NewMessage(domi18n.KeyInteractPrivilegeTitle)
	bMsg := domi18n.NewMessage(domi18n.KeyInteractPrivilegeBody, domi18n.BoundStr("method", policy.Method().String()), domi18n.BoundStr("node", nodeID.String()))
	promptReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title: tMsg.Canonical(), Prompt: bMsg.Canonical(), Subject: nodeID.String(),
		TitleMessage: algebraic.Some(tMsg), BodyMessage: algebraic.Some(bMsg),
	})
	if err != nil {
		return err
	}
	return rc.svc.interaction.PromptSecret(ctx, promptReq, func(box *secret.SecretBox) error { return fn(box) })
}

// resolvePrivilegeMethodInLease 将持久化 PrivilegePolicy 解析为具体三态 ports.PrivilegeMethod（sudo/su/doas）；
// method==auto 时在当前租约内执行只读确定性探测（sudo > doas > su）并按节点缓存成功结果。
func (rc *playbookRunContext) resolvePrivilegeMethodInLease(
	ctx context.Context,
	lease *pool.Lease,
	nodeID inventory.NodeID,
	policy inventory.PrivilegePolicy,
) (ports.PrivilegeMethod, error) {
	if m, ok := autoplan.MapConcretePrivilegeMethod(policy.Method()); ok {
		return m, nil
	}
	if policy.Method() != inventory.PrivilegePolicyAuto {
		return ports.PrivilegeMethodInvalid, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege.method"))
	}
	rc.probedPrivMu.Lock()
	cached, found := rc.probedPriv[nodeID]
	rc.probedPrivMu.Unlock()
	if found && cached.IsValid() {
		return cached, nil
	}
	probed, err := probeAutoPrivilegeMethod(ctx, lease)
	if err != nil {
		return ports.PrivilegeMethodInvalid, err
	}
	rc.probedPrivMu.Lock()
	rc.probedPriv[nodeID] = probed
	rc.probedPrivMu.Unlock()
	return probed, nil
}

func probeAutoPrivilegeMethod(ctx context.Context, lease *pool.Lease) (ports.PrivilegeMethod, error) {
	probePlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:           execution.PlanKindCommand,
		Profile:        execution.DefaultServerLaunchProfile(),
		Command:        autoplan.PrivilegeAutoProbeCommand,
		MaxOutputBytes: algebraic.Some(autoplan.MaxPrivilegeProbeOutputBytes),
	})
	if err != nil {
		return ports.PrivilegeMethodInvalid, err
	}
	sess, err := lease.OpenSession(ctx)
	if err != nil {
		return ports.PrivilegeMethodInvalid, err
	}
	defer func() { _ = sess.Close() }()
	outW := autoplan.NewBoundedCaptureWriter(ctx, nil, events.OutputStreamStdout, autoplan.MaxPrivilegeProbeOutputBytes)
	if err := sess.Start(ctx, probePlan, ports.ExecStreams{Stdout: outW}); err != nil {
		return ports.PrivilegeMethodInvalid, err
	}
	waitOut, waitErr := sess.Wait(ctx)
	if waitErr != nil {
		return ports.PrivilegeMethodInvalid, waitErr
	}
	comp, ok := waitOut.(*execution.OutcomeCompleted)
	if !ok || !comp.Succeeded() {
		return ports.PrivilegeMethodInvalid, domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_auto"))
	}
	rawOut, _ := outW.Snapshot()
	method, ok := autoplan.ParseAutoProbePrivilegeMethod(string(rawOut))
	if !ok {
		return ports.PrivilegeMethodInvalid, domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "privilege_auto"))
	}
	return method, nil
}
