package automation

import (
	"cmp"
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/ports"
)

type probedNodePrivilege struct {
	dialect       execution.LaunchDialect
	dialectProbed bool
	autoMethod    ports.PrivilegeMethod
	hasAutoMethod bool
}

func (s *Service) validatePlaybookPrivilegePorts(
	req PlaybookRequest,
	targets []autoplan.TargetMeta,
	cliPriv, settingsPriv algebraic.Option[inventory.PrivilegePolicy],
	hasPrivilege, forceNI bool,
) error {
	if !hasPrivilege {
		return nil
	}
	if s.escalator == nil {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegeEscalationPort"))
	}
	if autoplan.PlaybookNeedsVault(req.Playbook, targets, cliPriv, settingsPriv, forceNI, req.PrivilegePasswordRef, req.PrivilegePromptMode) && s.vault == nil {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SecretVault"))
	}
	if autoplan.PlaybookNeedsForcedPrompt(
		req.Playbook,
		targets,
		cliPriv,
		settingsPriv,
		forceNI,
		req.PrivilegePasswordRef,
		req.PrivilegePromptMode,
	) && (s.interaction == nil || !s.interaction.CanInteract()) {
		return domi18n.EF(ports.ErrInteractionUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "InteractionPort"))
	}
	return nil
}

type playbookPrivAttempt struct {
	outcome         execution.ExecutionOutcome
	enteredLease    bool
	escalatorCalled bool
}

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
	spec := privpass.Spec{
		Sources: privpass.CredentialSources{
			RequestRef: rc.req.PrivilegePasswordRef,
			PromptMode: rc.req.PrivilegePromptMode,
			NodeRef:    target.privilegePasswordRef,
			TargetHop:  targetHop,
		},
		NonInteractive:     policy.NonInteractive(),
		AllowLoginFallback: privpass.PolicyAllowsLoginFallback(policy),
		MethodLabel:        policy.Method().String(),
		NodeID:             target.nodeID.String(),
		Vault:              rc.svc.vault,
		Interaction:        rc.svc.interaction,
		PromptGuard:        rc.promptMu,
	}
	execRes := privpass.Execute[playbookPrivAttempt](ctx, spec, func(passBox *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[playbookPrivAttempt] {
		var att playbookPrivAttempt
		var probed ports.PrivilegeMethod
		var unretryable bool
		leaseErr := rc.svc.pool.WithLease(ctx, target.plan, func(leaseCtx context.Context, lease *pool.Lease) error {
			att.enteredLease = true
			var err error
			att.outcome, att.escalatorCalled, probed, err = rc.runPrivilegedInLease(
				leaseCtx, lease, target.nodeID, targetHop, cmd, policy, passBox, in, authBinding, verifyWorkDir, stdout, stderr,
			)
			if !att.escalatorCalled || att.outcome == nil || att.outcome.Kind() != execution.OutcomeKindNotStarted {
				unretryable = true
			}
			return err
		})
		if !att.enteredLease {
			unretryable = true
		}
		return privpass.AttemptResult[playbookPrivAttempt]{
			Value:        att,
			ProbedMethod: probed,
			Unretryable:  unretryable,
			Err:          leaseErr,
		}
	})
	return finalizePlaybookPrivResult(ctx, execRes)
}

func finalizePlaybookPrivResult(
	ctx context.Context,
	execRes privpass.ExecuteResult[playbookPrivAttempt],
) (execution.ExecutionOutcome, error) {
	if !execRes.ErrFromAttempt {
		err := cmp.Or(execRes.Err, ctx.Err(), ports.ErrClosed)
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseRequestRejected, "privilege_prestart_failed", err), err
	}
	att := execRes.Value
	return autoplan.FinalizePrivilegedOutcome(ctx, att.outcome, execRes.Err, true, att.enteredLease, att.escalatorCalled)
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
	in privpass.AttemptInput,
	authBinding security.OperationBinding,
	verifyWorkDir bool,
	stdout, stderr io.Writer,
) (execution.ExecutionOutcome, bool, ports.PrivilegeMethod, error) {
	if err := verifyCommandWorkDirInLease(ctx, lease, authBinding, verifyWorkDir, cmd.WorkDir()); err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseAuthorize, "workdir_scope_escalated", err), false, ports.PrivilegeMethodInvalid, err
	}
	cmd, err := rc.reprojectPrivilegeCommandInLease(ctx, lease, nodeID, cmd)
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseSessionOpen, "privilege_dialect_failed", err), false, ports.PrivilegeMethodInvalid, err
	}
	method, err := rc.resolvePrivilegeMethodInLease(ctx, lease, nodeID, policy)
	if err != nil {
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseSessionOpen, "privilege_method_failed", err), false, ports.PrivilegeMethodInvalid, err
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
		return autoplan.MakeNotStartedOutcome(execution.StartPhaseValidate, "invalid_privilege_request", err), false, method, err
	}
	var effBox *secret.SecretBox
	if privpass.ShouldUseBoxForMethod(method, in.LoginFallbackOnly) {
		effBox = passBox
	}
	streams := ports.ExecStreams{
		Stdout:           stdout,
		Stderr:           stderr,
		Env:              autoplan.FilterSendEnv(targetHop, rc.svc.env),
		OnPrivilegeReady: privpass.BindOnReady(in, method),
	}
	out, runErr := rc.svc.escalator.RunPrivileged(ctx, lease, privReq, effBox, streams)
	return autoplan.ClassifyPrivilegeOutcome(ctx, out, runErr), true, method, runErr
}

func (rc *playbookRunContext) reprojectPrivilegeCommandInLease(
	ctx context.Context,
	lease *pool.Lease,
	nodeID inventory.NodeID,
	cmd execution.CommandPlan,
) (execution.CommandPlan, error) {
	if err := cmdbind.ValidatePrivilegeOuterDialect(cmd.Profile().Dialect(), nil); err != nil {
		return algebraic.Zero[execution.CommandPlan](), err
	}
	if cmd.Profile().Dialect() != execution.DialectUnknown || rc.svc.shellProbe == nil {
		return cmd, nil
	}
	dialect, err := rc.resolveOuterDialectInLease(ctx, lease, nodeID)
	if err != nil {
		return algebraic.Zero[execution.CommandPlan](), err
	}
	if dialect == execution.DialectUnknown {
		return cmd, nil
	}
	reproj, err := cmd.WithOuterDialect(dialect)
	if err != nil {
		return algebraic.Zero[execution.CommandPlan](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return reproj, nil
}

func (rc *playbookRunContext) resolveOuterDialectInLease(
	ctx context.Context,
	lease *pool.Lease,
	nodeID inventory.NodeID,
) (execution.LaunchDialect, error) {
	rc.probedPrivMu.Lock()
	entry := rc.probedPriv[nodeID]
	rc.probedPrivMu.Unlock()
	if entry.dialectProbed {
		return entry.dialect, cmdbind.ValidatePrivilegeOuterDialect(entry.dialect, nil)
	}
	dialect, err := cmdbind.ProbePrivilegeOuterDialect(ctx, rc.svc.shellProbe, lease, nil, ErrInvalidRequest)
	if err != nil {
		return execution.DialectUnknown, err
	}
	rc.probedPrivMu.Lock()
	cur := rc.probedPriv[nodeID]
	cur.dialect, cur.dialectProbed = dialect, true
	rc.probedPriv[nodeID] = cur
	rc.probedPrivMu.Unlock()
	return dialect, nil
}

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
	cached := rc.probedPriv[nodeID]
	rc.probedPrivMu.Unlock()
	if cached.hasAutoMethod && cached.autoMethod.IsValid() {
		return cached.autoMethod, nil
	}
	probed, err := autoplan.ProbeAutoPrivilegeMethod(ctx, lease)
	if err != nil {
		return ports.PrivilegeMethodInvalid, err
	}
	rc.probedPrivMu.Lock()
	cur := rc.probedPriv[nodeID]
	cur.autoMethod, cur.hasAutoMethod = probed, true
	rc.probedPriv[nodeID] = cur
	rc.probedPrivMu.Unlock()
	return probed, nil
}
