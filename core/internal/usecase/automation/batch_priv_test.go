package automation

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/ports"
)

type spyNoopEscalator struct{ calls int }

func (e *spyNoopEscalator) RunPrivileged(
	context.Context, ports.SessionOpener, ports.PrivilegeRequest, *secret.SecretBox, ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	e.calls++
	return nil, ports.ErrUnsupported
}

type spyBatchInteraction struct {
	canInteract bool
	calls       int
}

func (u *spyBatchInteraction) CanInteract() bool { return u.canInteract }
func (*spyBatchInteraction) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictDeny, ports.ErrUnsupported
}
func (*spyBatchInteraction) PromptApproval(context.Context, security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	return zero, ports.ErrUnsupported
}
func (*spyBatchInteraction) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", ports.ErrUnsupported
}

//xops:syncclosure
//xops:borrowed
func (u *spyBatchInteraction) PromptSecret(context.Context, ports.SecretPromptRequest, func(box *secret.SecretBox) error) error {
	u.calls++
	return ports.ErrInteractionUnavailable
}

func mustBatchPrivTarget(t *testing.T, nodeName string, batchMode bool) TargetNode {
	t.Helper()
	nid, err := inventory.ParseNodeID(nodeName)
	if err != nil {
		t.Fatalf("ParseNodeID: %v", err)
	}
	ch, err := netaddr.ParseCanonicalHost("198.51.100.20")
	if err != nil {
		t.Fatalf("ParseCanonicalHost: %v", err)
	}
	ep, err := netaddr.NewEndpoint(ch, 22)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	user, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	cliLayer := option.UnsetOptionLayer()
	if batchMode {
		cliLayer = cliLayer.WithBatchMode(true)
	}
	unset := option.UnsetOptionLayer()
	eff, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, cliLayer, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, nid.String(), user, auth, eff)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	cp, err := plan.SealConnectionPlan(hop)
	if err != nil {
		t.Fatalf("SealConnectionPlan: %v", err)
	}
	tn, err := NewTargetNode(TargetNodeSpec{NodeID: nid, Plan: cp})
	if err != nil {
		t.Fatalf("NewTargetNode: %v", err)
	}
	return tn
}

// TestExecBatchPrivilegedWithLease_PropagatesForceNeedsPromptRetryBeforeErrFromAttempt 验证：
//  1. 当 privpass.Execute 在 PrivilegePromptForce + DeferPrompt=true 下返回 NeedsPromptRetry=true 且
//     ErrFromAttempt=false 时，execBatchPrivilegedWithLease 必须先透传 needPrompt/methodLabel/retryGroup，
//     绝不可在 !ErrFromAttempt 分支中被吞没为 privilege_prestart_failed；
//  2. 当目标跳开启 BatchMode=yes 时，PrivilegePromptForce 必须失败关闭返回 ErrInteractionUnavailable 且 0 弹窗。
func TestExecBatchPrivilegedWithLease_PropagatesForceNeedsPromptRetryBeforeErrFromAttempt(t *testing.T) {
	ctx := context.Background()
	cmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindCommand,
		Profile: execution.DefaultServerLaunchProfile(),
		Command: "id",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan: %v", err)
	}
	var zeroBinding security.OperationBinding
	target := mustBatchPrivTarget(t, "bp-force-1", false)
	batchTarget := mustBatchPrivTarget(t, "bp-batch-1", true)

	for _, tc := range []struct {
		name      string
		kind      inventory.PrivilegePolicyKind
		wantLabel string
		wantGroup privpass.PromptGroup
	}{
		{"sudo_force_defer", inventory.PrivilegePolicySudo, "sudo", privpass.PromptGroupUser},
		{"su_force_defer", inventory.PrivilegePolicySu, "su", privpass.PromptGroupTarget},
	} {
		esc := &spyNoopEscalator{}
		ui := &spyBatchInteraction{canInteract: true}
		svc := &Service{escalator: esc, interaction: ui}
		pol, pErr := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: tc.kind})
		if pErr != nil {
			t.Fatalf("%s NewPrivilegePolicy: %v", tc.name, pErr)
		}
		res := svc.execBatchPrivilegedWithLease(
			ctx, BatchExecRequest{PrivilegePromptMode: ports.PrivilegePromptForce},
			target, cmd, pol, zeroBinding, false, io.Discard, io.Discard,
			nil, false, ports.PrivilegeMethodInvalid,
		)
		if !res.needPrompt || res.methodLabel != tc.wantLabel || res.retryGroup != tc.wantGroup || !privpass.IsPasswordRequired(res.err) {
			t.Fatalf("%s 须先透传 NeedsPromptRetry: got=%+v", tc.name, res)
		}
		if esc.calls != 0 || ui.calls != 0 {
			t.Fatalf("%s 延迟重试不得触发提权或即时弹窗: esc=%d ui=%d", tc.name, esc.calls, ui.calls)
		}
	}

	escBatch := &spyNoopEscalator{}
	uiBatch := &spyBatchInteraction{canInteract: true}
	svcBatch := &Service{escalator: escBatch, interaction: uiBatch}
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	resBatch := svcBatch.execBatchPrivilegedWithLease(
		ctx, BatchExecRequest{PrivilegePromptMode: ports.PrivilegePromptForce},
		batchTarget, cmd, sudoPol, zeroBinding, false, io.Discard, io.Discard,
		nil, false, ports.PrivilegeMethodInvalid,
	)
	if resBatch.needPrompt || !errors.Is(resBatch.err, ports.ErrInteractionUnavailable) ||
		resBatch.outcome == nil || resBatch.outcome.Kind() != execution.OutcomeKindNotStarted ||
		escBatch.calls != 0 || uiBatch.calls != 0 {
		t.Fatalf("BatchMode=yes 下 Force 须失败关闭且 0 弹窗: got=%+v esc=%d ui=%d", resBatch, escBatch.calls, uiBatch.calls)
	}
}
