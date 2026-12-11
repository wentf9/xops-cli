package credutil

import (
	"context"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type GateTargetBinding struct {
	nodeID  string
	nodeIDs []string
	valid   bool
}

func GlobalGateTarget() GateTargetBinding { return GateTargetBinding{valid: true} }

func SingleNodeGateTarget(nodeID string) GateTargetBinding {
	if nodeID == "" {
		return GateTargetBinding{}
	}
	return GateTargetBinding{nodeID: nodeID, valid: true}
}

func MultiNodeGateTarget(nodeIDs ...string) GateTargetBinding {
	if len(nodeIDs) == 0 {
		return GateTargetBinding{}
	}
	return GateTargetBinding{nodeIDs: slices.Clone(nodeIDs), valid: true}
}

func (t GateTargetBinding) IsValid() bool { return t.valid }

func (t GateTargetBinding) IsZero() bool { return !t.valid }

func (t GateTargetBinding) NodeID() string {
	if !t.valid {
		return ""
	}
	return t.nodeID
}

func (t GateTargetBinding) NodeIDs() []string {
	if !t.valid || len(t.nodeIDs) == 0 {
		return nil
	}
	return slices.Clone(t.nodeIDs)
}

func EnforceMinRisk(minRisk security.RiskLevel, reqRisk algebraic.Option[security.RiskLevel]) security.RiskLevel {
	return security.EnforceMinRisk(minRisk, reqRisk)
}

func BuildGateRequestWithTarget[C security.Capability](
	capKind security.CapabilityKind,
	tool, action string,
	target GateTargetBinding,
	params map[string]string,
	risk security.RiskLevel,
	summary string,
	approver ports.ApprovalPort,
	stream *events.OperationStream,
) (gate.GateRequest[C], error) {
	if !target.IsValid() {
		return algebraic.Zero[gate.GateRequest[C]](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "GateTargetBinding"))
	}
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: capKind,
		Tool:       tool,
		Action:     action,
		NodeID:     target.NodeID(),
		NodeIDs:    target.NodeIDs(),
		Parameters: params,
	})
	if err != nil {
		return algebraic.Zero[gate.GateRequest[C]](), err
	}
	return gate.NewGateRequest[C](gate.GateRequestSpec[C]{
		Binding:         binding,
		Risk:            risk,
		ScopeSummary:    summary,
		Approver:        approver,
		OperationStream: stream,
	})
}

func BuildGateRequest[C security.Capability](
	capKind security.CapabilityKind,
	tool, action, nodeID string,
	params map[string]string,
	risk security.RiskLevel,
	summary string,
	approver ports.ApprovalPort,
	stream *events.OperationStream,
) (gate.GateRequest[C], error) {
	target := GlobalGateTarget()
	if nodeID != "" {
		target = SingleNodeGateTarget(nodeID)
	}
	return BuildGateRequestWithTarget[C](capKind, tool, action, target, params, risk, summary, approver, stream)
}

func ReportOutcomeUnknown(
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	code, detail string,
) algebraic.Option[execution.ExecutionOutcome] {
	if code == "" || !auth.IsValid() {
		return algebraic.None[execution.ExecutionOutcome]()
	}
	if unk, err := execution.NewOutcomeUnknown(execution.ExecPhaseRunning, code, detail); err == nil {
		_ = auth.ReportOutcome(unk)
		return algebraic.Some[execution.ExecutionOutcome](unk)
	}
	return algebraic.None[execution.ExecutionOutcome]()
}

func CommitGraphCAS(
	ctx context.Context,
	store ports.InventoryStore,
	baseRev ports.Revision,
	nextGraph inventory.Graph,
) (status fsm.DurabilityStatus, newRev ports.Revision, out ports.DurabilityOutcome, reason string, err error) {
	out, commitErr := store.CommitCAS(ctx, baseRev, nextGraph)
	if out.IsValid() {
		if rev, ok := out.Revision().Get(); ok && rev.IsValid() {
			newRev = rev
		}
		reason = out.Detail()
		if reason == "" && commitErr != nil {
			reason = commitErr.Error()
		}
		if out.Status() == fsm.DurabilityCommitted && (commitErr != nil || !newRev.IsValid()) {
			if reason == "" {
				reason = "committed durability missing valid revision"
			}
			return fsm.DurabilityOutcomeUnknown, newRev, out, reason, commitErr
		}
		return out.Status(), newRev, out, reason, commitErr
	}
	if commitErr == nil {
		return fsm.DurabilityOutcomeUnknown, newRev, algebraic.Zero[ports.DurabilityOutcome](), "store returned invalid DurabilityOutcome", nil
	}
	return ClassifyCommitCASError(commitErr), newRev, algebraic.Zero[ports.DurabilityOutcome](), commitErr.Error(), commitErr
}

func CollectLiveVaultKnownStores(
	ctx context.Context,
	ctrl ports.VaultControlPort,
	router ports.VaultControlRouter,
	unavailableErr error,
) ([]string, error) {
	var out []string
	if ctrl != nil {
		st, err := ctrl.Status(ctx)
		if err != nil {
			return nil, err
		}
		if !st.IsValid() {
			return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyUCDoctorVaultStateInvalid)
		}
		out = append(out, st.KnownStores()...)
	}
	if router != nil {
		routed, err := collectRoutedLiveVaultKnownStores(ctx, router, unavailableErr)
		if err != nil {
			return nil, err
		}
		out = append(out, routed...)
	}
	return MergeSortedUniqueStrings(out, nil), nil
}

func collectRoutedLiveVaultKnownStores(ctx context.Context, router ports.VaultControlRouter, unavailableErr error) ([]string, error) {
	var out []string
	for _, storeName := range MergeSortedUniqueStrings(router.ControlledStores(), nil) {
		c, err := router.ControlFor(storeName)
		if err != nil {
			return nil, err
		}
		if c == nil {
			return nil, unavailableErr
		}
		st, err := c.Status(ctx)
		if err != nil {
			return nil, err
		}
		if !st.IsValid() {
			return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyUCDoctorVaultStateInvalid)
		}
		out = append(out, storeName)
		out = append(out, st.KnownStores()...)
	}
	return out, nil
}
