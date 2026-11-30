package credutil

import (
	"context"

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

// BuildGateRequest 构造强类型 GateRequest[C]，供 credential 与 inventory 用例共享统一能力绑定与门控装配。
func BuildGateRequest[C security.Capability](
	capKind security.CapabilityKind,
	tool, action, nodeID string,
	params map[string]string,
	risk security.RiskLevel,
	summary string,
	approval algebraic.Option[gate.ApprovalSubmission],
	stream *events.OperationStream,
) (gate.GateRequest[C], error) {
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: capKind,
		Tool:       tool,
		Action:     action,
		NodeID:     nodeID,
		Parameters: params,
	})
	if err != nil {
		return zeroVal[gate.GateRequest[C]](), err
	}
	return gate.NewGateRequest[C](gate.GateRequestSpec[C]{
		Binding:         binding,
		Risk:            risk,
		ScopeSummary:    summary,
		Approval:        approval,
		OperationStream: stream,
	})
}

// ReportOutcomeUnknown 在写路径结果未知或半提交时向 Gate 上报 execution.OutcomeUnknown 并返回对应的 Option 供终态事件复用。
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

// CommitGraphCAS 执行 InventoryStore.CommitCAS 并按失败关闭法则规范分类持久化状态（供 credential 与 inventory 统一复用）：
// DurabilityCommitted 若伴随非空错误或缺少有效 Revision，强制降级为 DurabilityOutcomeUnknown，杜绝误判成功或误删旧凭据。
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
		return fsm.DurabilityOutcomeUnknown, newRev, zeroVal[ports.DurabilityOutcome](), "store returned invalid DurabilityOutcome", nil
	}
	return ClassifyCommitCASError(commitErr), newRev, zeroVal[ports.DurabilityOutcome](), commitErr.Error(), commitErr
}

// CollectLiveVaultKnownStores 查询并聚合单库 VaultControl 与多库 VaultControlRouter 当前声明的全部存储名；
// 任一控制器 ControlFor/Status 失败、返回 nil 或返回无效零值 VaultStatus 均严格失败关闭返错
// （路由器返回 nil 控制器时返回调用方注入的 unavailableErr 哨兵），
// 仅在状态有效后追加 storeName 与 st.KnownStores()，并在返回前按字典序排序去重，供 credential 与 inventory 写路径共享。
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
