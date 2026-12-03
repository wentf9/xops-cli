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

// GateTargetBinding 封装门控 OperationBinding 的目标节点绑定模式（全局 / 单节点 / 多节点集合），
// 防止多目标或批量操作误填为单节点绑定而触发单节点放宽规则；零值恒无效并严格失败关闭。
//
//xops:opaque
//xops:failclosed
type GateTargetBinding struct {
	nodeID  string
	nodeIDs []string
	valid   bool
}

// GlobalGateTarget 构造不绑定具体节点的全局门控目标（NodeID=""，NodeIDs=nil）。
func GlobalGateTarget() GateTargetBinding { return GateTargetBinding{valid: true} }

// SingleNodeGateTarget 构造精确单节点门控目标（NodeID=nodeID，NodeIDs=nil）；空串返回无效零值。
func SingleNodeGateTarget(nodeID string) GateTargetBinding {
	if nodeID == "" {
		return GateTargetBinding{}
	}
	return GateTargetBinding{nodeID: nodeID, valid: true}
}

// MultiNodeGateTarget 构造多目标/批量门控目标（NodeID=""，NodeIDs=nodeIDs）：
// 即使仅含单节点亦走批量全局阈值折叠，绝不触发单节点放宽；空切片返回无效零值（空集合须使用 GlobalGateTarget）。
func MultiNodeGateTarget(nodeIDs ...string) GateTargetBinding {
	if len(nodeIDs) == 0 {
		return GateTargetBinding{}
	}
	return GateTargetBinding{nodeIDs: slices.Clone(nodeIDs), valid: true}
}

// IsValid 报告目标绑定是否经合法构造器初始化。
func (t GateTargetBinding) IsValid() bool { return t.valid }

// IsZero 报告目标绑定是否为无效零值。
func (t GateTargetBinding) IsZero() bool { return !t.valid }

// NodeID 返回主单目标节点 ID；全局/多目标或无效零值返回空串。
func (t GateTargetBinding) NodeID() string {
	if !t.valid {
		return ""
	}
	return t.nodeID
}

// NodeIDs 返回多目标节点切片防御性拷贝；全局/单目标或无效零值返回 nil。
func (t GateTargetBinding) NodeIDs() []string {
	if !t.valid || len(t.nodeIDs) == 0 {
		return nil
	}
	return slices.Clone(t.nodeIDs)
}

// EnforceMinRisk 按风险并半格（Join-Semilattice）施加单调风险下界：
// 调用方仅可抬升有效风险（如 RiskModerate -> RiskDangerous），绝不可传入 RiskSafe 降级绕过审批；
// 若 minRisk 或显式 reqRisk 无效，则严格失败关闭返回 security.RiskUnknown。
func EnforceMinRisk(minRisk security.RiskLevel, reqRisk algebraic.Option[security.RiskLevel]) security.RiskLevel {
	if !minRisk.IsValid() {
		return security.RiskUnknown
	}
	r, ok := reqRisk.Get()
	if !ok {
		return minRisk
	}
	if !r.IsValid() {
		return security.RiskUnknown
	}
	return minRisk.Join(r)
}

// BuildGateRequestWithTarget 按显式目标绑定模式 GateTargetBinding 构造强类型 GateRequest[C]；
// 无效零值 target 严格失败关闭返回 ErrInvalidRequest。
func BuildGateRequestWithTarget[C security.Capability](
	capKind security.CapabilityKind,
	tool, action string,
	target GateTargetBinding,
	params map[string]string,
	risk security.RiskLevel,
	summary string,
	approval algebraic.Option[gate.ApprovalSubmission],
	stream *events.OperationStream,
) (gate.GateRequest[C], error) {
	if !target.IsValid() {
		return zeroVal[gate.GateRequest[C]](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "GateTargetBinding"))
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

// BuildGateRequest 构造强类型 GateRequest[C]，供 credential 与 inventory 用例共享统一能力绑定与门控装配
// （薄包装：空 nodeID 映射为 GlobalGateTarget，非空映射为 SingleNodeGateTarget）。
func BuildGateRequest[C security.Capability](
	capKind security.CapabilityKind,
	tool, action, nodeID string,
	params map[string]string,
	risk security.RiskLevel,
	summary string,
	approval algebraic.Option[gate.ApprovalSubmission],
	stream *events.OperationStream,
) (gate.GateRequest[C], error) {
	target := GlobalGateTarget()
	if nodeID != "" {
		target = SingleNodeGateTarget(nodeID)
	}
	return BuildGateRequestWithTarget[C](capKind, tool, action, target, params, risk, summary, approval, stream)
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
