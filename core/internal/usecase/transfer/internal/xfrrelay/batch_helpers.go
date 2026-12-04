package xfrrelay

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

// BatchSCPTarget 描述批量 SCP 上传的单个目标节点与密封连接计划。
type BatchSCPTarget struct {
	NodeID    inventory.NodeID
	Plan      plan.SealedConnectionPlan
	Privilege xfrcore.PrivilegeOptions
}

// PreparedBatchTarget 保存校验并排序后的单目标批量 SCP 规划快照与不可变策略主体绑定投影。
type PreparedBatchTarget struct {
	NodeID  inventory.NodeID
	Plan    plan.SealedConnectionPlan
	Binding plan.TargetPolicyBinding
	Priv    xfrcore.ResolvedTransferPrivilege
}

// PrepareBatchTargets 校验、去重并按 NodeID 字典序排序批量 SCP 目标集合，强制经 plan.DeriveTargetPolicyBinding
// 派生每目标授权策略主体绑定，并同步求解各目标生效提权策略。
func PrepareBatchTargets(
	pp xfrcore.PrivilegePorts,
	rawTargets []BatchSCPTarget,
	defaultPriv xfrcore.PrivilegeOptions,
) ([]PreparedBatchTarget, bool, error) {
	if len(rawTargets) == 0 {
		return nil, false, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "Targets"))
	}
	seen := make(map[inventory.NodeID]bool, len(rawTargets))
	out := make([]PreparedBatchTarget, 0, len(rawTargets))
	hasPriv := false
	for i, t := range rawTargets {
		if !t.NodeID.IsValid() || !t.Plan.IsValid() {
			return nil, false, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "Targets"), domi18n.Int("index", i))
		}
		if seen[t.NodeID] {
			return nil, false, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", "target"), domi18n.BoundStr("value", t.NodeID.String()))
		}
		seen[t.NodeID] = true
		binding, err := plan.DeriveTargetPolicyBinding(t.NodeID.String(), t.Plan)
		if err != nil {
			return nil, false, domi18n.WrapSentinel(xfrcore.ErrInvalidRequest, err)
		}
		effPriv := mergeBatchTargetPrivilege(t.Privilege, defaultPriv)
		resPriv, err := xfrcore.ResolveTransferPrivilege(pp, effPriv)
		if err != nil {
			return nil, false, err
		}
		hasPriv = hasPriv || resPriv.Active
		out = append(out, PreparedBatchTarget{NodeID: t.NodeID, Plan: t.Plan, Binding: binding, Priv: resPriv})
	}
	slices.SortFunc(out, func(a, b PreparedBatchTarget) int { return a.NodeID.Compare(b.NodeID) })
	return out, hasPriv, nil
}

// mergeBatchTargetPrivilege 合并单目标与请求级批量提权选项：
//   - 当目标未显式设置 Policy 且无冲突子字段（TargetUser/PasswordRef/Timeout/SFTPServerPath/Force/越界 PromptMode）时，
//     继承请求级 defaultPriv，同时保留目标显式设置的非零 PromptMode（如单目标覆写 Deny）；
//   - 当请求级声明 PrivilegePromptDeny 且合并后目标 PromptMode 仍为零值（Unset）时，
//     即便目标覆写了 Policy 或其他子字段，依然强制继承 PrivilegePromptDeny，阻断意外交互弹窗。
func mergeBatchTargetPrivilege(itemPriv, defaultPriv xfrcore.PrivilegeOptions) xfrcore.PrivilegeOptions {
	effPriv := itemPriv
	if effPriv.Policy.IsNone() && !hasBatchPrivSubField(effPriv) {
		itemMode := effPriv.PromptMode
		effPriv = defaultPriv
		if !itemMode.IsZero() {
			effPriv.PromptMode = itemMode
		}
	}
	if effPriv.PromptMode.IsZero() && defaultPriv.PromptMode == ports.PrivilegePromptDeny {
		effPriv.PromptMode = ports.PrivilegePromptDeny
	}
	return effPriv
}

func hasBatchPrivSubField(p xfrcore.PrivilegeOptions) bool {
	if !p.PromptMode.IsZero() && (!p.PromptMode.IsValid() || p.PromptMode == ports.PrivilegePromptForce) {
		return true
	}
	return p.TargetUser.IsSome() || p.PasswordRef.IsSome() || p.Timeout.IsSome() || p.SFTPServerPath.IsSome()
}

// BatchGateInput 封装构建批量 SCP 单份聚合审批门控请求所需的纯输入。
type BatchGateInput struct {
	Targets         []PreparedBatchTarget
	RemoteDest      pathalg.RemotePath
	Recursive       bool
	FailFast        bool
	NodeConcurrency int
	HasPrivilege    bool
	ReqPrivilege    xfrcore.PrivilegeOptions
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// BuildBatchSCPGateReq 构造绑定全目标策略主体 NodeIDs 与聚合 PlanDigest（按 1-to-1 调度槽位摘要）的单份 CapTransfer 门控请求。
func BuildBatchSCPGateReq(
	in BatchGateInput,
	strictPaths bool,
	canonFactory func(mkBinding func(cp, rp []string) (security.OperationBinding, error)) gate.CanonicalizeFunc,
) (gate.GateRequest[security.CapTransfer], error) {
	slotIDs := make([]string, len(in.Targets))
	plans := make([]plan.SealedConnectionPlan, len(in.Targets))
	bindings := make([]plan.TargetPolicyBinding, len(in.Targets))
	for i, t := range in.Targets {
		slotIDs[i], plans[i], bindings[i] = t.NodeID.String(), t.Plan, t.Binding
	}
	policyNodeIDs, err := plan.MergePolicySubjects(bindings...)
	if err != nil {
		return xfrcore.ZeroVal[gate.GateRequest[security.CapTransfer]](), domi18n.WrapSentinel(xfrcore.ErrInvalidRequest, err)
	}
	planDig := xfrcore.DigestBatchPlans(slotIDs, plans)
	params := map[string]string{
		"node_count":       strconv.Itoa(len(in.Targets)),
		"node_concurrency": strconv.Itoa(in.NodeConcurrency),
		"fail_fast":        strconv.FormatBool(in.FailFast),
		"recursive":        strconv.FormatBool(in.Recursive),
	}
	if in.ReqPrivilege.IsActive() {
		xfrcore.AppendPrivilegeBindingParams(params, "", in.ReqPrivilege)
	}
	if in.HasPrivilege {
		params["node_privileges_digest"] = digestBatchTargetPrivileges(in.Targets)
	}
	pathStrs := xfrcore.PickIf(in.Recursive, nil, []string{in.RemoteDest.String()})
	recStrs := xfrcore.PickIf(in.Recursive, []string{in.RemoteDest.String()}, nil)
	mkBinding := func(cp, rp []string) (security.OperationBinding, error) {
		return security.NewOperationBinding(security.OperationBindingSpec{
			Capability: security.CapabilityTransfer, Tool: "scp", Action: "batch_upload",
			NodeIDs: policyNodeIDs, CanonicalPaths: cp, RecursivePaths: rp,
			PlanDigest: algebraic.Some(planDig), Parameters: params,
		})
	}
	binding, err := mkBinding(pathStrs, recStrs)
	if err != nil {
		return xfrcore.ZeroVal[gate.GateRequest[security.CapTransfer]](), err
	}
	var canonFn gate.CanonicalizeFunc
	if strictPaths && canonFactory != nil {
		canonFn = canonFactory(mkBinding)
	}
	effRisk := security.RiskModerate.Join(in.Risk.OrElse(security.RiskSafe))
	if in.HasPrivilege {
		effRisk = effRisk.Join(security.RiskDangerous)
	}
	return gate.NewGateRequest[security.CapTransfer](gate.GateRequestSpec[security.CapTransfer]{
		Binding: binding, Risk: effRisk,
		ScopeSummary: fmt.Sprintf("scp batch upload (%d nodes) -> %s", len(in.Targets), in.RemoteDest.String()),
		Paths:        pathStrs, RecursivePaths: recStrs, Canonicalize: canonFn, Approval: in.Approval, OperationStream: in.OperationStream,
	})
}

func digestBatchTargetPrivileges(targets []PreparedBatchTarget) string {
	h := sha256.New()
	for _, t := range targets {
		_, _ = h.Write([]byte(t.NodeID.String()))
		_, _ = h.Write([]byte{'|'})
		if !t.Priv.Active {
			_, _ = h.Write([]byte("none\n"))
			continue
		}
		user, sftpBin, passRef := "", "", ""
		if u, ok := t.Priv.StreamReq.TargetUser().Get(); ok {
			user = u.String()
		}
		if sp, ok := t.Priv.StreamReq.SFTPServerPath().Get(); ok {
			sftpBin = sp.String()
		}
		if ref, ok := t.Priv.PasswordRef.Get(); ok {
			passRef = ref.String()
		}
		_, _ = fmt.Fprintf(h, "%s|%s|%t|%s|%s|%s\n", t.Priv.MethodLabel, user, t.Priv.NonInteractive, passRef, t.Priv.PromptMode.BindingString(), sftpBin)
	}
	return hex.EncodeToString(h.Sum(nil))
}
