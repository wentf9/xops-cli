package security

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/security/internal/secutil"
)

// EscalationReason 表示 CanonicalScopeEscalated 触发重提示或拒绝的结构化升级原因枚举；零值恒为 EscalationUnknown。
//
//xops:opaque
//xops:failclosed
type EscalationReason uint8

const (
	EscalationUnknown               EscalationReason = EscalationReason(secutil.EscalationUnknownCode)             // 未知或未分类升级原因（零值失败关闭）
	EscalationInvalidInput          EscalationReason = EscalationReason(secutil.EscalationInvalidInputCode)        // 词法或规范快照之一为零值/无效，失败关闭判定升级
	EscalationCapabilityDrift       EscalationReason = EscalationReason(secutil.EscalationCapabilityDriftCode)     // 操作能力类别发生跨界漂移
	EscalationTargetNodeDrift       EscalationReason = EscalationReason(secutil.EscalationTargetNodeDriftCode)     // 目标节点身份发生漂移
	EscalationEndpointDrift         EscalationReason = EscalationReason(secutil.EscalationEndpointDriftCode)       // 目标 SSH 端点（主机或端口）发生漂移
	EscalationVerdictTightened      EscalationReason = EscalationReason(secutil.EscalationVerdictTightenedCode)    // 二值安全判定由 Allow 收紧为 Deny
	EscalationRiskIncreased         EscalationReason = EscalationReason(secutil.EscalationRiskIncreasedCode)       // 操作风险等级升高
	EscalationDecisionTightened     EscalationReason = EscalationReason(secutil.EscalationDecisionTightenedCode)   // 护栏决策收紧
	EscalationDecisionRiskIncreased EscalationReason = EscalationReason(secutil.EscalationDecisionRiskIncrCode)    // 同为 NeedApproval 决策但内部审批风险等级升高
	EscalationProtectedTransition   EscalationReason = EscalationReason(secutil.EscalationProtectedTransitionCode) // 路径由非受保护区进入受保护区
	EscalationProtectedRedirect     EscalationReason = EscalationReason(secutil.EscalationProtectedRedirectCode)   // 受保护路径发生软链重定向或新增受保护分区（含 Protected-A -> Protected-B）
	EscalationRecursiveExpanded     EscalationReason = EscalationReason(secutil.EscalationRecursiveExpandedCode)   // 同路径由非递归翻转为递归，或未匹配规范递归根数量净增
	EscalationPathPresenceDrift     EscalationReason = EscalationReason(secutil.EscalationPathPresenceDriftCode)   // 路径集合在空集与非空集之间发生结构性漂移
)

// IsValid 报告 r 是否为明确的已定义升级原因（不含零值 EscalationUnknown）。
func (r EscalationReason) IsValid() bool {
	return r >= EscalationInvalidInput && r <= EscalationPathPresenceDrift
}

// String 返回升级原因的规范小写标识。
func (r EscalationReason) String() string {
	return secutil.EscalationReasonName(uint8(r))
}

// ParseEscalationReason 解析规范小写升级原因标识。
func ParseEscalationReason(raw string) (EscalationReason, error) {
	return secutil.ParseEnumByName(raw, EscalationInvalidInput, EscalationPathPresenceDrift, EscalationUnknown, EscalationReason.String, ErrInvalidScopeSnapshot)
}

// AppendText 实现 encoding.TextAppender（值接收者）；对零值 EscalationUnknown 失败关闭。
func (r EscalationReason) AppendText(b []byte) ([]byte, error) {
	return secutil.AppendValidText(b, r.IsValid(), r.String(), ErrInvalidScopeSnapshot, uint8(r))
}

// MarshalText 实现 encoding.TextMarshaler（值接收者）。
func (r EscalationReason) MarshalText() ([]byte, error) { return r.AppendText(nil) }

// UnmarshalText 实现 encoding.TextUnmarshaler；失败时重置为 EscalationUnknown。
func (r *EscalationReason) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(r, EscalationUnknown, text, ParseEscalationReason)
}

// ScopeEscalationResult 保存 InspectScopeEscalation 的纯函数判定结论与审计诊断详情；
// 内置正向有效门控 valid bool，未初始化零值调用 Escalated() 时严格失败关闭返回 true。
//
//xops:opaque
//xops:failclosed
type ScopeEscalationResult struct {
	escalated           bool
	reasons             []EscalationReason
	addedProtectedPaths []string
	valid               bool
}

// IsValid 报告 ScopeEscalationResult 是否由有效判定或反序列化产生。
func (r ScopeEscalationResult) IsValid() bool { return r.valid }

// IsZero 报告 ScopeEscalationResult 是否为未初始化无效零值。
func (r ScopeEscalationResult) IsZero() bool { return !r.valid }

// Escalated 报告规范化后的作用域相较词法预检是否发生升级、受保护重定向或输入异常；零值失败关闭返回 true。
func (r ScopeEscalationResult) Escalated() bool { return !r.valid || r.escalated }

// Equal 严格比对两个 ScopeEscalationResult 是否均有效且全部结论字段一致（无效零值永不相等）。
func (r ScopeEscalationResult) Equal(other ScopeEscalationResult) bool {
	return r.valid && other.valid && r.escalated == other.escalated &&
		slices.Equal(r.reasons, other.reasons) && slices.Equal(r.addedProtectedPaths, other.addedProtectedPaths)
}

// Reasons 返回按固定顺序排列的升级原因防御性拷贝；零值返回 EscalationInvalidInput。
func (r ScopeEscalationResult) Reasons() []EscalationReason {
	if !r.valid {
		return []EscalationReason{EscalationInvalidInput}
	}
	return slices.Clone(r.reasons)
}

// AddedProtectedPaths 返回规范化阶段新增或重定向命中的受保护路径列表防御性拷贝。
func (r ScopeEscalationResult) AddedProtectedPaths() []string {
	if !r.valid {
		return nil
	}
	return slices.Clone(r.addedProtectedPaths)
}

// HasReason 报告结果中是否包含指定的升级原因。
func (r ScopeEscalationResult) HasReason(target EscalationReason) bool {
	if !r.valid {
		return target == EscalationInvalidInput
	}
	return slices.Contains(r.reasons, target)
}

// CanonicalScopeEscalated 纯数学判定词法预检快照 lexical 与规范化解析快照 canonical 之间
// 是否发生安全作用域升级、受保护分区重定向（含同风险同决策的 Protected-A -> Protected-B）或目标漂移（INV-E5）。
// 遵循严格失败关闭原则：任一快照无效或为零值时恒返回 true。
func CanonicalScopeEscalated(lexical, canonical ScopeSnapshot) bool {
	return InspectScopeEscalation(lexical, canonical).Escalated()
}

// InspectScopeEscalation 对 lexical 与 canonical 快照执行完整多维升级检测，返回确定性诊断结果。
func InspectScopeEscalation(lexical, canonical ScopeSnapshot) ScopeEscalationResult {
	if !lexical.IsValid() || !canonical.IsValid() {
		return ScopeEscalationResult{escalated: true, reasons: []EscalationReason{EscalationInvalidInput}, valid: true}
	}
	lexIn := secutil.ScopeCompareInput{
		Capability: uint8(lexical.capability), TargetNode: lexical.targetNode,
		EndpointEqual:      equalOpt(lexical.endpoint, canonical.endpoint),
		VerdictCompare:     canonical.verdict.Compare(lexical.verdict),
		RiskCompare:        canonical.risk.CompareSeverity(lexical.risk),
		DecisionCompare:    canonical.decision.Kind().CompareStrictness(lexical.decision.Kind()),
		ApprovalRiskHigher: decisionApprovalRiskIncreased(lexical.decision, canonical.decision),
		HasProtected:       lexical.HasProtectedPath(), Paths: toPathRecords(lexical.paths),
	}
	canIn := secutil.ScopeCompareInput{
		Capability: uint8(canonical.capability), TargetNode: canonical.targetNode,
		HasProtected: canonical.HasProtectedPath(), Paths: toPathRecords(canonical.paths),
	}
	codes, addedProtected := secutil.InspectScopeDiff(lexIn, canIn)
	var reasons []EscalationReason
	if len(codes) > 0 {
		reasons = make([]EscalationReason, len(codes))
		for i, c := range codes {
			reasons[i] = EscalationReason(c)
		}
	}
	return ScopeEscalationResult{escalated: len(reasons) > 0, reasons: reasons, addedProtectedPaths: addedProtected, valid: true}
}

func decisionApprovalRiskIncreased(lexical, canonical GuardrailDecision) bool {
	lexNA, okL := lexical.(*DecisionNeedApproval)
	canNA, okC := canonical.(*DecisionNeedApproval)
	return okL && okC && lexNA.IsValid() && canNA.IsValid() && canNA.risk.CompareSeverity(lexNA.risk) > 0
}

func toPathRecords(paths []ScopedPath) []secutil.PathRecord {
	out := make([]secutil.PathRecord, len(paths))
	for i, p := range paths {
		out[i] = secutil.PathRecord{Path: p.path, Recursive: p.recursive, ProtectedZones: p.protectedZones}
	}
	return out
}
