// Package policyeval 提供 core/internal/gate 使用的零锁无状态纯函数辅助：
// 涵盖护栏策略校验、摘要计算、作用域求值、两步挑战绑定一致性校验、文本/错误码归一化与终态审计分类。
// 能力证明 Authorized[C]、作用域门控 WithAuthorized[C]、执行结果记录器与 Gate 权威状态机仍独占保留在 core/internal/gate。
package policyeval

import (
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
)

// 护栏策略与审计归一化常量。
const (
	GuardrailPolicyDigestTag = "xops.gate.guardrail_policy.v1"
	MaxReasonBytes           = 512
	MaxSummaryBytes          = 512
	MaxAuditErrorCodeLen     = 64
	DefaultPendingCapacity   = 256
	DefaultReplayHistoryCap  = 4096
	DefaultApprovalTTL       = 5 * time.Minute
	MaxApprovalTTL           = 24 * time.Hour
)

// StrictDefaultProtectedPatterns 返回 RFC §4.2 定义的默认高危受保护路径模式副本。
func StrictDefaultProtectedPatterns() []string {
	return []string{"/etc/**", "/root/**", "C:/Windows/**"}
}

// ParseProtectedRules 编译一组受保护路径模式字符串为 pathalg.ProtectedRule 切片。
func ParseProtectedRules(patterns []string, errInvalidPolicy error) ([]pathalg.ProtectedRule, error) {
	rules := make([]pathalg.ProtectedRule, 0, len(patterns))
	for _, pat := range patterns {
		r, err := pathalg.ParseProtectedRule(pat)
		if err != nil {
			return nil, domi18n.WrapSentinel(errInvalidPolicy, err)
		}
		rules = append(rules, r)
	}
	return rules, nil
}

// ResolveOverrides 解析可选节点覆盖格（None 回退为空覆盖格，无效值失败关闭）。
func ResolveOverrides(opt algebraic.Option[security.NodeOverrides], errInvalidPolicy error) (security.NodeOverrides, error) {
	ov, ok := opt.Get()
	if !ok {
		return security.EmptyNodeOverrides(), nil
	}
	if !ov.IsValid() {
		return Zero[security.NodeOverrides](), domi18n.EF(errInvalidPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "node_overrides"))
	}
	return ov, nil
}

// ResolveProtectedRisk 解析命中受保护路径时提升的最低风险等级（默认 RiskDangerous）。
func ResolveProtectedRisk(opt algebraic.Option[security.RiskLevel], errInvalidPolicy error) (security.RiskLevel, error) {
	r, ok := opt.Get()
	if !ok {
		return security.RiskDangerous, nil
	}
	if !r.IsValid() {
		return security.RiskUnknown, domi18n.EF(errInvalidPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "protected_path_risk"))
	}
	return r, nil
}

// ResolveApprovalTTL 解析审批信封有效期（默认 5m，范围 (0, 24h]）。
func ResolveApprovalTTL(opt algebraic.Option[algebraic.Duration], errInvalidPolicy error) (algebraic.Duration, error) {
	d, ok := opt.Get()
	if !ok {
		return algebraic.FromStdDuration(DefaultApprovalTTL), nil
	}
	if !d.IsPositive() || d.Std() > MaxApprovalTTL {
		return algebraic.ZeroDuration(), domi18n.EF(errInvalidPolicy, domi18n.KeyCommonFieldRange, domi18n.Str("field", "approval_ttl"), domi18n.Dur("value", d.Std()), domi18n.Str("min", "1ns"), domi18n.Dur("max", MaxApprovalTTL))
	}
	return d, nil
}

// ResolveLimits 解析挂起挑战容量与已消费防重放历史上限（0 使用默认值，负值拒绝）。
func ResolveLimits(maxPending, maxReplay int, errInvalidPolicy error) (int, int, error) {
	if maxPending < 0 || maxReplay < 0 {
		return 0, 0, domi18n.EF(errInvalidPolicy, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "capacity_limit"))
	}
	if maxPending == 0 {
		maxPending = DefaultPendingCapacity
	}
	if maxReplay == 0 {
		maxReplay = DefaultReplayHistoryCap
	}
	return maxPending, maxReplay, nil
}

// ComputePolicyDigest 对策略核心判定字段（含规范排序去重后的命令黑名单匹配器）计算确定性 SHA-256 摘要，
// 锚定至 ApprovalEnvelope.PolicyDigest，确保策略收紧后旧审批信封立即因摘要失配被拒绝。
func ComputePolicyDigest(
	threshold security.RiskLevel,
	fallback uint8,
	overrides security.NodeOverrides,
	blocked security.BlockedCommandMatcher,
	rules []pathalg.ProtectedRule,
	protRisk security.RiskLevel,
	ttl algebraic.Duration,
	errInvalidPolicy error,
) (security.Digest, error) {
	h := sha256.New()
	writeLenStr := func(s string) {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(len(s)))
		_, _ = h.Write(buf[:])
		_, _ = h.Write([]byte(s))
	}
	writeLenStr(GuardrailPolicyDigestTag)
	_, _ = h.Write([]byte{uint8(threshold), fallback, uint8(protRisk)})
	var numBuf [8]byte
	binary.BigEndian.PutUint64(numBuf[:], uint64(ttl.Std()))
	_, _ = h.Write(numBuf[:])

	ovRules := overrides.Rules()
	binary.BigEndian.PutUint64(numBuf[:], uint64(len(ovRules)))
	_, _ = h.Write(numBuf[:])
	for _, r := range ovRules {
		writeLenStr(r.Pattern())
		_, _ = h.Write([]byte{uint8(r.ApprovalThreshold()), uint8(r.DecisionFloor())})
	}

	if err := blocked.WriteCanonical(h); err != nil {
		return Zero[security.Digest](), domi18n.WrapSentinel(errInvalidPolicy, err)
	}

	sortedRules := make([]string, 0, len(rules))
	for _, r := range rules {
		sortedRules = append(sortedRules, r.Class()+"\x00"+r.Canonical())
	}
	slices.Sort(sortedRules)
	sortedRules = slices.Compact(sortedRules)
	binary.BigEndian.PutUint64(numBuf[:], uint64(len(sortedRules)))
	_, _ = h.Write(numBuf[:])
	for _, item := range sortedRules {
		writeLenStr(item)
	}

	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return security.DigestFromSHA256(sum), nil
}

// ScopeEvalInput 封装无状态护栏快照求值所需的全部不可变输入。
type ScopeEvalInput struct {
	PolicyValid       bool
	ProfileValid      bool
	Profile           uint8
	ApprovalThreshold security.RiskLevel
	ProtectedPathRisk security.RiskLevel
	NodeOverrides     security.NodeOverrides
	BlockedCommands   security.BlockedCommandMatcher
	ProtectedMatcher  pathalg.ProtectedPathMatcher
	Binding           security.OperationBinding
	BaseRisk          security.RiskLevel
	Verdict           security.Verdict
	Floor             algebraic.Option[security.GuardrailDecision]
	Paths             []string
	RecursivePaths    []string
	CommandTexts      []string
	ErrInvalidPolicy  error
	ErrAuthDenied     error
}

// EvaluateScopeSnapshot 按有界安全格对单阶段绑定、路径集合与评估期命令文本求值，生成不可变 security.ScopeSnapshot。
// CommandTexts 仅用于内存黑名单匹配，严禁写入返回的 ScopeSnapshot 或任何审计/事件通道。
func EvaluateScopeSnapshot(in ScopeEvalInput) (security.ScopeSnapshot, error) {
	if !in.PolicyValid || !in.ProfileValid || !in.Binding.IsValid() || !in.BaseRisk.IsValid() || !in.BlockedCommands.IsValid() {
		return Zero[security.ScopeSnapshot](), domi18n.EF(in.ErrInvalidPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "policy_input"))
	}
	scopedPaths, anyProtected, pathErr := MatchScopedPaths(in.ProtectedMatcher, in.Paths, in.RecursivePaths)
	if pathErr != nil {
		return Zero[security.ScopeSnapshot](), domi18n.WrapS(in.ErrAuthDenied, pathErr, domi18n.KeyGateProtectedPathCheckFailed)
	}
	effRisk := in.BaseRisk
	if anyProtected {
		effRisk = effRisk.Join(in.ProtectedPathRisk)
	}
	effVerdict := in.Verdict.Normalize()
	blockedHit := MatchesBlockedCommands(in.BlockedCommands, in.CommandTexts)
	effDec := FoldDecision(in.Profile, in.ApprovalThreshold, in.NodeOverrides, in.Binding, effRisk, effVerdict, in.Floor, anyProtected, blockedHit)
	return security.NewScopeSnapshot(security.ScopeSnapshotSpec{
		Capability: in.Binding.Capability(),
		TargetNode: in.Binding.NodeID(),
		Endpoint:   in.Binding.Endpoint(),
		Verdict:    effVerdict,
		Risk:       effRisk,
		Decision:   effDec,
		Paths:      scopedPaths,
	})
}

// MatchScopedPaths 使用受保护路径匹配器对普通与递归路径求值，返回带分区标签的 ScopedPath 切片及命中标记。
func MatchScopedPaths(matcher pathalg.ProtectedPathMatcher, paths, recursivePaths []string) ([]security.ScopedPath, bool, error) {
	out := make([]security.ScopedPath, 0, len(paths)+len(recursivePaths))
	anyProtected := false
	for _, raw := range paths {
		sp, prot, err := matchSinglePath(matcher, raw, false)
		if err != nil {
			return nil, false, err
		}
		anyProtected = anyProtected || prot
		out = append(out, sp)
	}
	for _, raw := range recursivePaths {
		sp, prot, err := matchSinglePath(matcher, raw, true)
		if err != nil {
			return nil, false, err
		}
		anyProtected = anyProtected || prot
		out = append(out, sp)
	}
	return out, anyProtected, nil
}

func matchSinglePath(matcher pathalg.ProtectedPathMatcher, raw string, recursive bool) (security.ScopedPath, bool, error) {
	var m pathalg.ProtectedMatch
	var err error
	if recursive {
		m, err = matcher.MatchRecursive(raw)
	} else {
		m, err = matcher.Match(raw)
	}
	if err != nil {
		return Zero[security.ScopedPath](), false, err
	}
	sp, err := security.NewScopedPath(raw, recursive, m.Zones()...)
	if err != nil {
		return Zero[security.ScopedPath](), false, err
	}
	return sp, m.Matched(), nil
}

// FoldDecision 按策略配置档、节点覆写格、受保护路径命中、命令黑名单命中、决策下限与二值判定折叠最终 GuardrailDecision。
// 命中命令黑名单（blockedHit == true）在全部 PolicyProfile（包含 DirectOperator）下均折叠为不可审批的 *security.DecisionDeny。
func FoldDecision(
	profile uint8,
	approvalThreshold security.RiskLevel,
	nodeOverrides security.NodeOverrides,
	binding security.OperationBinding,
	effRisk security.RiskLevel,
	verdict security.Verdict,
	floor algebraic.Option[security.GuardrailDecision],
	anyProtected bool,
	blockedHit bool,
) security.GuardrailDecision {
	ovDec := evaluateBindingOverrides(approvalThreshold, nodeOverrides, binding, effRisk)
	var dec security.GuardrailDecision
	switch profile {
	case ProfileDirectOperator:
		dec = DirectOperatorBaseDecision(ovDec)
	case ProfileStrictOperator, ProfileStrictAgent:
		dec = StrictBaseDecision(ovDec, effRisk, anyProtected)
	default:
		return security.NewDecisionDenyWithCode("invalid_profile", "invalid policy profile")
	}
	if fl, ok := floor.Get(); ok {
		dec = security.JoinDecisions(dec, fl)
	}
	if blockedHit {
		dec = security.JoinDecisions(dec, BlockedCommandDecisionDeny())
	}
	if verdict.Denied() {
		dec = security.JoinDecisions(dec, security.NewDecisionDenyWithCode("verdict_denied", "security verdict denied"))
	}
	return dec
}

func evaluateBindingOverrides(threshold security.RiskLevel, overrides security.NodeOverrides, binding security.OperationBinding, effRisk security.RiskLevel) security.GuardrailDecision {
	nodes := binding.NodeIDs()
	primary := binding.NodeID()
	if len(nodes) == 0 {
		return overrides.EvaluateNode(threshold, effRisk, primary)
	}
	all := make([]string, 0, len(nodes)+1)
	if primary != "" {
		all = append(all, primary)
	}
	all = append(all, nodes...)
	return overrides.EvaluateBatch(threshold, effRisk, all...)
}

// DirectOperatorBaseDecision 在 DirectOperator 模式下保留显式 Deny，将其余审批/放行折叠为允许。
func DirectOperatorBaseDecision(ovDec security.GuardrailDecision) security.GuardrailDecision {
	switch d := security.NormalizeDecision(ovDec).(type) {
	case *security.DecisionDeny:
		return d
	case *security.DecisionNeedApproval, *security.DecisionAllow:
		return security.NewDecisionAllow("direct operator profile allow")
	default:
		return security.NewDecisionDenyWithCode("invalid_decision", "unexpected guardrail decision")
	}
}

// StrictBaseDecision 在 Strict 模式下将受保护路径命中与节点覆写决策取最严上界。
func StrictBaseDecision(ovDec security.GuardrailDecision, effRisk security.RiskLevel, anyProtected bool) security.GuardrailDecision {
	dec := security.NormalizeDecision(ovDec)
	if !anyProtected {
		return dec
	}
	protDec, err := security.NewDecisionNeedApproval(effRisk, "operation touches protected path")
	if err != nil {
		return security.NewDecisionDenyWithCode("invalid_protected_risk", err.Error())
	}
	return security.JoinDecisions(dec, protDec)
}

// MergeDecisionFloor 将词法与规范化两阶段的可选决策下限按半格最严序合并。
func MergeDecisionFloor(
	a, b algebraic.Option[security.GuardrailDecision],
) algebraic.Option[security.GuardrailDecision] {
	va, okA := a.Get()
	vb, okB := b.Get()
	switch {
	case okA && okB:
		return algebraic.Some(security.JoinDecisions(va, vb))
	case okA:
		return a
	case okB:
		return b
	default:
		return algebraic.None[security.GuardrailDecision]()
	}
}
