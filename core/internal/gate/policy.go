package gate

import (
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate/internal/policyeval"
)

// StrictDefaultProtectedPatterns 返回 RFC §4.2 定义的默认高危受保护路径模式副本。
func StrictDefaultProtectedPatterns() []string {
	return policyeval.StrictDefaultProtectedPatterns()
}

// GuardrailPolicySpec 是构造不可变 GuardrailPolicy 的显式规格（严禁使用裸 time.Duration）。
type GuardrailPolicySpec struct {
	ApprovalThreshold    security.RiskLevel                       // 必填：全局基础审批风险阈值（如 RiskModerate）
	NoElicitFallback     NoElicitFallback                         // 不可交互回退策略（零值为 NoElicitFallbackDeny）
	NodeOverrides        algebraic.Option[security.NodeOverrides] // 可选：节点通配符覆写格（None 等价 EmptyNodeOverrides）
	ProtectedRules       []pathalg.ProtectedRule                  // 可选：带显式分区标签的受保护路径规则集
	ProtectedPathRisk    algebraic.Option[security.RiskLevel]     // 可选：命中受保护路径时提升的最低风险（默认 RiskDangerous）
	ApprovalTTL          algebraic.Option[algebraic.Duration]     // 可选：审批信封有效期（默认 5m，范围 (0, 24h]）
	MaxPendingChallenges int                                      // 可选：挂起待审批挑战容量上限（0 使用默认 256，负值拒绝）
	MaxReplayHistory     int                                      // 可选：已消费/作废信封防重放记录上限（0 使用默认 4096，负值拒绝）
}

// GuardrailPolicy 表示经过完整校验且带确定性密码学摘要的不可变安全护栏策略；
// 零值恒无效并失败关闭，严禁通过零值或 nil 逃逸策略求值。
//
//xops:opaque
//xops:failclosed
type GuardrailPolicy struct {
	approvalThreshold security.RiskLevel
	noElicitFallback  NoElicitFallback
	nodeOverrides     security.NodeOverrides
	protectedMatcher  pathalg.ProtectedPathMatcher
	protectedPathRisk security.RiskLevel
	approvalTTL       algebraic.Duration
	maxPending        int
	maxReplayHistory  int
	digest            security.Digest
	valid             bool
}

// NewGuardrailPolicy 校验全部阈值、节点覆盖格、受保护路径规则、审批 TTL 与容量上限，
// 并计算确定性策略摘要，构造不可变 GuardrailPolicy。
func NewGuardrailPolicy(spec GuardrailPolicySpec) (GuardrailPolicy, error) {
	if !spec.ApprovalThreshold.IsValid() {
		return GuardrailPolicy{}, domi18n.EF(ErrInvalidPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "approval_threshold"))
	}
	if !spec.NoElicitFallback.IsValid() {
		return GuardrailPolicy{}, domi18n.WrapSentinel(ErrInvalidPolicy, ErrInvalidFallback)
	}
	overrides, err := policyeval.ResolveOverrides(spec.NodeOverrides, ErrInvalidPolicy)
	if err != nil {
		return GuardrailPolicy{}, err
	}
	protRisk, err := policyeval.ResolveProtectedRisk(spec.ProtectedPathRisk, ErrInvalidPolicy)
	if err != nil {
		return GuardrailPolicy{}, err
	}
	ttl, err := policyeval.ResolveApprovalTTL(spec.ApprovalTTL, ErrInvalidPolicy)
	if err != nil {
		return GuardrailPolicy{}, err
	}
	maxPend, maxReplay, err := policyeval.ResolveLimits(spec.MaxPendingChallenges, spec.MaxReplayHistory, ErrInvalidPolicy)
	if err != nil {
		return GuardrailPolicy{}, err
	}
	matcher, err := pathalg.NewClassifiedProtectedPathMatcher(spec.ProtectedRules)
	if err != nil {
		return GuardrailPolicy{}, domi18n.WrapSentinel(ErrInvalidPolicy, err)
	}
	dig := policyeval.ComputePolicyDigest(spec.ApprovalThreshold, uint8(spec.NoElicitFallback), overrides, spec.ProtectedRules, protRisk, ttl)
	return GuardrailPolicy{
		approvalThreshold: spec.ApprovalThreshold,
		noElicitFallback:  spec.NoElicitFallback,
		nodeOverrides:     overrides,
		protectedMatcher:  matcher,
		protectedPathRisk: protRisk,
		approvalTTL:       ttl,
		maxPending:        maxPend,
		maxReplayHistory:  maxReplay,
		digest:            dig,
		valid:             true,
	}, nil
}

// NewGuardrailPolicyFromPatterns 便捷编译一组受保护路径模式字符串并构造 GuardrailPolicy。
func NewGuardrailPolicyFromPatterns(threshold security.RiskLevel, fallback NoElicitFallback, patterns []string) (GuardrailPolicy, error) {
	rules, err := policyeval.ParseProtectedRules(patterns, ErrInvalidPolicy)
	if err != nil {
		return GuardrailPolicy{}, err
	}
	return NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: threshold,
		NoElicitFallback:  fallback,
		ProtectedRules:    rules,
	})
}

// GuardrailPolicy 只读访问器（零值恒失败关闭）。
func (p GuardrailPolicy) IsValid() bool {
	return p.valid && p.approvalThreshold.IsValid() && p.noElicitFallback.IsValid() &&
		p.nodeOverrides.IsValid() && p.protectedMatcher.IsValid() && p.protectedPathRisk.IsValid() &&
		p.approvalTTL.IsPositive() && p.digest.IsValid()
}
func (p GuardrailPolicy) IsZero() bool { return !p.IsValid() }
func (p GuardrailPolicy) ApprovalThreshold() security.RiskLevel {
	if !p.IsValid() {
		return security.RiskUnknown
	}
	return p.approvalThreshold
}
func (p GuardrailPolicy) NoElicitFallback() NoElicitFallback {
	if !p.IsValid() {
		return NoElicitFallbackDeny
	}
	return p.noElicitFallback
}
func (p GuardrailPolicy) NodeOverrides() security.NodeOverrides { return p.nodeOverrides }
func (p GuardrailPolicy) ProtectedPathRisk() security.RiskLevel {
	if !p.IsValid() {
		return security.RiskUnknown
	}
	return p.protectedPathRisk
}
func (p GuardrailPolicy) ApprovalTTL() algebraic.Duration { return p.approvalTTL }
func (p GuardrailPolicy) Digest() security.Digest         { return p.digest }
func (p GuardrailPolicy) ProtectedRuleCount() int {
	if !p.IsValid() {
		return 0
	}
	return p.protectedMatcher.RuleCount()
}

// MatchScopedPaths 使用策略内已编译的受保护路径匹配器对普通与递归路径求值，
// 返回携带完整受保护分区标签的 []security.ScopedPath 及是否存在受保护路径命中。
func (p GuardrailPolicy) MatchScopedPaths(paths, recursivePaths []string) ([]security.ScopedPath, bool, error) {
	if !p.IsValid() {
		return nil, false, ErrInvalidPolicy
	}
	return policyeval.MatchScopedPaths(p.protectedMatcher, paths, recursivePaths)
}

// evaluateScopeSnapshot 按有界安全格对单阶段绑定与路径集合求值，生成不可变 security.ScopeSnapshot。
func (p GuardrailPolicy) evaluateScopeSnapshot(
	profile PolicyProfileKind,
	binding security.OperationBinding,
	baseRisk security.RiskLevel,
	verdict security.Verdict,
	floor algebraic.Option[security.GuardrailDecision],
	paths, recursivePaths []string,
) (security.ScopeSnapshot, error) {
	return policyeval.EvaluateScopeSnapshot(policyeval.ScopeEvalInput{
		PolicyValid:       p.IsValid(),
		ProfileValid:      profile.IsValid(),
		Profile:           uint8(profile),
		ApprovalThreshold: p.approvalThreshold,
		ProtectedPathRisk: p.protectedPathRisk,
		NodeOverrides:     p.nodeOverrides,
		ProtectedMatcher:  p.protectedMatcher,
		Binding:           binding,
		BaseRisk:          baseRisk,
		Verdict:           verdict,
		Floor:             floor,
		Paths:             paths,
		RecursivePaths:    recursivePaths,
		ErrInvalidPolicy:  ErrInvalidPolicy,
		ErrAuthDenied:     ErrAuthorizationDenied,
	})
}

const defaultApprovalTTL = policyeval.DefaultApprovalTTL

func zeroVal[T any]() (z T)               { return z }
func isValidRFC3339Time(t time.Time) bool { return policyeval.IsValidRFC3339Time(t) }

func directOperatorBaseDecision(ovDec security.GuardrailDecision) security.GuardrailDecision {
	return policyeval.DirectOperatorBaseDecision(ovDec)
}
