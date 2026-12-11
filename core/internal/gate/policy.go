package gate

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const DefaultMaxReplayHistory = 4096

func StrictDefaultProtectedPatterns() []string {
	return []string{"/etc/**", "C:/Windows/**"}
}

type GuardrailPolicySpec struct {
	ApprovalThreshold security.RiskLevel
	NodeOverrides     algebraic.Option[security.NodeOverrides]
	BlockedCommands   algebraic.Option[security.BlockedCommandMatcher]
	BlockedPatterns   []string
	ProtectedRules    []pathalg.ProtectedRule
	ProtectedPathRisk algebraic.Option[security.RiskLevel]
	ApprovalTTL       algebraic.Option[algebraic.Duration]
	MaxReplayHistory  int
	AuditCommandMode  algebraic.Option[security.AuditCommandMode]
}

//xops:opaque
//xops:failclosed
type GuardrailPolicy struct {
	approvalThreshold security.RiskLevel
	nodeOverrides     security.NodeOverrides
	blockedCommands   security.BlockedCommandMatcher
	protectedMatcher  pathalg.ProtectedPathMatcher
	protectedPathRisk security.RiskLevel
	approvalTTL       algebraic.Duration
	maxReplayHistory  int
	auditCommandMode  security.AuditCommandMode
	digest            security.Digest
	valid             bool
}

func NewGuardrailPolicy(spec GuardrailPolicySpec) (GuardrailPolicy, error) {
	if !spec.ApprovalThreshold.IsValid() {
		return GuardrailPolicy{}, domi18n.EF(ErrInvalidPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "approval_threshold"))
	}
	overrides, err := resolveOverrides(spec.NodeOverrides)
	if err != nil {
		return GuardrailPolicy{}, err
	}
	blocked, err := resolveBlockedCommands(spec.BlockedCommands, spec.BlockedPatterns)
	if err != nil {
		return GuardrailPolicy{}, err
	}
	protRisk, err := resolveProtectedRisk(spec.ProtectedPathRisk)
	if err != nil {
		return GuardrailPolicy{}, err
	}
	ttl, err := resolveApprovalTTL(spec.ApprovalTTL)
	if err != nil {
		return GuardrailPolicy{}, err
	}
	maxReplay, err := resolveReplayHistoryCap(spec.MaxReplayHistory)
	if err != nil {
		return GuardrailPolicy{}, err
	}
	auditCmdMode, err := resolveAuditCommandMode(spec.AuditCommandMode)
	if err != nil {
		return GuardrailPolicy{}, err
	}
	matcher, err := pathalg.NewClassifiedProtectedPathMatcher(spec.ProtectedRules)
	if err != nil {
		return GuardrailPolicy{}, domi18n.WrapSentinel(ErrInvalidPolicy, err)
	}
	dig, err := computePolicyDigest(spec.ApprovalThreshold, overrides, blocked, spec.ProtectedRules, protRisk, ttl)
	if err != nil {
		return GuardrailPolicy{}, err
	}
	return GuardrailPolicy{
		approvalThreshold: spec.ApprovalThreshold,
		nodeOverrides:     overrides,
		blockedCommands:   blocked,
		protectedMatcher:  matcher,
		protectedPathRisk: protRisk,
		approvalTTL:       ttl,
		maxReplayHistory:  maxReplay,
		auditCommandMode:  auditCmdMode,
		digest:            dig,
		valid:             true,
	}, nil
}

func NewGuardrailPolicyFromPatterns(threshold security.RiskLevel, patterns []string) (GuardrailPolicy, error) {
	rules, err := parseProtectedRules(patterns)
	if err != nil {
		return GuardrailPolicy{}, err
	}
	return NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: threshold,
		ProtectedRules:    rules,
	})
}

func (p GuardrailPolicy) IsValid() bool {
	return p.valid && p.approvalThreshold.IsValid() &&
		p.nodeOverrides.IsValid() && p.blockedCommands.IsValid() &&
		p.protectedMatcher.IsValid() && p.protectedPathRisk.IsValid() &&
		p.approvalTTL.IsPositive() && p.auditCommandMode.IsValid() && p.digest.IsValid()
}
func (p GuardrailPolicy) IsZero() bool { return !p.IsValid() }
func (p GuardrailPolicy) ApprovalThreshold() security.RiskLevel {
	if !p.IsValid() {
		return security.RiskUnknown
	}
	return p.approvalThreshold
}
func (p GuardrailPolicy) NodeOverrides() security.NodeOverrides { return p.nodeOverrides }

func (p GuardrailPolicy) BlockedCommands() security.BlockedCommandMatcher {
	return algebraic.OrZero(p.IsValid(), p.blockedCommands)
}

func (p GuardrailPolicy) MatchesBlockedCommands(commandTexts []string) bool {
	if !p.IsValid() {
		return true
	}
	return matchesBlockedCommands(p.blockedCommands, commandTexts)
}
func (p GuardrailPolicy) ProtectedPathRisk() security.RiskLevel {
	if !p.IsValid() {
		return security.RiskUnknown
	}
	return p.protectedPathRisk
}
func (p GuardrailPolicy) ApprovalTTL() algebraic.Duration { return p.approvalTTL }
func (p GuardrailPolicy) AuditCommandMode() security.AuditCommandMode {
	return algebraic.OrZero(p.IsValid(), p.auditCommandMode)
}
func (p GuardrailPolicy) Digest() security.Digest { return p.digest }
func (p GuardrailPolicy) ProtectedRuleCount() int {
	if !p.IsValid() {
		return 0
	}
	return p.protectedMatcher.RuleCount()
}

func (p GuardrailPolicy) MatchScopedPaths(paths, recursivePaths []string) ([]security.ScopedPath, bool, error) {
	if !p.IsValid() {
		return nil, false, ErrInvalidPolicy
	}
	return matchScopedPaths(p.protectedMatcher, paths, recursivePaths)
}

func (p GuardrailPolicy) evaluateScopeSnapshot(
	profile PolicyProfileKind,
	binding security.OperationBinding,
	baseRisk security.RiskLevel,
	verdict security.Verdict,
	floor algebraic.Option[security.GuardrailDecision],
	paths, recursivePaths, commandTexts []string,
) (security.ScopeSnapshot, error) {
	if !p.IsValid() || !profile.IsValid() || !binding.IsValid() || !baseRisk.IsValid() || !p.blockedCommands.IsValid() {
		return algebraic.Zero[security.ScopeSnapshot](), domi18n.EF(ErrInvalidPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "policy_input"))
	}
	scopedPaths, anyProtected, pathErr := matchScopedPaths(p.protectedMatcher, paths, recursivePaths)
	if pathErr != nil {
		return algebraic.Zero[security.ScopeSnapshot](), domi18n.WrapS(ErrAuthorizationDenied, pathErr, domi18n.KeyGateProtectedPathCheckFailed)
	}
	effRisk := baseRisk
	if anyProtected {
		effRisk = effRisk.Join(p.protectedPathRisk)
	}
	effVerdict := verdict.Normalize()
	blockedHit := matchesBlockedCommands(p.blockedCommands, commandTexts)
	effDec := foldDecision(profile, p.approvalThreshold, p.nodeOverrides, binding, effRisk, effVerdict, floor, anyProtected, blockedHit)
	return security.NewScopeSnapshot(security.ScopeSnapshotSpec{
		Capability: binding.Capability(),
		TargetNode: binding.NodeID(),
		Endpoint:   binding.Endpoint(),
		Verdict:    effVerdict,
		Risk:       effRisk,
		Decision:   effDec,
		Paths:      scopedPaths,
	})
}
