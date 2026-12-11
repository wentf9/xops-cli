package gate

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

const (
	guardrailPolicyDigestTag = "xops.gate.guardrail_policy.v2"
	maxReasonBytes           = 512
	maxSummaryBytes          = 512
	maxAuditCommandBytes     = 4096
	maxAuditRedactScanBytes  = 64 * 1024
	maxAuditErrorCodeLen     = 64
	defaultApprovalTTL       = 5 * time.Minute
	maxApprovalTTL           = 24 * time.Hour

	blockedCommandDenyCode   = "blocked_command"
	blockedCommandDenyReason = "command matched blocked pattern"
)

func resolveBlockedCommands(
	opt algebraic.Option[security.BlockedCommandMatcher],
	patterns []string,
) (security.BlockedCommandMatcher, error) {
	base := security.EmptyBlockedCommandMatcher()
	if m, ok := opt.Get(); ok {
		if !m.IsValid() {
			return algebraic.Zero[security.BlockedCommandMatcher](), domi18n.EF(ErrInvalidPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "blocked_commands"))
		}
		base = m
	}
	if len(patterns) == 0 {
		return base, nil
	}
	fromPatterns, err := security.NewBlockedCommandMatcher(patterns)
	if err != nil {
		return algebraic.Zero[security.BlockedCommandMatcher](), domi18n.WrapSentinel(ErrInvalidPolicy, err)
	}
	merged := base.Join(fromPatterns)
	if !merged.IsValid() {
		return algebraic.Zero[security.BlockedCommandMatcher](), domi18n.EF(ErrInvalidPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "blocked_commands"))
	}
	return merged, nil
}

func matchesBlockedCommands(matcher security.BlockedCommandMatcher, commandTexts []string) bool {
	if !matcher.IsValid() {
		return true
	}
	if matcher.Len() == 0 {
		return false
	}
	for _, txt := range commandTexts {
		if matcher.Matches(txt) {
			return true
		}
	}
	return false
}

func blockedCommandDecisionDeny() *security.DecisionDeny {
	return security.NewDecisionDenyWithCode(blockedCommandDenyCode, blockedCommandDenyReason)
}

func parseProtectedRules(patterns []string) ([]pathalg.ProtectedRule, error) {
	rules := make([]pathalg.ProtectedRule, 0, len(patterns))
	for _, pat := range patterns {
		r, err := pathalg.ParseProtectedRule(pat)
		if err != nil {
			return nil, domi18n.WrapSentinel(ErrInvalidPolicy, err)
		}
		rules = append(rules, r)
	}
	return rules, nil
}

func resolveOverrides(opt algebraic.Option[security.NodeOverrides]) (security.NodeOverrides, error) {
	ov, ok := opt.Get()
	if !ok {
		return security.EmptyNodeOverrides(), nil
	}
	if !ov.IsValid() {
		return algebraic.Zero[security.NodeOverrides](), domi18n.EF(ErrInvalidPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "node_overrides"))
	}
	return ov, nil
}

func resolveProtectedRisk(opt algebraic.Option[security.RiskLevel]) (security.RiskLevel, error) {
	r, ok := opt.Get()
	if !ok {
		return security.RiskDangerous, nil
	}
	if !r.IsValid() {
		return security.RiskUnknown, domi18n.EF(ErrInvalidPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "protected_path_risk"))
	}
	return r, nil
}

func resolveApprovalTTL(opt algebraic.Option[algebraic.Duration]) (algebraic.Duration, error) {
	d, ok := opt.Get()
	if !ok {
		return algebraic.FromStdDuration(defaultApprovalTTL), nil
	}
	if !d.IsPositive() || d.Std() > maxApprovalTTL {
		return algebraic.ZeroDuration(), domi18n.EF(
			ErrInvalidPolicy,
			domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "approval_ttl"),
			domi18n.Dur("value", d.Std()),
			domi18n.Str("min", "1ns"),
			domi18n.Dur("max", maxApprovalTTL),
		)
	}
	return d, nil
}

func resolveReplayHistoryCap(maxReplay int) (int, error) {
	if maxReplay < 0 {
		return 0, domi18n.EF(ErrInvalidPolicy, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "capacity_limit"))
	}
	if maxReplay == 0 {
		maxReplay = DefaultMaxReplayHistory
	}
	return maxReplay, nil
}

func resolveAuditCommandMode(opt algebraic.Option[security.AuditCommandMode]) (security.AuditCommandMode, error) {
	m, ok := opt.Get()
	if !ok {
		return security.AuditCommandModeRedacted, nil
	}
	if !m.IsValid() {
		return security.AuditCommandModeInvalid, domi18n.EF(ErrInvalidPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "audit_command_mode"))
	}
	return m, nil
}

func computePolicyDigest(
	threshold security.RiskLevel,
	overrides security.NodeOverrides,
	blocked security.BlockedCommandMatcher,
	rules []pathalg.ProtectedRule,
	protRisk security.RiskLevel,
	ttl algebraic.Duration,
) (security.Digest, error) {
	h := sha256.New()
	writeLenStr := func(s string) {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(len(s)))
		_, _ = h.Write(buf[:])
		_, _ = h.Write([]byte(s))
	}
	writeLenStr(guardrailPolicyDigestTag)
	_, _ = h.Write([]byte{uint8(threshold), uint8(protRisk)})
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
		return algebraic.Zero[security.Digest](), domi18n.WrapSentinel(ErrInvalidPolicy, err)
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

func matchScopedPaths(matcher pathalg.ProtectedPathMatcher, paths, recursivePaths []string) ([]security.ScopedPath, bool, error) {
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
		return algebraic.Zero[security.ScopedPath](), false, err
	}
	sp, err := security.NewScopedPath(raw, recursive, m.Zones()...)
	if err != nil {
		return algebraic.Zero[security.ScopedPath](), false, err
	}
	return sp, m.Matched(), nil
}

func foldDecision(
	profile PolicyProfileKind,
	approvalThreshold security.RiskLevel,
	nodeOverrides security.NodeOverrides,
	binding security.OperationBinding,
	effRisk security.RiskLevel,
	verdict security.Verdict,
	floor algebraic.Option[security.GuardrailDecision],
	anyProtected bool,
	blockedHit bool,
) security.GuardrailDecision {
	ovDec := nodeOverrides.EvaluateBinding(approvalThreshold, effRisk, binding)
	var dec security.GuardrailDecision
	switch profile {
	case PolicyProfileDirectOperator:
		dec = directOperatorBaseDecision(ovDec)
	case PolicyProfileStrictOperator, PolicyProfileStrictAgent:
		dec = strictBaseDecision(ovDec, effRisk, anyProtected)
	default:
		return security.NewDecisionDenyWithCode("invalid_profile", "invalid policy profile")
	}
	if fl, ok := floor.Get(); ok {
		dec = security.JoinDecisions(dec, fl)
	}
	if blockedHit {
		dec = security.JoinDecisions(dec, blockedCommandDecisionDeny())
	}
	if verdict.Denied() {
		dec = security.JoinDecisions(dec, security.NewDecisionDenyWithCode("verdict_denied", "security verdict denied"))
	}
	return dec
}

func directOperatorBaseDecision(ovDec security.GuardrailDecision) security.GuardrailDecision {
	switch d := security.NormalizeDecision(ovDec).(type) {
	case *security.DecisionDeny:
		return d
	case *security.DecisionNeedApproval, *security.DecisionAllow:
		return security.NewDecisionAllow("direct operator profile allow")
	default:
		return security.NewDecisionDenyWithCode("invalid_decision", "unexpected guardrail decision")
	}
}

func strictBaseDecision(ovDec security.GuardrailDecision, effRisk security.RiskLevel, anyProtected bool) security.GuardrailDecision {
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

func mergeDecisionFloor(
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
