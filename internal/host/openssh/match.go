package openssh

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type aliasCandidate struct {
	alias        string
	hostPatterns []string
	originFile   string
	line         int
	origHost     option.OriginalHostSpec
}

func collectConcreteAliases(root *parsedFile) []aliasCandidate {
	seen := make(map[string]bool)
	var out []aliasCandidate
	walkAliasesInFile(root, true, seen, &out)
	return out
}

func walkAliasesInFile(doc *parsedFile, inheritedActive bool, seen map[string]bool, out *[]aliasCandidate) {
	if doc == nil {
		return
	}
	inTopSection := inheritedActive
	for _, stmt := range doc.stmts {
		switch stmt.kind {
		case stmtHost:
			inTopSection = inheritedActive && isUnconditionalHostStmt(stmt)
			appendHostAliases(stmt, seen, out)
		case stmtMatch:
			inTopSection = inheritedActive && isUnconditionalMatchAllStmt(stmt)
		case stmtInclude:
			if inTopSection {
				for _, child := range stmt.included {
					walkAliasesInFile(child, true, seen, out)
				}
			}
		}
	}
}

func isUnconditionalHostStmt(stmt configStmt) bool {
	return len(stmt.patterns) == 1 && stmt.patterns[0] == "*"
}

func isUnconditionalMatchAllStmt(stmt configStmt) bool {
	return stmt.matchCanonical == matchCanonicalNone && !stmt.matchFinal &&
		len(stmt.patterns) == 1 && netaddr.EqualFoldASCII(stmt.patterns[0], "all")
}

func appendHostAliases(stmt configStmt, seen map[string]bool, out *[]aliasCandidate) {
	for _, pat := range stmt.patterns {
		if pat == "" || strings.HasPrefix(pat, "!") || hasGlobMeta(pat) || netaddr.EqualFoldASCII(pat, "none") || seen[pat] {
			continue
		}
		orig, err := option.ParseOriginalHost(pat)
		if err != nil {
			continue
		}
		seen[pat] = true
		*out = append(*out, aliasCandidate{
			alias:        pat,
			hostPatterns: slices.Clone(stmt.patterns),
			originFile:   stmt.file,
			line:         stmt.line,
			origHost:     orig,
		})
	}
}

type evalPass struct {
	passFinal       bool
	useResolvedHost bool
}

type evalContext struct {
	target    option.OriginalHostSpec
	localUser string
	layer     option.OptionLayer
}

func evaluateParsedDocument(doc *parsedFile, target option.OriginalHostSpec, localUser string) (option.OptionLayer, error) {
	ec := &evalContext{
		target:    target,
		localUser: localUser,
		layer:     option.UnsetOptionLayer(),
	}
	if err := ec.evalFile(doc, true, evalPass{passFinal: false, useResolvedHost: false}); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if doc != nil && doc.hasFinal {
		if err := ec.evalFile(doc, true, evalPass{passFinal: true, useResolvedHost: true}); err != nil {
			return option.UnsetOptionLayer(), err
		}
	}
	return ec.layer, nil
}

func (ec *evalContext) evalFile(doc *parsedFile, parentActive bool, pass evalPass) error {
	if doc == nil {
		return nil
	}
	active := parentActive
	for _, stmt := range doc.stmts {
		var err error
		active, err = ec.evalStmt(stmt, parentActive, active, pass)
		if err != nil {
			return err
		}
	}
	return nil
}

func (ec *evalContext) evalStmt(stmt configStmt, parentActive, active bool, pass evalPass) (bool, error) {
	switch stmt.kind {
	case stmtHost:
		return ec.evalHostStmt(stmt, parentActive, pass), nil
	case stmtMatch:
		return ec.evalMatchStmt(stmt, parentActive, pass), nil
	case stmtInclude:
		return ec.evalIncludeStmt(stmt, active, pass)
	case stmtDirective:
		if active && stmt.hasParsed {
			ec.layer = ec.layer.ApplyParsedOption(stmt.parsed)
		}
		return active, nil
	default:
		return false, i18n.EF(ErrInvalidConfig, i18n.KeyHostInvalidField, i18n.Str("field", "stmt.kind"))
	}
}

func (ec *evalContext) evalHostStmt(stmt configStmt, parentActive bool, pass evalPass) bool {
	if !parentActive {
		return false
	}
	candidate := ec.target.String()
	if pass.useResolvedHost {
		candidate = ec.currentEffectiveHost()
	}
	return matchHostPatternList(candidate, stmt.patterns)
}

func (ec *evalContext) evalIncludeStmt(stmt configStmt, active bool, pass evalPass) (bool, error) {
	if !active {
		return false, nil
	}
	for _, child := range stmt.included {
		if err := ec.evalFile(child, true, pass); err != nil {
			return false, err
		}
	}
	return true, nil
}

func (ec *evalContext) evalMatchStmt(stmt configStmt, parentActive bool, pass evalPass) bool {
	if !parentActive || stmt.matchCanonical == matchCanonicalOnly || (stmt.matchFinal && !pass.passFinal) {
		return false
	}
	return ec.evalMatchCriteria(stmt.patterns)
}

func validateMatchTokens(tokens []string) (hasFinal bool, canonMode matchCanonicalMode, err error) {
	if len(tokens) == 0 {
		return false, matchCanonicalNone, i18n.E(i18n.KeyHostOpenSSHMatchMissingCriteria)
	}
	criteriaCount := 0
	for i := 0; i < len(tokens); {
		kw, negated, inlineVal, hasEq := parseMatchKeyword(tokens[i])
		i++
		if kw == "" {
			return false, matchCanonicalNone, i18n.E(i18n.KeyHostOpenSSHMatchMissingCriteria)
		}
		nextIdx, isFinal, stepCanon, isCrit, stepErr := validateMatchStep(kw, negated, inlineVal, hasEq, tokens, i, criteriaCount, hasFinal, canonMode)
		if stepErr != nil {
			return false, matchCanonicalNone, stepErr
		}
		hasFinal = hasFinal || isFinal
		if stepCanon != matchCanonicalNone {
			canonMode = stepCanon
		}
		if isCrit {
			criteriaCount++
		}
		i = nextIdx
	}
	if criteriaCount == 0 {
		return false, matchCanonicalNone, i18n.E(i18n.KeyHostOpenSSHMatchMissingCriteria)
	}
	return hasFinal, canonMode, nil
}

func validateMatchStep(
	kw string,
	negated bool,
	inlineVal string,
	hasEq bool,
	tokens []string,
	idx, criteriaCount int,
	seenFinal bool,
	seenCanonical matchCanonicalMode,
) (nextIdx int, isFinal bool, stepCanon matchCanonicalMode, isCrit bool, err error) {
	switch kw {
	case "all":
		if negated || hasEq || criteriaCount > 0 || idx != len(tokens) || (seenFinal && seenCanonical != matchCanonicalNone) {
			return idx, false, matchCanonicalNone, false, i18n.E(i18n.KeyHostOpenSSHMatchModifierInvalid, i18n.Str("modifier", "all"))
		}
		return idx, false, matchCanonicalNone, true, nil
	case "canonical":
		if hasEq || criteriaCount > 0 || seenCanonical != matchCanonicalNone {
			return idx, false, matchCanonicalNone, false, i18n.E(i18n.KeyHostOpenSSHMatchModifierInvalid, i18n.Str("modifier", "canonical"))
		}
		if negated {
			return idx, false, matchCanonicalNot, false, nil
		}
		return idx, false, matchCanonicalOnly, false, nil
	case "final":
		if negated || hasEq || criteriaCount > 0 || seenFinal {
			return idx, false, matchCanonicalNone, false, i18n.E(i18n.KeyHostOpenSSHMatchModifierInvalid, i18n.Str("modifier", "final"))
		}
		return idx, true, matchCanonicalNone, false, nil
	default:
		_, afterIdx, ok := readMatchCriterionArg(tokens, idx, inlineVal, hasEq)
		if !ok {
			return afterIdx, false, matchCanonicalNone, false, i18n.E(i18n.KeyHostOpenSSHMatchCriterionMissingArg, i18n.BoundStr("keyword", kw))
		}
		return afterIdx, false, matchCanonicalNone, true, nil
	}
}

func parseMatchKeyword(rawTok string) (kw string, negated bool, inlineVal string, hasEq bool) {
	negated = strings.HasPrefix(rawTok, "!")
	if negated {
		rawTok = rawTok[1:]
	}
	kw, inlineVal, hasEq = strings.Cut(rawTok, "=")
	return netaddr.ToLowerASCII(kw), negated, inlineVal, hasEq
}

func (ec *evalContext) evalMatchCriteria(tokens []string) bool {
	if len(tokens) == 0 {
		return false
	}
	for i := 0; i < len(tokens); {
		matched, nextIdx, done := ec.evalMatchToken(tokens, i)
		if !matched {
			return false
		}
		if done {
			return true
		}
		i = nextIdx
	}
	return true
}

func (ec *evalContext) evalMatchToken(tokens []string, idx int) (matched bool, nextIdx int, done bool) {
	kw, negated, inlineVal, hasEq := parseMatchKeyword(tokens[idx])
	idx++
	switch kw {
	case "all":
		return !hasEq && !negated && idx == len(tokens), idx, true
	case "canonical":
		if hasEq || idx >= len(tokens) {
			return false, idx, true
		}
		return negated, idx, false
	case "final":
		return !hasEq && !negated && idx < len(tokens), idx, false
	}
	arg, afterIdx, ok := readMatchCriterionArg(tokens, idx, inlineVal, hasEq)
	if !ok {
		return false, afterIdx, true
	}
	switch ec.evalSingleCriterion(kw, arg) {
	case criterionTrue:
		return !negated, afterIdx, false
	case criterionFalse:
		return negated, afterIdx, false
	default:
		return false, afterIdx, true
	}
}

type criterionResult uint8

const (
	criterionFailClosedNoNegate criterionResult = iota
	criterionFalse
	criterionTrue
)

func criterionFromBool(matched bool) criterionResult {
	if matched {
		return criterionTrue
	}
	return criterionFalse
}

func readMatchCriterionArg(tokens []string, idx int, inlineVal string, hasEq bool) (string, int, bool) {
	if hasEq {
		return inlineVal, idx, inlineVal != ""
	}
	if idx >= len(tokens) {
		return "", idx, false
	}
	return tokens[idx], idx + 1, tokens[idx] != ""
}

func (ec *evalContext) evalSingleCriterion(kw, arg string) criterionResult {
	pats := strings.Split(arg, ",")
	switch kw {
	case "host":
		// OpenSSH match_cfg_line 对 Match host/originalhost 大小写不敏感（与 user 不同），且需对称规范化裸 IPv6。
		return criterionFromBool(matchHostPatternList(netaddr.ToLowerASCII(ec.currentEffectiveHost()), canonicalizeLowerHostPatterns(pats)))
	case "originalhost":
		return criterionFromBool(matchHostPatternList(netaddr.ToLowerASCII(ec.target.String()), canonicalizeLowerHostPatterns(pats)))
	case "user":
		u := ec.currentEffectiveUser()
		if u == "" {
			return criterionFailClosedNoNegate
		}
		return criterionFromBool(matchHostPatternList(u, pats))
	case "localuser":
		if ec.localUser == "" {
			return criterionFailClosedNoNegate
		}
		return criterionFromBool(matchHostPatternList(ec.localUser, pats))
	default:
		return criterionFailClosedNoNegate
	}
}

func canonicalizeLowerHostPatterns(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = netaddr.ToLowerASCII(canonicalizeHostIPv6Pattern(s))
	}
	return out
}

func (ec *evalContext) currentEffectiveHost() string {
	if spec, ok := ec.layer.HostName().Get(); ok {
		return ec.resolveHostNameSpec(spec)
	}
	return ec.target.String()
}

func (ec *evalContext) resolveHostNameSpec(spec option.HostNameSpec) string {
	if resolved, err := spec.ResolveHostFor(ec.target); err == nil {
		return resolved.String()
	}
	return spec.String()
}

func (ec *evalContext) currentEffectiveUser() string {
	if u, ok := ec.layer.User().Get(); ok {
		return u.String()
	}
	return ec.localUser
}

func matchHostPatternList(candidate string, patterns []string) bool {
	matchedPositive := false
	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		if neg, isNeg := strings.CutPrefix(pat, "!"); isNeg {
			if matchOpenSSHWildcard(candidate, neg) {
				return false
			}
			continue
		}
		if matchOpenSSHWildcard(candidate, pat) {
			matchedPositive = true
		}
	}
	return matchedPositive
}

func matchOpenSSHWildcard(text, pattern string) bool {
	ti, pi, starIdx, matchIdx := 0, 0, -1, 0
	for ti < len(text) {
		if pi < len(pattern) && pattern[pi] == '*' {
			starIdx, matchIdx, pi = pi, ti, pi+1
			continue
		}
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == text[ti]) {
			ti, pi = ti+1, pi+1
			continue
		}
		if starIdx >= 0 {
			pi, matchIdx = starIdx+1, matchIdx+1
			ti = matchIdx
			continue
		}
		return false
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}
