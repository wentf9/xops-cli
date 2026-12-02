package openssh

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type aliasCandidate struct {
	alias      string
	sourceFile string
	origHost   option.OriginalHostSpec
}

// collectConcreteAliases 按遭遇序收集全部具体 Host 别名（排除通配符、否定模式与保留字 none）。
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
	// 无条件顶层区域及无条件块（纯 Host * / Match all）内的 Include 均视为可见别名源；
	// 其余条件 Host/Match 块内的 Include 不强行污染顶层别名。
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
		len(stmt.patterns) == 1 && strings.EqualFold(stmt.patterns[0], "all")
}

func appendHostAliases(stmt configStmt, seen map[string]bool, out *[]aliasCandidate) {
	for _, pat := range stmt.patterns {
		if pat == "" || strings.HasPrefix(pat, "!") || hasGlobMeta(pat) || strings.EqualFold(pat, "none") || seen[pat] {
			continue
		}
		orig, err := option.ParseOriginalHost(pat)
		if err != nil {
			continue
		}
		seen[pat] = true
		*out = append(*out, aliasCandidate{alias: pat, sourceFile: stmt.file, origHost: orig})
	}
}

type evalPass struct {
	canonicalPass bool // 当前轮次是否激活 OpenSSH post_canon=1（Match canonical 为真）
	allowNotCanon bool // 当前轮次是否允许 Match !canonical 为真（仅 canonicalPass == false 时为 true）
	passFinal     bool // 当前轮次是否激活 Match final
	useCanonHost  bool // 当前轮次 Host 与 Match host 是否按规范化/有效主机名匹配
}

type evalContext struct {
	target              option.OriginalHostSpec
	endpoint            algebraic.Option[netaddr.Endpoint]
	overrideUser        algebraic.Option[option.Username]
	localUser           string
	pass2HostName       algebraic.Option[option.HostNameSpec]
	layer               option.OptionLayer
	hostNameExplicit    bool
	matchedExplicitHost bool
	matchedLiteralAlias bool
	matchedPattern      string
	matchedSourceFile   string
}

// evaluateDocument 按遭遇序自上而下将所有命中的 Host / Match / Include 指令折叠进同一个 t4 OptionLayer（Plan §4 #8 / ADR-019 E1）：
//   - 首轮 Pass 1（canonicalPass == false，SSHCONF_POSTCANON=0）：Match canonical 恒为 false，Match !canonical 恒为 true；
//   - 二轮 Pass 2（doc.hasFinal || canonicalPass）：激活 OpenSSH post_canon=1（canonicalPass=true，allowNotCanon=false），
//     Match canonical 与 Match final 均可按条件匹配，Match !canonical 恒为 false；
//     改按当前有效主机名（若有 endpoint 优先，否则使用首轮求解的 HostName）匹配 Host 与 Match host，
//     标量项依 FirstWins 自动保底不覆写首轮胜出值。
func (s *ConfigSource) evaluateDocument(doc *parsedFile, target option.OriginalHostSpec, endpoint algebraic.Option[netaddr.Endpoint], overrideUser algebraic.Option[option.Username], canonicalPass bool) (option.OptionLayer, error) {
	res, err := s.evaluateDocumentMatch(doc, target, endpoint, overrideUser, canonicalPass)
	if err != nil {
		return option.UnsetOptionLayer(), err
	}
	return res.Layer(), nil
}

func (ec *evalContext) evalFile(doc *parsedFile, parentActive, parentExplicit bool, pass evalPass) error {
	if doc == nil {
		return nil
	}
	active := parentActive
	blockExplicit := parentExplicit
	for _, stmt := range doc.stmts {
		var err error
		active, blockExplicit, err = ec.evalStmt(stmt, parentActive, active, parentExplicit, blockExplicit, pass)
		if err != nil {
			return err
		}
	}
	return nil
}

func (ec *evalContext) evalStmt(stmt configStmt, parentActive, active, parentExplicit, blockExplicit bool, pass evalPass) (bool, bool, error) {
	switch stmt.kind {
	case stmtHost:
		matched := ec.evalHostStmt(stmt, parentActive, pass)
		nextExplicit := false
		if matched && !pass.useCanonHost {
			pat, isLit, isRestr := matchRestrictivePositiveHostPattern(ec.target.String(), stmt.patterns)
			nextExplicit = parentExplicit || isRestr
			if nextExplicit {
				ec.recordExplicitMatch(isLit, pat, stmt.file)
			}
		}
		return matched, nextExplicit, nil
	case stmtMatch:
		matched := ec.evalMatchStmt(stmt, parentActive, pass)
		nextExplicit := false
		if matched && !pass.useCanonHost {
			pat, isRestr := ec.matchRestrictiveHostCriterion(stmt.patterns, pass)
			nextExplicit = parentExplicit || isRestr
			if nextExplicit {
				ec.recordExplicitMatch(false, pat, stmt.file)
			}
		}
		return matched, nextExplicit, nil
	case stmtInclude:
		nextActive, err := ec.evalIncludeStmt(stmt, active, blockExplicit, pass)
		return nextActive, blockExplicit, err
	case stmtDirective:
		ec.evalDirectiveStmt(stmt, active, blockExplicit, pass)
		return active, blockExplicit, nil
	default:
		return false, false, i18n.EF(ErrInvalidConfig, i18n.KeyHostInvalidField, i18n.Str("field", "stmt.kind"))
	}
}

func (ec *evalContext) evalHostStmt(stmt configStmt, parentActive bool, pass evalPass) bool {
	if !parentActive {
		return false
	}
	// 首轮按原始别名匹配 Host；二轮（SSHCONF_FINAL 或 post_canon=1）按规范化/当前有效主机名匹配。
	candidate := ec.target.String()
	if pass.useCanonHost {
		candidate = ec.currentEffectiveHost(pass)
	}
	return matchHostPatternList(candidate, stmt.patterns)
}

func (ec *evalContext) evalIncludeStmt(stmt configStmt, active, blockExplicit bool, pass evalPass) (bool, error) {
	if !active {
		return false, nil
	}
	for _, child := range stmt.included {
		if err := ec.evalFile(child, true, blockExplicit, pass); err != nil {
			return false, err
		}
	}
	return true, nil
}

func (ec *evalContext) evalDirectiveStmt(stmt configStmt, active, blockExplicit bool, pass evalPass) {
	if !active || !stmt.hasParsed {
		return
	}
	hadHostName := ec.layer.HostName().IsSome()
	ec.layer = ec.layer.ApplyParsedOption(stmt.parsed)
	if !hadHostName && ec.layer.HostName().IsSome() {
		if pass.canonicalPass {
			ec.pass2HostName = ec.layer.HostName()
		}
		// HostName 遵循 OpenSSH FirstWins：仅在 Pass-1 显式匹配块（blockExplicit==true）且无外部
		// endpoint 覆盖时标记显式来源；Host *、顶层 HostName 或外部 endpoint 恒不置位。
		if !pass.useCanonHost && blockExplicit && !ec.endpoint.IsSome() {
			ec.hostNameExplicit = true
		}
	}
}

func (ec *evalContext) evalMatchStmt(stmt configStmt, parentActive bool, pass evalPass) bool {
	if !parentActive || (stmt.matchFinal && !pass.passFinal) {
		return false
	}
	if stmt.matchCanonical == matchCanonicalOnly && !pass.canonicalPass {
		return false
	}
	if stmt.matchCanonical == matchCanonicalNot && !pass.allowNotCanon {
		return false
	}
	return ec.evalMatchCriteria(stmt.patterns, pass)
}

// validateMatchTokens 在解析期严格校验 Match 条件语法，拒绝畸形或存在安全绕过风险的写法：
//   - all 严禁带 ! 或 =，且禁止与其他条件组合（仅允许位于 canonical/!canonical/final 修饰词之后并作为末尾词元）；
//   - canonical 允许带 !（Match !canonical），但严禁带 =、重复出现、位于实质条件之后或裸写（必须跟随至少一个实质条件）；
//   - final 严禁带 ! 或 =，且禁止重复出现、位于实质条件之后或裸写；
//   - 任何带参条件缺少参数或参数为空均立即返回错误。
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

func validateMatchStep(kw string, negated bool, inlineVal string, hasEq bool, tokens []string, idx, criteriaCount int, seenFinal bool, seenCanonical matchCanonicalMode) (nextIdx int, isFinal bool, stepCanon matchCanonicalMode, isCrit bool, err error) {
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
	return strings.ToLower(kw), negated, inlineVal, hasEq
}

func (ec *evalContext) evalMatchCriteria(tokens []string, pass evalPass) bool {
	if len(tokens) == 0 {
		return false
	}
	for i := 0; i < len(tokens); {
		matched, nextIdx, done := ec.evalMatchToken(tokens, i, pass)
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

func (ec *evalContext) evalMatchToken(tokens []string, idx int, pass evalPass) (matched bool, nextIdx int, done bool) {
	kw, negated, inlineVal, hasEq := parseMatchKeyword(tokens[idx])
	idx++
	switch kw {
	case "all":
		return !hasEq && !negated && idx == len(tokens), idx, true
	case "canonical":
		// canonical 与 !canonical 轮次门控与 evalMatchStmt 保持一致，要求无赋值且后随实质条件。
		if hasEq || idx >= len(tokens) {
			return false, idx, true
		}
		if negated {
			return pass.allowNotCanon, idx, false
		}
		return pass.canonicalPass, idx, false
	case "final":
		// final 轮次控制已由 evalMatchStmt 强制分派，此处仅放行非取反无赋值修饰词并继续求值后续条件。
		return !hasEq && !negated && idx < len(tokens), idx, false
	}
	arg, afterIdx, ok := readMatchCriterionArg(tokens, idx, inlineVal, hasEq)
	if !ok {
		return false, afterIdx, true
	}
	res, supported := ec.evalSingleCriterion(kw, arg, pass)
	if !supported {
		// 未知条件或 Match exec 即使带否定前缀（如 !exec）也必须严格失败关闭，绝不取反放行。
		return false, afterIdx, true
	}
	if negated {
		res = !res
	}
	return res, afterIdx, false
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

func (ec *evalContext) evalSingleCriterion(kw, arg string, pass evalPass) (matched, supported bool) {
	pats := strings.Split(arg, ",")
	switch kw {
	case "host":
		// OpenSSH match_cfg_line 对 Match host 与 Match originalhost 均执行大小写不敏感匹配，并对称规范化裸 IPv6 模式（含 ! 取反排除）。
		return matchHostPatternList(strings.ToLower(ec.currentEffectiveHost(pass)), canonicalizeLowerHostPatterns(pats)), true
	case "originalhost":
		return matchHostPatternList(strings.ToLower(ec.target.String()), canonicalizeLowerHostPatterns(pats)), true
	case "user":
		u := ec.currentEffectiveUser()
		if u == "" {
			// 未知用户时严格失败关闭（supported=false），防止 Match !user 在缺省身份下取反误放行。
			return false, false
		}
		return matchHostPatternList(u, pats), true
	case "localuser":
		if ec.localUser == "" {
			// 未知本机用户时严格失败关闭（supported=false），防止 Match !localuser 误放行。
			return false, false
		}
		return matchHostPatternList(ec.localUser, pats), true
	default:
		// 包含 Match exec 及一切未受控条件：严格失败关闭（绝不执行外部命令、绝不静默放行）。
		return false, false
	}
}

func canonicalizeLowerHostPatterns(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(canonicalizeHostIPv6Pattern(s))
	}
	return out
}

func (ec *evalContext) currentEffectiveHost(pass evalPass) string {
	if ec.endpoint.IsSome() {
		if spec, ok := ec.pass2HostName.Get(); ok {
			return ec.resolveHostNameSpec(spec)
		}
		if ep, ok := ec.endpoint.Get(); ok {
			return ep.Host().String()
		}
	}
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
	if u, ok := ec.overrideUser.Get(); ok && u.IsValid() {
		return u.String()
	}
	if u, ok := ec.layer.User().Get(); ok {
		return u.String()
	}
	return ec.localUser
}

// matchHostPatternList 实现 OpenSSH ssh_config(5) 模式列表语义：
// 至少命中一个正向模式且不命中任何否定模式（!pattern）时返回 true。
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

// matchOpenSSHWildcard 执行 O(|P|*|S|) 无回溯爆炸的 OpenSSH '*' / '?' 通配符匹配。
func matchOpenSSHWildcard(text, pattern string) bool {
	ti, pi, starIdx, matchIdx := 0, 0, -1, 0
	for ti < len(text) {
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == text[ti]) {
			ti, pi = ti+1, pi+1
			continue
		}
		if pi < len(pattern) && pattern[pi] == '*' {
			starIdx, matchIdx, pi = pi, ti, pi+1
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
