package openssh

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
)

func (s *ConfigSource) evaluateDocumentMatch(doc *parsedFile, target option.OriginalHostSpec, endpoint algebraic.Option[netaddr.Endpoint], overrideUser algebraic.Option[option.Username], canonicalPass bool) (ports.OpenSSHMatchResult, error) {
	localUser := ""
	if id, ok := s.localIdentity.Get(); ok {
		localUser = id.LocalUser()
	}
	return evaluateParsedDocumentMatch(doc, target, endpoint, overrideUser, localUser, canonicalPass, false)
}

func (ec *evalContext) recordExplicitMatch(isLiteral bool, pat, sourceFile string) {
	ec.matchedExplicitHost = true
	if isLiteral {
		ec.matchedLiteralAlias = true
	}
	if ec.matchedPattern == "" && pat != "" {
		ec.matchedPattern = pat
	}
	if ec.matchedSourceFile == "" && sourceFile != "" {
		ec.matchedSourceFile = sourceFile
	}
}

// matchRestrictivePositiveHostPattern 检查目标是否命中至少一个“正向且非全通配”模式
// （必须包含至少 1 个非 '*'/'?' 的字面字符，严格排除 "*"、"**"、"?*"、"!foo *"）。
// 扫描整条 Host 行的全部正向模式，避免在混合行（如 "Host prod-* prod-1"）先遇到通配符时提前短路漏报字面量别名。
func matchRestrictivePositiveHostPattern(candidate string, patterns []string) (matchedPat string, isLiteral bool, restrictive bool) {
	for _, pat := range patterns {
		if pat == "" || strings.HasPrefix(pat, "!") {
			continue
		}
		if !isRestrictiveHostPattern(pat) || !matchOpenSSHWildcard(candidate, pat) {
			continue
		}
		if !hasGlobMeta(pat) && !strings.EqualFold(pat, "none") {
			return pat, true, true
		}
		if !restrictive {
			matchedPat = pat
			restrictive = true
		}
	}
	return matchedPat, false, restrictive
}

func isRestrictiveHostPattern(pat string) bool {
	for i := range len(pat) {
		if pat[i] != '*' && pat[i] != '?' {
			return true
		}
	}
	return false
}

// matchRestrictiveHostCriterion 检查已匹配的 Pass-1 Match 语句是否包含至少一个正向非全通配 host/originalhost 条件。
func (ec *evalContext) matchRestrictiveHostCriterion(tokens []string, pass evalPass) (string, bool) {
	for i := 0; i < len(tokens); {
		kw, negated, inlineVal, hasEq := parseMatchKeyword(tokens[i])
		i++
		if kw == "all" || kw == "canonical" || kw == "final" {
			continue
		}
		arg, afterIdx, ok := readMatchCriterionArg(tokens, i, inlineVal, hasEq)
		i = afterIdx
		if !ok || negated || (kw != "host" && kw != "originalhost") {
			continue
		}
		pats := canonicalizeLowerHostPatterns(strings.Split(arg, ","))
		if pat, matched := ec.matchRestrictiveCriterionTarget(kw, pats, pass); matched {
			return pat, true
		}
	}
	return "", false
}

// matchRestrictiveCriterionTarget 校验单个 Match host/originalhost 条件的显式来源：
//   - originalhost 直接按原始目标名 ec.target 匹配；
//   - host 仅在 ec.target 直接匹配该条件（含否定模式），或当前有效主机名由显式匹配块（hostNameExplicit==true）
//     改写且未被外部 endpoint 覆盖时才认定为显式匹配，封堵 "Host * + HostName + Match host" 绕过。
func (ec *evalContext) matchRestrictiveCriterionTarget(kw string, pats []string, pass evalPass) (string, bool) {
	targetCand := strings.ToLower(ec.target.String())
	if kw == "originalhost" {
		pat, _, restr := matchRestrictivePositiveHostPattern(targetCand, pats)
		return pat, restr
	}
	if matchHostPatternList(targetCand, pats) {
		if pat, _, restr := matchRestrictivePositiveHostPattern(targetCand, pats); restr {
			return pat, true
		}
	}
	if ec.hostNameExplicit && !ec.endpoint.IsSome() {
		effCand := strings.ToLower(ec.currentEffectiveHost(pass))
		if pat, _, restr := matchRestrictivePositiveHostPattern(effCand, pats); restr {
			return pat, true
		}
	}
	return "", false
}
