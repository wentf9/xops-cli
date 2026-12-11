package buildinfo

import "strings"

const (
	dirtyDashSuffix    = "-dirty"
	dirtyPlusSuffix    = "+dirty"
	gitHashMinLen      = 4
	gitHashMaxLen      = 64
	pseudoTimestampLen = 14
	pseudoRevLen       = 12
)

// ClassifyVersion classifies a build version string into:
//   - baseline: a valid SemVer string usable for comparing against release tags
//     (e.g. "v0.17.0" for "v0.17.0-4-g81f2dcb9" or "v0.17.0-dirty", and the
//     pseudo-version itself for Go pseudo-versions).
//   - isDev: true for development, dirty, git-describe post-tag, Go
//     pseudo-version, or non-SemVer builds.
//   - hasBaseline: true when baseline is a valid SemVer string.
func ClassifyVersion(raw string) (baseline string, isDev bool, hasBaseline bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", true, false
	}
	lower := strings.ToLower(trimmed)
	if lower == "dev" || lower == "(devel)" || lower == "unknown" {
		return "", true, false
	}

	cleaned, dirty := stripTrailingDirty(trimmed)
	if (!dirty && HasDirtyMarker(trimmed)) || HasDirtyMarker(cleaned) {
		return "", true, false
	}

	if base, ok := stripGitDescribeSuffix(cleaned); ok {
		return base, true, true
	}

	if !hasValidSemVerSyntax(cleaned) {
		return "", true, false
	}

	if isGoPseudoVersion(cleaned) {
		return cleaned, true, true
	}

	return cleaned, dirty, true
}

// IsDevVersion reports whether raw represents a development, dirty,
// git-describe post-tag, Go pseudo-version, or non-SemVer build.
func IsDevVersion(raw string) bool {
	_, isDev, _ := ClassifyVersion(raw)
	return isDev
}

// HasDirtyMarker reports whether raw carries a VCS dirty marker (-dirty / +dirty).
func HasDirtyMarker(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.Contains(lower, dirtyDashSuffix) || strings.Contains(lower, dirtyPlusSuffix)
}

func stripTrailingDirty(s string) (string, bool) {
	lower := strings.ToLower(s)
	if strings.HasSuffix(lower, dirtyDashSuffix) || strings.HasSuffix(lower, dirtyPlusSuffix) {
		return s[:len(s)-len(dirtyDashSuffix)], true
	}
	return s, false
}

// stripGitDescribeSuffix detects `<semver>-<N>-g<hex>` produced by
// `git describe --tags` (and `--long`) and returns the underlying SemVer tag.
func stripGitDescribeSuffix(s string) (string, bool) {
	lastDash := strings.LastIndexByte(s, '-')
	if lastDash <= 0 {
		return "", false
	}
	commitPart := s[lastDash+1:]
	if len(commitPart) < 1+gitHashMinLen || len(commitPart) > 1+gitHashMaxLen {
		return "", false
	}
	if commitPart[0] != 'g' && commitPart[0] != 'G' {
		return "", false
	}
	if !isASCIIHex(commitPart[1:], false) {
		return "", false
	}

	beforeCommit := s[:lastDash]
	countDash := strings.LastIndexByte(beforeCommit, '-')
	if countDash <= 0 {
		return "", false
	}
	countPart := beforeCommit[countDash+1:]
	if !isSemVerUint(countPart) {
		return "", false
	}

	base := beforeCommit[:countDash]
	if !hasValidSemVerSyntax(base) {
		return "", false
	}
	return base, true
}

// isGoPseudoVersion reports whether a syntactically valid SemVer string matches
// one of the three Go module pseudo-version forms (go.dev/ref/mod#pseudo-versions).
func isGoPseudoVersion(s string) bool {
	body := strings.TrimPrefix(s, "v")
	coreAndPre, _, _ := strings.Cut(body, "+")
	core, pre, hasPre := strings.Cut(coreAndPre, "-")
	if !hasPre {
		return false
	}
	dash := strings.LastIndexByte(pre, '-')
	if dash <= 0 {
		return false
	}
	beforeRev := pre[:dash]
	rev := pre[dash+1:]
	if len(rev) != pseudoRevLen || !isASCIIHex(rev, true) {
		return false
	}
	if isPseudoTimestamp(beforeRev) {
		return strings.HasSuffix(core, ".0.0")
	}
	if strings.HasPrefix(beforeRev, "0.") && isPseudoTimestamp(beforeRev[2:]) {
		return true
	}
	if idx := strings.LastIndex(beforeRev, ".0."); idx > 0 && isPseudoTimestamp(beforeRev[idx+3:]) {
		return true
	}
	return false
}

func isPseudoTimestamp(ts string) bool {
	if len(ts) != pseudoTimestampLen || !isStrictDigits(ts) {
		return false
	}
	month := ts[4:6]
	day := ts[6:8]
	hour := ts[8:10]
	minute := ts[10:12]
	second := ts[12:14]
	return month >= "01" && month <= "12" &&
		day >= "01" && day <= "31" &&
		hour >= "00" && hour <= "23" &&
		minute >= "00" && minute <= "59" &&
		second >= "00" && second <= "59"
}

func hasValidSemVerSyntax(raw string) bool {
	body := strings.TrimPrefix(raw, "v")
	if body == "" {
		return false
	}
	coreAndPre, build, hasBuild := strings.Cut(body, "+")
	if hasBuild && !isValidDotIdentifiers(build, false) {
		return false
	}
	corePart, prePart, hasPre := strings.Cut(coreAndPre, "-")
	if hasPre && !isValidDotIdentifiers(prePart, true) {
		return false
	}
	parts := strings.Split(corePart, ".")
	if len(parts) != 3 {
		return false
	}
	return isSemVerUint(parts[0]) && isSemVerUint(parts[1]) && isSemVerUint(parts[2])
}

func isSemVerUint(s string) bool {
	if !isStrictDigits(s) {
		return false
	}
	if len(s) > 1 && s[0] == '0' {
		return false
	}
	var val uint64
	for i := range len(s) {
		d := uint64(s[i] - '0')
		if val > (^uint64(0)-d)/10 {
			return false
		}
		val = val*10 + d
	}
	return true
}

func isValidDotIdentifiers(s string, rejectNumericLeadingZero bool) bool {
	if s == "" {
		return false
	}
	for id := range strings.SplitSeq(s, ".") {
		if !isValidIdentToken(id, rejectNumericLeadingZero) {
			return false
		}
	}
	return true
}

func isValidIdentToken(id string, rejectNumericLeadingZero bool) bool {
	if id == "" {
		return false
	}
	allDigits := true
	for i := range len(id) {
		ch := id[i]
		isDigit := ch >= '0' && ch <= '9'
		isAlpha := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
		if !isDigit && !isAlpha && ch != '-' {
			return false
		}
		if !isDigit {
			allDigits = false
		}
	}
	if rejectNumericLeadingZero && allDigits && len(id) > 1 && id[0] == '0' {
		return false
	}
	return true
}

func isStrictDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isASCIIHex(s string, lowerOnly bool) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		ch := s[i]
		isDigit := ch >= '0' && ch <= '9'
		isLower := ch >= 'a' && ch <= 'f'
		isUpper := !lowerOnly && ch >= 'A' && ch <= 'F'
		if !isDigit && !isLower && !isUpper {
			return false
		}
	}
	return true
}
