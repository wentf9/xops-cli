package updater

import (
	"cmp"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/internal/i18n"
)

type SemVer struct {
	Major      uint64
	Minor      uint64
	Patch      uint64
	PreRelease []string
	Build      string
	Raw        string
	Valid      bool
}

func ParseSemVer(raw string) (SemVer, error) {
	trimmed := strings.TrimSpace(raw)
	body := strings.TrimPrefix(trimmed, "v")
	if body == "" {
		return SemVer{}, invalidVersionErr(raw)
	}
	coreAndPre, build, hasBuild := strings.Cut(body, "+")
	if hasBuild && !isValidDotIdentifiers(build, false) {
		return SemVer{}, invalidVersionErr(raw)
	}
	corePart, prePart, hasPre := strings.Cut(coreAndPre, "-")
	if hasPre && !isValidDotIdentifiers(prePart, true) {
		return SemVer{}, invalidVersionErr(raw)
	}
	major, minor, patch, ok := parseSemVerCore(corePart)
	if !ok {
		return SemVer{}, invalidVersionErr(raw)
	}
	var pre []string
	if hasPre {
		pre = strings.Split(prePart, ".")
	}
	return SemVer{
		Major:      major,
		Minor:      minor,
		Patch:      patch,
		PreRelease: pre,
		Build:      build,
		Raw:        trimmed,
		Valid:      true,
	}, nil
}

func NormalizeTag(raw string) (string, error) {
	sv, err := ParseSemVer(raw)
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(sv.Raw, "v") {
		return sv.Raw, nil
	}
	return "v" + sv.Raw, nil
}

func Compare(a, b SemVer) int {
	if c := cmp.Compare(a.Major, b.Major); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Minor, b.Minor); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Patch, b.Patch); c != 0 {
		return c
	}
	return comparePreRelease(a.PreRelease, b.PreRelease)
}

func CompareStrings(a, b string) (int, error) {
	va, err := ParseSemVer(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseSemVer(b)
	if err != nil {
		return 0, err
	}
	return Compare(va, vb), nil
}

func IsNewer(target, current string) (bool, error) {
	c, err := CompareStrings(target, current)
	if err != nil {
		return false, err
	}
	return c > 0, nil
}

func IsDevVersion(v string) bool {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return true
	}
	lower := strings.ToLower(trimmed)
	if lower == "dev" || lower == "(devel)" || lower == "unknown" || strings.Contains(lower, "-dirty") {
		return true
	}
	return !hasValidSemVerSyntax(trimmed)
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
	_, _, _, ok := parseSemVerCore(corePart)
	return ok
}

func parseSemVerCore(core string) (uint64, uint64, uint64, bool) {
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	maj, ok1 := parseSemVerUint(parts[0])
	minVal, ok2 := parseSemVerUint(parts[1])
	pat, ok3 := parseSemVerUint(parts[2])
	if !ok1 || !ok2 || !ok3 {
		return 0, 0, 0, false
	}
	return maj, minVal, pat, true
}

func parseSemVerUint(s string) (uint64, bool) {
	if !isStrictDigits(s) {
		return 0, false
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	var val uint64
	for i := range len(s) {
		d := uint64(s[i] - '0')
		if val > (^uint64(0)-d)/10 {
			return 0, false
		}
		val = val*10 + d
	}
	return val, true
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

func comparePreRelease(a, b []string) int {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	if len(a) == 0 {
		return 1
	}
	if len(b) == 0 {
		return -1
	}
	for i := range min(len(a), len(b)) {
		if c := comparePreIdent(a[i], b[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a), len(b))
}

func comparePreIdent(a, b string) int {
	aNum, aIsNum := parseUintNoErr(a)
	bNum, bIsNum := parseUintNoErr(b)
	switch {
	case aIsNum && bIsNum:
		return cmp.Compare(aNum, bNum)
	case aIsNum && !bIsNum:
		return -1
	case !aIsNum && bIsNum:
		return 1
	default:
		return strings.Compare(a, b)
	}
}

func parseUintNoErr(s string) (uint64, bool) {
	if !isStrictDigits(s) {
		return 0, false
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	var val uint64
	for i := range len(s) {
		d := uint64(s[i] - '0')
		if val > (^uint64(0)-d)/10 {
			return 0, false
		}
		val = val*10 + d
	}
	return val, true
}

func invalidVersionErr(raw string) error {
	return i18n.EF(ErrInvalidRelease, i18n.KeyHostUpdaterInvalidVersion, i18n.BoundStr("version", raw))
}

func formatHTTPStatus(code int) string {
	return strconv.Itoa(code)
}
