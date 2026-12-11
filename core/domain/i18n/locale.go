package i18n

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/i18n/internal/textalg"
)

const maxLocaleTagBytes = textalg.MaxLocaleTagBytes

//xops:opaque
//xops:failclosed
type Locale uint8

const (
	LocaleInvalid Locale = 0
	LocaleEn      Locale = 1
	LocaleZh      Locale = 2
)

func (l Locale) IsValid() bool {
	return l == LocaleEn || l == LocaleZh
}

func (l Locale) IsZero() bool {
	return l == LocaleInvalid
}

func (l Locale) String() string {
	switch l {
	case LocaleEn:
		return "en"
	case LocaleZh:
		return "zh"
	default:
		return "invalid"
	}
}

func (l Locale) Compare(other Locale) int {
	return cmp.Compare(l.canonicalOrder(), other.canonicalOrder())
}

func (l Locale) Next() Locale {
	if l == LocaleEn {
		return LocaleZh
	}
	return LocaleEn
}

func (l Locale) canonicalOrder() uint8 {
	if l.IsValid() {
		return uint8(l)
	}
	return 0
}

func ParseLocale(raw string) (Locale, error) {
	loc, ok := parseKnownLocale(raw)
	if !ok {
		return LocaleInvalid, fmt.Errorf("%w: %s", ErrInvalidLocale, BoundDisplayText(raw, maxLocaleTagBytes))
	}
	return loc, nil
}

// MatchEnvLocale follows POSIX precedence: blank returns (LocaleInvalid, false) to keep falling back,
// while 'C'/'POSIX' or any unknown non-empty tag returns (LocaleEn, true) to stop fallback.
func MatchEnvLocale(raw string) (Locale, bool) {
	if strings.TrimSpace(raw) == "" {
		return LocaleInvalid, false
	}
	norm, ok := textalg.NormalizeLocaleCore(raw)
	if !ok {
		return LocaleEn, true
	}
	if norm == "c" || norm == "posix" {
		return LocaleEn, true
	}
	if loc, matched := matchNormalizedLocale(norm); matched {
		return loc, true
	}
	return LocaleEn, true
}

func ResolveLocale(tags ...string) Locale {
	for _, tag := range tags {
		if loc, ok := MatchEnvLocale(tag); ok {
			return loc
		}
	}
	return LocaleEn
}

func parseKnownLocale(raw string) (Locale, bool) {
	norm, ok := textalg.NormalizeLocaleCore(raw)
	if !ok {
		return LocaleInvalid, false
	}
	return matchNormalizedLocale(norm)
}

func matchNormalizedLocale(norm string) (Locale, bool) {
	primary, ok := textalg.MatchNormalizedPrimary(norm)
	if !ok {
		return LocaleInvalid, false
	}
	switch primary {
	case "en":
		return LocaleEn, true
	case "zh":
		return LocaleZh, true
	default:
		return LocaleInvalid, false
	}
}
