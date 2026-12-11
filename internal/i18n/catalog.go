package i18n

import (
	"fmt"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n/internal/compiledcatalog"
)

const maxCatalogKeyBytes = 128

type Entry struct {
	Other string
	One   string
}

//xops:opaque
//xops:failclosed
type Catalog struct {
	entries map[domi18n.Locale]map[string]Entry
	builtin bool
	valid   bool
}

func LoadCatalog() (*Catalog, error) {
	return &Catalog{builtin: true, valid: true}, nil
}

func NewCatalogFromEntries(en, zh map[string]Entry) (*Catalog, error) {
	enTable, err := cloneValidatedEntries(domi18n.LocaleEn, en)
	if err != nil {
		return nil, err
	}
	zhTable, err := cloneValidatedEntries(domi18n.LocaleZh, zh)
	if err != nil {
		return nil, err
	}
	if err := validateLocaleSymmetry(enTable, zhTable); err != nil {
		return nil, err
	}
	return &Catalog{
		entries: map[domi18n.Locale]map[string]Entry{
			domi18n.LocaleEn: enTable,
			domi18n.LocaleZh: zhTable,
		},
		valid: true,
	}, nil
}

func (c *Catalog) IsValid() bool {
	return c != nil && c.valid && (c.builtin || len(c.entries) > 0)
}

func (c *Catalog) For(locale domi18n.Locale) *Localizer {
	if !c.IsValid() || !locale.IsValid() {
		return &Localizer{}
	}
	if c.builtin {
		if locale != domi18n.LocaleEn && locale != domi18n.LocaleZh {
			return &Localizer{}
		}
		return &Localizer{catalog: c, locale: locale, valid: true}
	}
	if _, ok := c.entries[locale]; !ok {
		return &Localizer{}
	}
	return &Localizer{catalog: c, locale: locale, valid: true}
}

func (c *Catalog) lookupEntry(locale domi18n.Locale, id domi18n.MessageID) (Entry, bool) {
	if !c.IsValid() || !locale.IsValid() || !id.IsValid() {
		return Entry{}, false
	}
	if c.builtin {
		return lookupBuiltinEntry(locale, id)
	}
	table, ok := c.entries[locale]
	if !ok {
		return Entry{}, false
	}
	entry, found := table[string(id)]
	return entry, found
}

func lookupBuiltinEntry(locale domi18n.Locale, id domi18n.MessageID) (Entry, bool) {
	raw := string(id)
	switch locale {
	case domi18n.LocaleEn:
		if other, one, ok := compiledcatalog.LookupRootEn(raw); ok {
			return Entry{Other: other, One: one}, true
		}
		if other := domi18n.CanonicalFallback(id); other != "" {
			return Entry{Other: other, One: compiledcatalog.LookupCoreEnOne(raw)}, true
		}
		return Entry{}, false
	case domi18n.LocaleZh:
		if other, one, ok := compiledcatalog.LookupZh(raw); ok {
			return Entry{Other: other, One: one}, true
		}
		return Entry{}, false
	default:
		return Entry{}, false
	}
}

func cloneValidatedEntries(loc domi18n.Locale, src map[string]Entry) (map[string]Entry, error) {
	if len(src) == 0 {
		return nil, fmt.Errorf("%w: missing locale catalog %s", ErrCatalogCorrupt, loc.String())
	}
	dst := make(map[string]Entry, len(src))
	for _, key := range sortedMapKeys(src) {
		if !isValidCatalogKey(key) {
			return nil, fmt.Errorf("%w: invalid message key %s", ErrCatalogCorrupt, domi18n.BoundDisplayText(key, maxCatalogKeyBytes))
		}
		entry := src[key]
		if err := validateCatalogEntry(key, entry); err != nil {
			return nil, err
		}
		dst[key] = entry
	}
	return dst, nil
}

func validateCatalogEntry(key string, entry Entry) error {
	if strings.TrimSpace(entry.Other) == "" {
		return fmt.Errorf("%w: catalog entry template must not be empty for key %s", ErrCatalogCorrupt, key)
	}
	hasOne := entry.One != ""
	if hasOne && strings.TrimSpace(entry.One) == "" {
		return fmt.Errorf("%w: entry field one must be a non-empty string for key %s", ErrCatalogCorrupt, key)
	}
	return validateEntryPlaceholders(entry, hasOne)
}

func validateEntryPlaceholders(entry Entry, hasOne bool) error {
	otherPH, err := domi18n.ExtractPlaceholders(entry.Other)
	if err != nil {
		return fmt.Errorf("%w: catalog entry has invalid template: %w", ErrCatalogCorrupt, err)
	}
	if !hasOne {
		return nil
	}
	onePH, err := domi18n.ExtractPlaceholders(entry.One)
	if err != nil {
		return fmt.Errorf("%w: catalog entry has invalid template: %w", ErrCatalogCorrupt, err)
	}
	if !slices.Equal(otherPH, onePH) {
		return fmt.Errorf("%w: plural entry one and other placeholders do not match", ErrCatalogCorrupt)
	}
	return nil
}

func validateLocaleSymmetry(enTable, zhTable map[string]Entry) error {
	for _, key := range sortedMapKeys(enTable) {
		zhEntry, ok := zhTable[key]
		if !ok {
			return fmt.Errorf("%w: missing message key %s in locale %s", ErrCatalogCorrupt, key, domi18n.LocaleZh.String())
		}
		if err := validatePairPlaceholders(key, enTable[key], zhEntry); err != nil {
			return err
		}
	}
	for _, key := range sortedMapKeys(zhTable) {
		if _, ok := enTable[key]; !ok {
			return fmt.Errorf("%w: missing message key %s in locale %s", ErrCatalogCorrupt, key, domi18n.LocaleEn.String())
		}
	}
	return nil
}

func validatePairPlaceholders(key string, enEntry, zhEntry Entry) error {
	enPH, err := domi18n.ExtractPlaceholders(enEntry.Other)
	if err != nil {
		return fmt.Errorf("%w: invalid template syntax for key %s: %w", ErrCatalogCorrupt, key, err)
	}
	zhPH, err := domi18n.ExtractPlaceholders(zhEntry.Other)
	if err != nil {
		return fmt.Errorf("%w: invalid template syntax for key %s: %w", ErrCatalogCorrupt, key, err)
	}
	if !slices.Equal(enPH, zhPH) {
		return fmt.Errorf("%w: placeholder mismatch for key %s", ErrCatalogCorrupt, key)
	}
	return nil
}

func sortedMapKeys(m map[string]Entry) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func isValidCatalogKey(s string) bool {
	if len(s) == 0 || len(s) > maxCatalogKeyBytes || s[0] < 'a' || s[0] > 'z' || s[len(s)-1] == '.' {
		return false
	}
	prevDot := false
	for i := range len(s) {
		c := s[i]
		if c == '.' {
			if prevDot {
				return false
			}
			prevDot = true
			continue
		}
		prevDot = false
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}
