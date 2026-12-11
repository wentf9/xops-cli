package secret

import (
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

func ValidateStoreName(name string) error {
	if !isValidRefSegment(name) {
		return domi18n.EF(ErrInvalidRef, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "store"), domi18n.BoundStr("value", name))
	}
	return nil
}

func ParseStoreName(raw string) (string, error) {
	if err := ValidateStoreName(raw); err != nil {
		return "", err
	}
	return raw, nil
}

func NormalizeStoreNames(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	for _, s := range raw {
		if err := ValidateStoreName(s); err != nil {
			return nil, err
		}
	}
	out := slices.Clone(raw)
	slices.Sort(out)
	return slices.Compact(out), nil
}

func MergeStoreNames(groups ...[]string) ([]string, error) {
	total := 0
	for _, g := range groups {
		total += len(g)
	}
	if total == 0 {
		return nil, nil
	}
	combined := make([]string, 0, total)
	for _, g := range groups {
		for _, s := range g {
			if err := ValidateStoreName(s); err != nil {
				return nil, err
			}
			combined = append(combined, s)
		}
	}
	slices.Sort(combined)
	return slices.Compact(combined), nil
}
