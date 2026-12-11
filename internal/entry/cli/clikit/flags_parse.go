package clikit

import (
	"io/fs"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func OccFlagLabel(occ cliflag.Occurrence) string {
	if occ.IsShort && occ.Short != 0 {
		return "-" + string(occ.Short)
	}
	if name, _, _, ok := cliflag.ParseLongFlagName(occ.RawFlag); ok {
		return "--" + name
	}
	if occ.RawFlag != "" {
		return occ.RawFlag
	}
	if occ.ID != "" {
		return "--" + occ.ID
	}
	return ""
}

func ParseLongFlagName(raw string) (name, val string, hasEq, isLong bool) {
	return cliflag.ParseLongFlagName(raw)
}

func ParsePositiveInt(flagName, raw string) (int, error) {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v <= 0 {
		return 0, i18n.EF(ErrUsage, i18n.KeyCLIInvalidPositiveInt, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	return v, nil
}

func ParsePositiveInt64(flagName, raw string) (int64, error) {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || v <= 0 {
		return 0, i18n.EF(ErrUsage, i18n.KeyCLIInvalidPositiveInt, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	return v, nil
}

func ParseNonNegInt64(flagName, raw string) (int64, error) {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || v < 0 {
		return 0, i18n.EF(ErrUsage, i18n.KeyCLIInvalidNonNegInt, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	return v, nil
}

func ParseNonNegUint64(flagName, raw string) (uint64, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0, i18n.EF(ErrUsage, i18n.KeyCLIInvalidNonNegInt, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	return v, nil
}

func ParsePositiveDuration(flagName, raw string) (algebraic.Duration, error) {
	d, err := algebraic.ParseDuration(strings.TrimSpace(raw))
	if err != nil || !d.IsPositive() {
		return algebraic.ZeroDuration(), i18n.EF(ErrUsage, i18n.KeyCLIInvalidDuration, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	return d, nil
}

func ParseOctalPerm(flagName, raw string) (fs.FileMode, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, i18n.EF(ErrUsage, i18n.KeyCLIEmptyPerm, i18n.BoundStr("flag", flagName))
	}
	v, err := strconv.ParseUint(trimmed, 8, 32)
	if err != nil || v == 0 || v > 0o777 {
		return 0, i18n.EF(ErrUsage, i18n.KeyCLIInvalidOctalPerm, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	return fs.FileMode(v), nil
}

func ParseKeyValue(flagName, raw string) (key, val string, err error) {
	k, v, ok := strings.Cut(raw, "=")
	if !ok || strings.TrimSpace(k) == "" {
		return "", "", i18n.EF(ErrUsage, i18n.KeyCLIInvalidKeyValue, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	return k, v, nil
}

func ParseNonEmptyCSV(flagName, raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, i18n.EF(ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			return nil, i18n.EF(ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
		}
		out = append(out, s)
	}
	return out, nil
}
