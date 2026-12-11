package option

import (
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

func parseControlPathRaw(raw string, literal bool, baseErr, percentErr error) (ControlPathKind, string, error) {
	t := strings.TrimSpace(raw)
	if hasForbiddenControlChar(raw) || t == "" || len(raw) > maxTokenLen {
		return ControlPathUnset, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "control_path"), domi18n.BoundStr("value", raw))
	}
	if isNoneKeyword(t) {
		return ControlPathDisabled, "none", nil
	}
	if literal {
		return ControlPathLiteral, raw, nil
	}
	if err := validateTemplateTokens(t, allowedPathPercentTokens, true, percentErr); err != nil {
		return ControlPathUnset, "", domi18n.WrapS(baseErr, err, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "ControlPath"))
	}
	return ControlPathTemplate, t, nil
}

func parseControlPersistRaw(raw string, baseErr error) (ControlPersistKind, algebraic.Duration, error) {
	t := strings.TrimSpace(raw)
	if hasForbiddenControlChar(raw) || t == "" {
		return ControlPersistUnset, algebraic.ZeroDuration(), domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "control_persist"), domi18n.BoundStr("value", raw))
	}
	if kind, ok := map[string]ControlPersistKind{
		"no": ControlPersistNo, "false": ControlPersistNo,
		"yes": ControlPersistIndefinite, "true": ControlPersistIndefinite,
	}[strings.ToLower(t)]; ok {
		return kind, algebraic.ZeroDuration(), nil
	}
	d, err := parseOpenSSHDuration(t)
	if err != nil {
		return ControlPersistUnset, algebraic.ZeroDuration(), domi18n.WrapSentinel(baseErr, err)
	}
	if d.IsZero() {
		return ControlPersistIndefinite, algebraic.ZeroDuration(), nil
	}
	if !d.IsPositive() || d.Std()%time.Second != 0 {
		return ControlPersistUnset, algebraic.ZeroDuration(), domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "control_persist"), domi18n.Str("value", d.String()))
	}
	return ControlPersistTimeout, d, nil
}

func parseNonNegativeOpenSSHDuration(raw string, allowNone bool, baseErr error) (algebraic.Duration, error) {
	if t := strings.TrimSpace(raw); allowNone && !hasForbiddenControlChar(raw) && isNoneKeyword(t) {
		return algebraic.ZeroDuration(), nil
	}
	d, err := parseOpenSSHDuration(raw)
	if err != nil {
		return algebraic.ZeroDuration(), domi18n.WrapSentinel(baseErr, err)
	}
	return d, nil
}

func parseOpenSSHDuration(raw string) (algebraic.Duration, error) {
	s := strings.TrimSpace(raw)
	if hasForbiddenControlChar(raw) || s == "" {
		return algebraic.ZeroDuration(), domi18n.E(domi18n.KeyOptionDurationInvalid, domi18n.BoundStr("value", raw))
	}
	const maxDur = time.Duration(math.MaxInt64)
	var total time.Duration
	for rem := s; len(rem) > 0; {
		n, unit, rest, err := parseOpenSSHDurationPart(rem, s)
		if err != nil {
			return algebraic.ZeroDuration(), err
		}
		if n > int64(maxDur/unit) || total > maxDur-time.Duration(n)*unit {
			return algebraic.ZeroDuration(), domi18n.E(domi18n.KeyOptionDurationInvalid, domi18n.BoundStr("value", s))
		}
		total, rem = total+time.Duration(n)*unit, rest
	}
	return algebraic.FromStdDuration(total), nil
}

func parseOpenSSHDurationPart(rem, full string) (int64, time.Duration, string, error) {
	i := strings.IndexFunc(rem, func(r rune) bool { return r < '0' || r > '9' })
	if i < 0 {
		i = len(rem)
	}
	n, err := strconv.ParseInt(rem[:i], 10, 64)
	if i == 0 || err != nil || n < 0 {
		return 0, 0, "", domi18n.E(domi18n.KeyOptionDurationInvalid, domi18n.BoundStr("value", full))
	}
	rest, unit := rem[i:], time.Second
	if len(rest) == 0 {
		return n, unit, rest, nil
	}
	idx := strings.IndexByte("smhdw", rest[0]|0x20)
	if idx < 0 {
		return 0, 0, "", domi18n.E(domi18n.KeyOptionDurationInvalid, domi18n.BoundStr("value", full))
	}
	return n, [5]time.Duration{time.Second, time.Minute, time.Hour, 24 * time.Hour, 7 * 24 * time.Hour}[idx], rest[1:], nil
}
