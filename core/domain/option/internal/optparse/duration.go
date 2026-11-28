package optparse

import (
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// ParseControlPathRaw 校验并解析 ControlPath 原始文本，返回 (ControlPathKind 编码, 规范文本, error)。
func ParseControlPathRaw(raw string, literal bool, baseErr, percentErr error) (uint8, string, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" || len(raw) > MaxTokenLen {
		return ControlPathUnset, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "control_path"), domi18n.BoundStr("value", raw))
	}
	if IsNoneKeyword(t) {
		return ControlPathDisabled, "none", nil
	}
	if literal {
		return ControlPathLiteral, raw, nil
	}
	if err := ValidateTemplateTokens(t, AllowedPathPercentTokens, true, percentErr); err != nil {
		return ControlPathUnset, "", domi18n.WrapS(baseErr, err, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "ControlPath"))
	}
	return ControlPathTemplate, t, nil
}

// ParseControlPersistRaw 解析 ControlPersist 原始文本（no/false/yes/true/0/OpenSSH 时长），返回 (ControlPersistKind 编码, 超时, error)。
func ParseControlPersistRaw(raw string, baseErr error) (uint8, algebraic.Duration, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" {
		return ControlPersistUnset, algebraic.ZeroDuration(), domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "control_persist"), domi18n.BoundStr("value", raw))
	}
	if kind, ok := map[string]uint8{
		"no": ControlPersistNo, "false": ControlPersistNo,
		"yes": ControlPersistIndefinite, "true": ControlPersistIndefinite,
	}[strings.ToLower(t)]; ok {
		return kind, algebraic.ZeroDuration(), nil
	}
	d, err := ParseOpenSSHDuration(t)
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

// ParseNonNegativeOpenSSHDuration 解析非负 OpenSSH 时长选项，allowNone 允许 "none" 映射为零时长。
func ParseNonNegativeOpenSSHDuration(raw string, allowNone bool, baseErr error) (algebraic.Duration, error) {
	if t := strings.TrimSpace(raw); allowNone && !HasForbiddenControlChar(raw) && IsNoneKeyword(t) {
		return algebraic.ZeroDuration(), nil
	}
	d, err := ParseOpenSSHDuration(raw)
	if err != nil {
		return algebraic.ZeroDuration(), domi18n.WrapSentinel(baseErr, err)
	}
	return d, nil
}

// ParseOpenSSHDuration 解析 sshd_config/ssh_config(5) 复合时长格式（支持 s/m/h/d/w 单位与防溢出检查）。
func ParseOpenSSHDuration(raw string) (algebraic.Duration, error) {
	s := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || s == "" {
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
