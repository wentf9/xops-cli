package optkit

import (
	"io/fs"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// FlagCursor 提供零全局状态的轻量命令行参数游标，支持长选项（--k v / --k=v）、短选项与 `--` 终止符。
type FlagCursor struct {
	args []string
	idx  int
}

// NewFlagCursor 创建指向 args 起始位置的参数游标。
func NewFlagCursor(args []string) *FlagCursor {
	return &FlagCursor{args: args}
}

// HasNext 报告游标是否仍有未消耗参数。
func (c *FlagCursor) HasNext() bool { return c.idx < len(c.args) }

// Peek 返回当前游标指向的原始参数而不推进游标。
func (c *FlagCursor) Peek() string { return c.args[c.idx] }

// Next 读取并推进一个原始参数。
func (c *FlagCursor) Next() string {
	v := c.args[c.idx]
	c.idx++
	return v
}

// Rest 返回尚未消耗的剩余参数切片副本。
func (c *FlagCursor) Rest() []string {
	if c.idx >= len(c.args) {
		return nil
	}
	return append([]string(nil), c.args[c.idx:]...)
}

// ConsumeShortArg 按 OpenSSH 习惯读取短选项参数值（优先消费紧贴余串，否则读取下一位置参数）。
func (c *FlagCursor) ConsumeShortArg(flagChar byte, remainder string) (string, error) {
	if remainder != "" {
		return remainder, nil
	}
	if !c.HasNext() {
		return "", i18n.EF(ErrUsage, i18n.KeyCLIMissingShortValue, i18n.Str("flag", string(flagChar)))
	}
	return c.Next(), nil
}

// ConsumeLongValue 读取长选项值：已携带 `=value` 时直接返回，否则消耗下一参数（缺失则返 ErrUsage）。
func (c *FlagCursor) ConsumeLongValue(name, inlineVal string, hasEq bool) (string, error) {
	if hasEq {
		return inlineVal, nil
	}
	if !c.HasNext() {
		return "", i18n.EF(ErrUsage, i18n.KeyCLIMissingLongValue, i18n.BoundStr("flag", name))
	}
	return c.Next(), nil
}

// SplitLongFlag 将 `--name` 或 `--name=value` 拆分为 (name, value, hasInlineValue)。
func SplitLongFlag(raw string) (name, val string, hasEq bool) {
	body := strings.TrimPrefix(raw, "--")
	if k, v, ok := strings.Cut(body, "="); ok {
		return k, v, true
	}
	return body, "", false
}

// ParseLongFlagName 严格校验 raw 以 `--` 开头且名称非空后拆分 (name, val, hasEq, isLong)；
// 拒绝把裸位置词或单横线选项误判为长选项。
func ParseLongFlagName(raw string) (name, val string, hasEq, isLong bool) {
	if !strings.HasPrefix(raw, "--") || len(raw) <= 2 {
		return "", "", false, false
	}
	name, val, hasEq = SplitLongFlag(raw)
	if name == "" {
		return "", "", false, false
	}
	return name, val, hasEq, true
}

// SetConfigFile 校验并写入 OpenSSH `-F` 配置文件覆写路径（拒绝纯空白字符串）。
func SetConfigFile(dst *string, raw string) error {
	if strings.TrimSpace(raw) == "" {
		return i18n.EF(ErrUsage, i18n.KeyCLIEmptyConfigFile)
	}
	*dst = raw
	return nil
}

// ParseOptionalBool 解析布尔标志（无 `=value` 默认 true；有 `=value` 仅接受 true/false）。
func ParseOptionalBool(name, inlineVal string, hasEq bool) (bool, error) {
	if !hasEq {
		return true, nil
	}
	switch strings.ToLower(strings.TrimSpace(inlineVal)) {
	case "true", "1", "yes":
		return true, nil
	case "false", "0", "no":
		return false, nil
	default:
		return false, i18n.EF(ErrUsage, i18n.KeyCLIInvalidBoolFlag, i18n.BoundStr("flag", name), i18n.BoundStr("value", inlineVal))
	}
}

// ParsePositiveInt 解析严格正整数参数。
func ParsePositiveInt(flagName, raw string) (int, error) {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v <= 0 {
		return 0, i18n.EF(ErrUsage, i18n.KeyCLIInvalidPositiveInt, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	return v, nil
}

// ParsePositiveInt64 解析严格正 64 位整数参数。
func ParsePositiveInt64(flagName, raw string) (int64, error) {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || v <= 0 {
		return 0, i18n.EF(ErrUsage, i18n.KeyCLIInvalidPositiveInt, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	return v, nil
}

// ParseNonNegInt64 解析非负 64 位整数参数。
func ParseNonNegInt64(flagName, raw string) (int64, error) {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || v < 0 {
		return 0, i18n.EF(ErrUsage, i18n.KeyCLIInvalidNonNegInt, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	return v, nil
}

// ParseNonNegUint64 解析非负无符号 64 位整数参数。
func ParseNonNegUint64(flagName, raw string) (uint64, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0, i18n.EF(ErrUsage, i18n.KeyCLIInvalidNonNegInt, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	return v, nil
}

// ParsePositiveDuration 解析严格正时长（返回 algebraic.Duration，杜绝裸 time.Duration 混入 DTO）。
func ParsePositiveDuration(flagName, raw string) (algebraic.Duration, error) {
	d, err := algebraic.ParseDuration(strings.TrimSpace(raw))
	if err != nil || !d.IsPositive() {
		return algebraic.ZeroDuration(), i18n.EF(ErrUsage, i18n.KeyCLIInvalidDuration, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	return d, nil
}

// ParseOctalPerm 解析标准 POSIX 八进制文件权限位（0001..0777，与 transfer 用例 resolvePerm 保持一致）。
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

// ParseKeyValue 拆分 KEY=VALUE 形式的环境变量或变量赋值参数。
func ParseKeyValue(flagName, raw string) (key, val string, err error) {
	k, v, ok := strings.Cut(raw, "=")
	if !ok || strings.TrimSpace(k) == "" {
		return "", "", i18n.EF(ErrUsage, i18n.KeyCLIInvalidKeyValue, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", raw))
	}
	return k, v, nil
}

// SplitCSV 拆分逗号分隔非空条目（去除首尾空白并忽略空元素）。
func SplitCSV(raw string) []string {
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// ParseNonEmptyCSV 严格拆分逗号分隔的非空列表：拒绝空串、纯空白、纯逗号及包含空项的输入（如 "a,,b" 或 ",a"），
// 失败时统一返回带 KeyCLIInvalidFlagValue 的 ErrUsage。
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
