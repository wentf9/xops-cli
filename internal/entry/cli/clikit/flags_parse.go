package clikit

import (
	"io/fs"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit/internal/optkit"
)

// OccFlagLabel 返回 Occurrence 对应的规范标志显示标签（短标形如 "-p"，长标剥离 "=value" 形如 "--port"）。
func OccFlagLabel(occ cliflag.Occurrence) string {
	return optkit.OccFlagLabel(occ)
}

// SplitLongFlag 将 `--name` 或 `--name=value` 拆分为 (name, value, hasInlineValue)。
func SplitLongFlag(raw string) (name, val string, hasEq bool) {
	return optkit.SplitLongFlag(raw)
}

// ParseLongFlagName 严格校验 raw 以 `--` 开头且名称非空后拆分 (name, val, hasEq, isLong)。
func ParseLongFlagName(raw string) (name, val string, hasEq, isLong bool) {
	return optkit.ParseLongFlagName(raw)
}

// ParseOptionalBool 解析布尔标志（无 `=value` 默认 true；有 `=value` 仅接受 true/1/yes 与 false/0/no）。
func ParseOptionalBool(name, inlineVal string, hasEq bool) (bool, error) {
	return optkit.ParseOptionalBool(name, inlineVal, hasEq)
}

// ParsePositiveInt 解析严格正整数参数。
func ParsePositiveInt(flagName, raw string) (int, error) {
	return optkit.ParsePositiveInt(flagName, raw)
}

// ParsePositiveInt64 解析严格正 64 位整数参数。
func ParsePositiveInt64(flagName, raw string) (int64, error) {
	return optkit.ParsePositiveInt64(flagName, raw)
}

// ParseNonNegInt64 解析非负 64 位整数参数。
func ParseNonNegInt64(flagName, raw string) (int64, error) {
	return optkit.ParseNonNegInt64(flagName, raw)
}

// ParseNonNegUint64 解析非负无符号 64 位整数参数。
func ParseNonNegUint64(flagName, raw string) (uint64, error) {
	return optkit.ParseNonNegUint64(flagName, raw)
}

// ParsePositiveDuration 解析严格正时长（返回 algebraic.Duration，杜绝裸 time.Duration 混入 DTO）。
func ParsePositiveDuration(flagName, raw string) (algebraic.Duration, error) {
	return optkit.ParsePositiveDuration(flagName, raw)
}

// ParseOctalPerm 解析标准 POSIX 八进制文件权限位（0001..0777）。
func ParseOctalPerm(flagName, raw string) (fs.FileMode, error) {
	return optkit.ParseOctalPerm(flagName, raw)
}

// ParseKeyValue 拆分 KEY=VALUE 形式的环境变量或变量赋值参数。
func ParseKeyValue(flagName, raw string) (key, val string, err error) {
	return optkit.ParseKeyValue(flagName, raw)
}

// ParseNonEmptyCSV 严格拆分逗号分隔的非空条目列表；拒绝空串、纯空白、纯逗号及空项并返回 ErrUsage。
func ParseNonEmptyCSV(flagName, raw string) ([]string, error) {
	return optkit.ParseNonEmptyCSV(flagName, raw)
}
