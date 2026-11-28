package policyeval

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
)

// 命令黑名单阻断的规范英文拒绝码与原因常量（严禁拼接原始命令文本或模式内容，杜绝审计/错误泄露）。
const (
	BlockedCommandDenyCode   = "blocked_command"
	BlockedCommandDenyReason = "command matched blocked pattern"
)

// ResolveBlockedCommands 解析可选命令黑名单匹配器与原始 UTF-8 Glob 模式切片，
// 并按并半格单调收紧合并为不可变 security.BlockedCommandMatcher。
// 失败关闭语义：
//   - opt 为 None 且 patterns 为空时返回显式空匹配器 security.EmptyBlockedCommandMatcher()；
//   - opt 为 Some(零值 BlockedCommandMatcher{}) 时严格拒绝并返回 errInvalidPolicy；
//   - patterns 含任意非法 Glob 模式时经 security.NewBlockedCommandMatcher 拒绝并包装 errInvalidPolicy。
func ResolveBlockedCommands(
	opt algebraic.Option[security.BlockedCommandMatcher],
	patterns []string,
	errInvalidPolicy error,
) (security.BlockedCommandMatcher, error) {
	base := security.EmptyBlockedCommandMatcher()
	if m, ok := opt.Get(); ok {
		if !m.IsValid() {
			return Zero[security.BlockedCommandMatcher](), domi18n.EF(errInvalidPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "blocked_commands"))
		}
		base = m
	}
	if len(patterns) == 0 {
		return base, nil
	}
	fromPatterns, err := security.NewBlockedCommandMatcher(patterns)
	if err != nil {
		return Zero[security.BlockedCommandMatcher](), domi18n.WrapSentinel(errInvalidPolicy, err)
	}
	merged := base.Join(fromPatterns)
	if !merged.IsValid() {
		return Zero[security.BlockedCommandMatcher](), domi18n.EF(errInvalidPolicy, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "blocked_commands"))
	}
	return merged, nil
}

// MatchesBlockedCommands 判定评估期内存借用命令文本切片中是否任一文本命中黑名单匹配器。
// 失败关闭语义：未初始化零值匹配器恒返回 true（即使 commandTexts 为空亦阻断）；
// 活跃非空匹配器对含非法 UTF-8 的命令文本同样返回 true 防止编码绕过。
func MatchesBlockedCommands(matcher security.BlockedCommandMatcher, commandTexts []string) bool {
	if !matcher.IsValid() {
		return true
	}
	if matcher.Len() == 0 {
		return false
	}
	for _, txt := range commandTexts {
		if matcher.Matches(txt) {
			return true
		}
	}
	return false
}

// BlockedCommandDecisionDeny 构造命中命令黑名单时的不可审批拒绝决策（零命令明文回显）。
func BlockedCommandDecisionDeny() *security.DecisionDeny {
	return security.NewDecisionDenyWithCode(BlockedCommandDenyCode, BlockedCommandDenyReason)
}
