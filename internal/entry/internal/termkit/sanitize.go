package termkit

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/security"
)

func SanitizeDisplay(s string) string {
	return security.StripTerminalEscapes(s, security.TerminalStripOptions{})
}

func SanitizeLogLine(s string) string {
	return security.StripTerminalEscapes(s, security.TerminalStripOptions{ExpandTabs: true})
}

func SanitizeTrimmed(s string) string {
	return strings.TrimSpace(SanitizeDisplay(s))
}

func IsUnsafeDisplayRune(r rune) bool {
	return security.HasForbiddenStrictRune(r)
}
