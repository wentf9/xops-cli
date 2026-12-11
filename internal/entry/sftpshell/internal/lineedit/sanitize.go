package lineedit

import "github.com/wentf9/xops-cli/internal/entry/internal/termkit"

func SanitizeDisplay(s string) string {
	return termkit.SanitizeDisplay(s)
}

func isUnsafeDisplayRune(r rune) bool {
	return termkit.IsUnsafeDisplayRune(r)
}
