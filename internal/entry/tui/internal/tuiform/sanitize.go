package tuiform

import "github.com/wentf9/xops-cli/internal/entry/internal/termkit"

func SanitizeLogLine(raw string) string {
	return termkit.SanitizeLogLine(raw)
}
