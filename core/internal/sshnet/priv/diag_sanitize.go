package priv

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/security"
)

const maxPreReadyDiagSummaryBytes = 256

func sanitizePreReadyDiag(raw string, stripTokens []string, maxBytes int) string {
	if raw == "" || maxBytes <= 0 {
		return ""
	}
	cleaned := stripDiagTokens(raw, stripTokens)
	return security.StripTerminalEscapes(cleaned, security.TerminalStripOptions{
		CollapseSpaces: true,
		MaxBytes:       maxBytes,
	})
}

func stripDiagTokens(raw string, stripTokens []string) string {
	cleaned := raw
	for _, tok := range stripTokens {
		if tok != "" {
			cleaned = strings.ReplaceAll(cleaned, tok, "")
		}
	}
	return cleaned
}
