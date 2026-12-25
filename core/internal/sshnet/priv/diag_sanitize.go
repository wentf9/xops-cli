package priv

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/security"
)

const maxPreReadyDiagSummaryBytes = 256

func sanitizePreReadyDiag(raw string, stripTokens []string, maxBytes int) string {
	if raw == "" || maxBytes <= 0 {
		return ""
	}
	tokens := normalizeDiagStripTokens(stripTokens)
	cleaned := security.StripTerminalEscapes(raw, security.TerminalStripOptions{
		CollapseSpaces: true,
	})
	if len(tokens) > 0 {
		cleaned = stripDiagTokensFixedPoint(cleaned, tokens)
	}
	return strings.TrimSpace(security.TruncateUTF8Bytes(cleaned, maxBytes))
}

func normalizeDiagStripTokens(stripTokens []string) []string {
	if len(stripTokens) == 0 {
		return nil
	}
	out := make([]string, 0, len(stripTokens))
	for _, rawTok := range stripTokens {
		tok := strings.TrimRight(rawTok, "\r\n")
		if tok == "" {
			continue
		}
		tok = security.StripTerminalEscapes(tok, security.TerminalStripOptions{
			CollapseSpaces: true,
		})
		if tok != "" && !slices.Contains(out, tok) {
			out = append(out, tok)
		}
	}
	// Strip longer markers before shorter sub-tokens (e.g. full SFTP ready marker before bare hex nonce).
	slices.SortFunc(out, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	return out
}

func stripDiagTokensFixedPoint(cleaned string, tokens []string) string {
	for {
		next := cleaned
		for _, tok := range tokens {
			next = strings.ReplaceAll(next, tok, "")
		}
		if next == cleaned {
			return cleaned
		}
		cleaned = security.StripTerminalEscapes(next, security.TerminalStripOptions{
			CollapseSpaces: true,
		})
	}
}

func handshakeDiagStripTokens(tokens handshakeTokens) []string {
	return []string{tokens.prompt, tokens.ready, tokens.promptHex, tokens.readyHex}
}

func streamDiagStripTokens(tokens streamTokens, isSFTP bool) []string {
	out := []string{
		tokens.prompt,
		tokens.readyMarker,
		tokens.notFoundMarker,
		tokens.promptHex,
		tokens.readyHex,
	}
	if isSFTP {
		out = append(out, sftpReadyPrefix, sftpNotFoundPrefix)
	}
	return out
}
