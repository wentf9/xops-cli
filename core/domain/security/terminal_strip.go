package security

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxDefaultEnvVarNameBytes = 128

type TerminalStripOptions struct {
	PreserveNewlines bool
	ExpandTabs       bool
	CollapseSpaces   bool
	MaxBytes         int
}

// Strips 7-bit ESC, 8-bit C1, CSI/OSC/DCS/SOS/PM/APC, and Cf/Bidi chars for display/diagnostics (orthogonal to forensic escaping in SanitizePromptText).
func StripTerminalEscapes(s string, opts TerminalStripOptions) string {
	if opts.MaxBytes < 0 {
		return ""
	}
	if s == "" || (opts.MaxBytes == 0 && !needsTerminalStrip(s, opts)) {
		return s
	}
	growCap := len(s)
	if opts.MaxBytes > 0 && opts.MaxBytes < growCap {
		growCap = opts.MaxBytes
	}
	out := make([]byte, 0, growCap)
	prevSpace := true
	for i := 0; i < len(s); {
		if opts.MaxBytes > 0 && len(out) >= opts.MaxBytes {
			break
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		if next, skipped := skipTerminalInvalidOrEscape(s, i, r, sz); skipped {
			i = next
			continue
		}
		var keepGoing bool
		out, keepGoing = appendStrippedRune(out, s[i:i+sz], r, opts, &prevSpace)
		if !keepGoing {
			break
		}
		i += sz
	}
	if opts.CollapseSpaces {
		return strings.TrimSpace(string(out))
	}
	return string(out)
}

func HasForbiddenStrictRune(r rune) bool { return isForbiddenFormatOrControl(r) }

func HasForbiddenStrictText(s string) bool { return hasInvalidUTF8OrControl(s) }

func IsValidEnvVarName(name string) bool {
	return IsValidEnvVarNameMax(name, MaxDefaultEnvVarNameBytes)
}

func IsValidEnvVarNameMax(name string, maxBytes int) bool {
	if len(name) == 0 || maxBytes <= 0 || len(name) > maxBytes {
		return false
	}
	for i := range len(name) {
		c := name[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if (i == 0 && !isLetter) || (i > 0 && !isLetter && !isDigit) {
			return false
		}
	}
	return true
}

func TruncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	n := 0
	for idx, r := range s {
		rl := utf8.RuneLen(r)
		if idx+rl > maxBytes {
			break
		}
		n = idx + rl
	}
	return s[:n]
}

func needsTerminalStrip(s string, mode TerminalStripOptions) bool {
	if mode.CollapseSpaces || mode.ExpandTabs || !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if r == 0x1b || (r >= 0x80 && r <= 0x9f) {
			return true
		}
		if mode.PreserveNewlines && (r == '\n' || r == '\r' || r == '\t') {
			continue
		}
		if isForbiddenFormatOrControl(r) {
			return true
		}
	}
	return false
}

func appendStrippedRune(out []byte, chunk string, r rune, mode TerminalStripOptions, prevSpace *bool) ([]byte, bool) {
	if mode.CollapseSpaces && isCollapsibleSpace(r) {
		return appendCollapsedSpace(out, mode.MaxBytes, prevSpace)
	}
	if mode.ExpandTabs && r == '\t' {
		return appendBoundedChunk(out, "    ", mode.MaxBytes, prevSpace)
	}
	if isDroppedRune(r, mode) {
		return out, true
	}
	return appendBoundedChunk(out, chunk, mode.MaxBytes, prevSpace)
}

func appendCollapsedSpace(out []byte, maxBytes int, prevSpace *bool) ([]byte, bool) {
	if *prevSpace {
		return out, true
	}
	if maxBytes > 0 && len(out)+1 > maxBytes {
		return out, false
	}
	*prevSpace = true
	return append(out, ' '), true
}

func appendBoundedChunk(out []byte, chunk string, maxBytes int, prevSpace *bool) ([]byte, bool) {
	if maxBytes > 0 && len(out)+len(chunk) > maxBytes {
		return out, false
	}
	*prevSpace = false
	return append(out, chunk...), true
}

func isDroppedRune(r rune, mode TerminalStripOptions) bool {
	if mode.PreserveNewlines && (r == '\n' || r == '\r' || r == '\t') {
		return false
	}
	return isForbiddenFormatOrControl(r)
}

func isCollapsibleSpace(r rune) bool {
	return unicode.IsSpace(r)
}

func skipTerminalInvalidOrEscape(s string, i int, r rune, sz int) (int, bool) {
	if r == utf8.RuneError && sz == 1 {
		return i + 1, true
	}
	if r == 0x1b {
		return i + skip7BitEscapeSeq(s[i:]), true
	}
	if r >= 0x80 && r <= 0x9f {
		return i + skip8BitC1Seq(s[i:], r, sz), true
	}
	return i, false
}

func skip7BitEscapeSeq(s string) int {
	if len(s) < 2 {
		return len(s)
	}
	switch s[1] {
	case '[':
		return skipCSIBody(s, 2)
	case ']':
		return skipStringSeqBody(s, 2, true)
	case 'P', 'X', '^', '_':
		return skipStringSeqBody(s, 2, false)
	default:
		return skipSimpleOrNFEsc(s, 1)
	}
}

func skipSimpleOrNFEsc(s string, start int) int {
	for i := start; i < len(s); i++ {
		b := s[i]
		if b >= 0x30 && b <= 0x7e {
			return i + 1
		}
		if b == 0x18 || b == 0x1a {
			return i + 1
		}
		if b == 0x1b || b >= 0x80 {
			return i
		}
		// 0x20..0x2f intermediates, embedded C0 (excluding CAN/SUB/ESC), and DEL stay in escape state per VT500.
	}
	return len(s)
}

func skip8BitC1Seq(s string, r rune, sz int) int {
	switch r {
	case 0x9b:
		return skipCSIBody(s, sz)
	case 0x9d:
		return skipStringSeqBody(s, sz, true)
	case 0x90, 0x98, 0x9e, 0x9f:
		return skipStringSeqBody(s, sz, false)
	default:
		return sz
	}
}

func skipCSIBody(s string, start int) int {
	for i := start; i < len(s); i++ {
		b := s[i]
		if b >= 0x40 && b <= 0x7e {
			return i + 1
		}
		if b == 0x18 || b == 0x1a {
			return i + 1
		}
		if b == 0x1b || b >= 0x80 {
			return i
		}
		// 0x20..0x3f params/intermediates, embedded C0 (excluding CAN/SUB/ESC), and DEL stay in CSI per VT500/ECMA-48.
	}
	return len(s)
}

func skipStringSeqBody(s string, start int, allowBEL bool) int {
	for i := start; i < len(s); {
		b := s[i]
		if (allowBEL && b == 0x07) || b == 0x18 || b == 0x1a {
			return i + 1
		}
		if b == 0x1b {
			if i+1 < len(s) && s[i+1] == '\\' {
				return i + 2
			}
			// Lone ESC + non-'\' ends this string sequence so the outer loop re-parses it as a new ESC or rune.
			return i
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		if r == 0x9c {
			return i + sz
		}
		i += max(sz, 1)
	}
	return len(s)
}
