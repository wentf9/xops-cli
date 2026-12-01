package tuiform

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// SanitizeLogLine 清除不可信远端日志与指标文本中的全部 7-bit/8-bit ANSI 转义序列、控制字符、
// Unicode 格式/双向覆写字符（unicode.Cf、U+2028/U+2029）及非法 UTF-8 字节，同时将制表符展开为 4 个空格，
// 防止远端输出向本地终端注入伪造色彩、光标控制、标题劫持或 Trojan-Source 视觉欺骗序列。
func SanitizeLogLine(raw string) string {
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRuneInString(raw[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		if r == '\t' {
			b.WriteString("    ")
			i += size
			continue
		}
		if r == 0x1b {
			i += skip7BitEscape(raw[i:])
			continue
		}
		if r >= 0x80 && r <= 0x9f {
			i += skip8BitC1(raw[i:], r, size)
			continue
		}
		if isForbiddenTerminalRune(r) {
			i += size
			continue
		}
		b.WriteRune(r)
		i += size
	}
	return b.String()
}

func isForbiddenTerminalRune(r rune) bool {
	if r <= 0x1f || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	if r == '\u2028' || r == '\u2029' {
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

func skip7BitEscape(s string) int {
	if len(s) < 2 {
		return len(s)
	}
	switch s[1] {
	case '[':
		return skipCSIBody(s, 2)
	case ']':
		return skipSTTerminated(s, 2, true)
	case 'P', 'X', '^', '_':
		return skipSTTerminated(s, 2, false)
	default:
		// 跳过 ESC 中间字节（0x20..0x2F）后消费 1 个终止字节。
		i := 1
		for i < len(s) && s[i] >= 0x20 && s[i] <= 0x2f {
			i++
		}
		if i < len(s) {
			return i + 1
		}
		return len(s)
	}
}

func skip8BitC1(s string, r rune, size int) int {
	switch r {
	case 0x9b: // 8-bit CSI
		return skipCSIBody(s, size)
	case 0x9d: // 8-bit OSC
		return skipSTTerminated(s, size, true)
	case 0x90, 0x98, 0x9e, 0x9f: // 8-bit DCS / SOS / PM / APC
		return skipSTTerminated(s, size, false)
	default:
		return size
	}
}

func skipCSIBody(s string, start int) int {
	for i := start; i < len(s); i++ {
		if s[i] >= 0x40 && s[i] <= 0x7e {
			return i + 1
		}
		if s[i] < 0x20 || s[i] > 0x3f {
			return i
		}
	}
	return len(s)
}

func skipSTTerminated(s string, start int, allowBEL bool) int {
	for i := start; i < len(s); {
		if allowBEL && s[i] == 0x07 {
			return i + 1
		}
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
			return i + 2
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		if r == 0x9c { // 8-bit ST
			return i + sz
		}
		i += sz
	}
	return len(s)
}
