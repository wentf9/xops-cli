package lineedit

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// SanitizeDisplay 清洗来自远端路径、文件名或动态提示符的不可信文本，彻底阻断终端转义注入与双向字符欺骗：
//   - 剥离全部 7-bit ANSI 转义序列（CSI/OSC/DCS/SOS/PM/APC 及两字节 ESC 序列）；
//   - 剥离全部 8-bit C1 控制序列（U+0090..U+009F，含 8-bit CSI U+009B 与 OSC U+009D）；
//   - 剥离全部 C0 控制字符（U+0000..U+001F）、DEL（U+007F）、Unicode 格式/Bidi 符（unicode.Cf）及行/段分隔符（U+2028/U+2029）。
func SanitizeDisplay(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		if r == 0x1b {
			i += skip7BitEscape(s[i:])
			continue
		}
		if r >= 0x80 && r <= 0x9f {
			i += skip8BitC1(s[i:], r, size)
			continue
		}
		if isUnsafeDisplayRune(r) {
			i += size
			continue
		}
		b.WriteRune(r)
		i += size
	}
	return b.String()
}

// isUnsafeDisplayRune 判定字符是否属于 C0/DEL/C1 控制符、Unicode Cf（含 Bidi 覆写与零宽控制符）或行/段分隔符。
func isUnsafeDisplayRune(r rune) bool {
	if r <= 0x1f || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	if r == '\u2028' || r == '\u2029' {
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

// skip7BitEscape 跳过以 0x1b 开头的完整 7-bit ANSI 转义序列并返回消耗的字节数。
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
		// 跳过中间字节 0x20..0x2F 后消费 1 个终止字节。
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

// skip8BitC1 跳过以 8-bit C1 控制符（UTF-8 编码的 U+0080..U+009F）开头的完整控制序列。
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
