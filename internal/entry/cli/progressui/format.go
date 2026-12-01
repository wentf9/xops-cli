package progressui

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

func formatProgressLine(label string, snap progressSnapshot, maxWidth, barWidth int, frameSeq uint64) string {
	var b strings.Builder
	if label != "" {
		b.WriteString(truncateColumns(label, maxWidth/3))
		b.WriteByte(' ')
	}
	if snap.itemCount > 1 {
		_, _ = fmt.Fprintf(&b, "[%d/%d] ", snap.doneCount, snap.itemCount)
	}
	if snap.totalBytes > 0 && !snap.unknownTotal {
		writeDeterminateBar(&b, snap, barWidth)
	} else {
		writeIndeterminateBar(&b, snap, barWidth, frameSeq)
	}
	return truncateColumns(b.String(), maxWidth)
}

func writeDeterminateBar(b *strings.Builder, snap progressSnapshot, barWidth int) {
	transferred := min(snap.bytesTransferred, snap.totalBytes)
	pct := (transferred * 100) / snap.totalBytes
	filled := int((transferred * uint64(barWidth)) / snap.totalBytes)
	b.WriteByte('[')
	for i := range barWidth {
		switch {
		case i < filled:
			b.WriteByte('=')
		case i == filled && filled < barWidth:
			b.WriteByte('>')
		default:
			b.WriteByte(' ')
		}
	}
	_, _ = fmt.Fprintf(b, "] %3d%% %s/%s", pct, formatBytes(transferred), formatBytes(snap.totalBytes))
	if snap.rateBytesPerSec > 0 {
		_, _ = fmt.Fprintf(b, " %s/s", formatBytes(snap.rateBytesPerSec))
		if rem := snap.totalBytes - transferred; rem > 0 {
			etaSec := (rem + snap.rateBytesPerSec - 1) / snap.rateBytesPerSec
			_, _ = fmt.Fprintf(b, " ETA %s", formatSeconds(etaSec))
		}
	}
}

func writeIndeterminateBar(b *strings.Builder, snap progressSnapshot, barWidth int, frameSeq uint64) {
	span := max(barWidth-3, 1)
	pos := int(frameSeq % uint64(span))
	b.WriteByte('[')
	for i := range barWidth {
		if i >= pos && i < pos+3 {
			b.WriteString("<=>"[i-pos : i-pos+1])
		} else {
			b.WriteByte(' ')
		}
	}
	_, _ = fmt.Fprintf(b, "] %s", formatBytes(snap.bytesTransferred))
	if snap.rateBytesPerSec > 0 {
		_, _ = fmt.Fprintf(b, " %s/s", formatBytes(snap.rateBytesPerSec))
	}
}

func formatBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%dB", n)
	}
	div, exp := uint64(unit), 0
	for v := n / unit; v >= unit && exp < 3; v /= unit {
		div *= unit
		exp++
	}
	suffixes := [4]string{"KiB", "MiB", "GiB", "TiB"}
	return fmt.Sprintf("%.1f%s", float64(n)/float64(div), suffixes[exp])
}

func formatSeconds(sec uint64) string {
	if sec < 60 {
		return fmt.Sprintf("%ds", sec)
	}
	if sec < 3600 {
		return fmt.Sprintf("%dm%02ds", sec/60, sec%60)
	}
	return fmt.Sprintf("%dh%02dm", sec/3600, (sec%3600)/60)
}

// sanitizeText 剥离完整 7-bit/8-bit ANSI 控制序列（CSI/OSC/DCS/SOS/PM/APC 与 2 字节 ESC）、
// 全部 Unicode 控制字符/C1/Cf 格式与 Bidi 控制符（U+202E/U+2066..U+2069/U+2028/U+2029）以及非法 UTF-8 字节，
// 防止不可信远端文件名或标签向 stderr 注入终端转义序列或双向文本欺骗。
func sanitizeText(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if next, ok := skipTerminalEscapeSeq(s, i); ok {
			i = next
			continue
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		i += sz
		if (r == utf8.RuneError && sz == 1) || isForbiddenTerminalRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func isForbiddenTerminalRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

func skipTerminalEscapeSeq(s string, i int) (int, bool) {
	if s[i] == 0x1b {
		return skip7BitEscapeSeq(s, i), true
	}
	r, sz := utf8.DecodeRuneInString(s[i:])
	if sz <= 1 {
		return i, false
	}
	switch r {
	case 0x009b: // 8-bit CSI
		return skipCSIBody(s, i+sz), true
	case 0x0090, 0x0098, 0x009d, 0x009e, 0x009f: // 8-bit DCS/SOS/OSC/PM/APC
		return skipStringTerminatedBody(s, i+sz), true
	default:
		return i, false
	}
}

func skip7BitEscapeSeq(s string, i int) int {
	if i+1 >= len(s) {
		return len(s)
	}
	next := s[i+1]
	switch next {
	case '[': // CSI: ESC [
		return skipCSIBody(s, i+2)
	case ']', 'P', 'X', '^', '_': // OSC/DCS/SOS/PM/APC
		return skipStringTerminatedBody(s, i+2)
	default:
		// 2-byte ESC (optional intermediate bytes 0x20..0x2F + final 0x30..0x7E)
		j := i + 1
		for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
			j++
		}
		if j < len(s) && s[j] >= 0x30 && s[j] <= 0x7e {
			return j + 1
		}
		return i + 1
	}
}

func skipCSIBody(s string, i int) int {
	j := i
	for j < len(s) && s[j] >= 0x30 && s[j] <= 0x3f {
		j++
	}
	for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
		j++
	}
	if j < len(s) && s[j] >= 0x40 && s[j] <= 0x7e {
		return j + 1
	}
	return j
}

func skipStringTerminatedBody(s string, i int) int {
	for j := i; j < len(s); {
		if s[j] == 0x07 { // BEL
			return j + 1
		}
		if s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\' { // 7-bit ST (ESC \)
			return j + 2
		}
		r, sz := utf8.DecodeRuneInString(s[j:])
		if r == 0x009c { // 8-bit ST
			return j + sz
		}
		j += sz
	}
	return len(s)
}

func truncateColumns(s string, maxCols int) string {
	if maxCols <= 0 || s == "" {
		return ""
	}
	used := 0
	var b strings.Builder
	for _, r := range s {
		w := runeDisplayWidth(r)
		if used+w > maxCols {
			break
		}
		b.WriteRune(r)
		used += w
	}
	return b.String()
}

func runeDisplayWidth(r rune) int {
	if r == 0 || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) {
		return 0
	}
	if isWideRune(r) {
		return 2
	}
	return 1
}

func isWideRune(r rune) bool {
	if isWideCJKRange(r) {
		return true
	}
	return (r >= 0xFE10 && r <= 0xFE19) ||
		(r >= 0xFE30 && r <= 0xFE6F) ||
		(r >= 0xFF00 && r <= 0xFF60) ||
		(r >= 0xFFE0 && r <= 0xFFE6)
}

func isWideCJKRange(r rune) bool {
	return (r >= 0x1100 && r <= 0x115F) ||
		(r >= 0x2E80 && r <= 0xA4CF && r != 0x303F) ||
		(r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0x20000 && r <= 0x3FFFD)
}
