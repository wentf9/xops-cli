package termkit

import (
	"strings"
	"unicode"
)

func RuneWidth(r rune) int {
	if isZeroWidthRune(r) {
		return 0
	}
	if isWideRune(r) {
		return 2
	}
	return 1
}

func isZeroWidthRune(r rune) bool {
	if r <= 0x1f || (r >= 0x7f && r <= 0x9f) {
		return true
	}
	if r == 0x200d || r == 0x200c || r == 0xfeff {
		return true
	}
	if (r >= 0xfe00 && r <= 0xfe0f) || (r >= 0xe0100 && r <= 0xe01ef) {
		return true
	}
	if r >= 0x1160 && r <= 0x11ff {
		return true
	}
	return unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r)
}

func isWideRune(r rune) bool {
	if r < 0x1100 {
		return false
	}
	return isWideCJK(r) || isWideFullwidth(r) || isWideEmojiMisc(r)
}

func isWideCJK(r rune) bool {
	return (r >= 0x1100 && r <= 0x115f) ||
		(r >= 0x2e80 && r <= 0x303e) ||
		(r >= 0x3040 && r <= 0x4dbf) ||
		(r >= 0x4e00 && r <= 0xa4cf) ||
		(r >= 0xa960 && r <= 0xa97f) ||
		(r >= 0xac00 && r <= 0xd7a3) ||
		(r >= 0xf900 && r <= 0xfaff) ||
		(r >= 0x20000 && r <= 0x3fffd)
}

func isWideFullwidth(r rune) bool {
	return r == 0x2329 || r == 0x232a ||
		(r >= 0xfe10 && r <= 0xfe19) ||
		(r >= 0xfe30 && r <= 0xfe6f) ||
		(r >= 0xff01 && r <= 0xff60) ||
		(r >= 0xffe0 && r <= 0xffe6)
}

func isWideEmojiMisc(r rune) bool {
	if r >= 0x1f300 && r <= 0x1faff {
		return true
	}
	if isWideEmojiBlock2300to2B55(r) {
		return true
	}
	return isWideEmojiSMP(r)
}

func isWideEmojiBlock2300to2B55(r rune) bool {
	switch {
	case r == 0x231a || r == 0x231b || (r >= 0x23e9 && r <= 0x23ec) || r == 0x23f0 || r == 0x23f3:
		return true
	case r == 0x25fd || r == 0x25fe || r == 0x2614 || r == 0x2615 || (r >= 0x2648 && r <= 0x2653):
		return true
	case r == 0x267f || r == 0x2693 || r == 0x26a1 || r == 0x26aa || r == 0x26ab:
		return true
	case r == 0x26bd || r == 0x26be || r == 0x26c4 || r == 0x26c5 || r == 0x26ce || r == 0x26d4:
		return true
	case r == 0x26ea || r == 0x26f2 || r == 0x26f3 || r == 0x26f5 || r == 0x26fa || r == 0x26fd:
		return true
	case r == 0x2705 || r == 0x270a || r == 0x270b || r == 0x2728 || r == 0x274c || r == 0x274e:
		return true
	case (r >= 0x2753 && r <= 0x2755) || r == 0x2757 || (r >= 0x2795 && r <= 0x2797):
		return true
	case r == 0x27b0 || r == 0x27bf || r == 0x2b1b || r == 0x2b1c || r == 0x2b50 || r == 0x2b55:
		return true
	default:
		return false
	}
}

const (
	regionalIndicatorStart rune = 0x1f1e6
	regionalIndicatorEnd   rune = 0x1f1ff
	emojiSkinToneStart     rune = 0x1f3fb
	emojiSkinToneEnd       rune = 0x1f3ff
	runeZeroWidthJoiner    rune = 0x200d
)

// SafeLineCols reserves 1 trailing column (cols-1 when cols>1) to avoid premature wrap on non-xenl terminals and Windows ConPTY.
func SafeLineCols(cols int) int {
	if cols <= 1 {
		return 1
	}
	return cols - 1
}

func isWideEmojiSMP(r rune) bool {
	switch {
	case r == 0x1f004 || r == 0x1f0cf || r == 0x1f18e || (r >= 0x1f191 && r <= 0x1f19a):
		return true
	case r >= regionalIndicatorStart && r <= regionalIndicatorEnd:
		return true
	case r == 0x1f201 || r == 0x1f202 || r == 0x1f21a || r == 0x1f22f:
		return true
	case (r >= 0x1f232 && r <= 0x1f236) || (r >= 0x1f238 && r <= 0x1f23a) || r == 0x1f250 || r == 0x1f251:
		return true
	default:
		return false
	}
}

func isRegionalIndicator(r rune) bool {
	return r >= regionalIndicatorStart && r <= regionalIndicatorEnd
}

func isClusterExtend(r rune) bool {
	if r >= emojiSkinToneStart && r <= emojiSkinToneEnd {
		return true
	}
	return isZeroWidthRune(r)
}

func NextCluster(runes []rune, pos int) int {
	n := len(runes)
	if pos < 0 {
		pos = 0
	}
	if pos >= n {
		return n
	}
	i := pos + 1
	if isRegionalIndicator(runes[pos]) && i < n && isRegionalIndicator(runes[i]) {
		i++
	}
	for i < n {
		r := runes[i]
		if r == runeZeroWidthJoiner {
			i++
			if i < n {
				i++
			}
			continue
		}
		if isClusterExtend(r) {
			i++
			continue
		}
		break
	}
	return i
}

func PrevCluster(runes []rune, pos int) int {
	if pos <= 0 {
		return 0
	}
	if pos > len(runes) {
		pos = len(runes)
	}
	cur := 0
	for cur < pos {
		next := NextCluster(runes, cur)
		if next >= pos {
			return cur
		}
		cur = next
	}
	return 0
}

func AlignClusterStart(runes []rune, pos int) int {
	if pos <= 0 {
		return 0
	}
	if pos >= len(runes) {
		return len(runes)
	}
	cur := 0
	for cur < pos {
		next := NextCluster(runes, cur)
		if next > pos {
			return cur
		}
		cur = next
	}
	return cur
}

func AlignClusterAfterInsert(runes []rune, pos int) int {
	if pos <= 0 {
		return 0
	}
	if pos >= len(runes) {
		return len(runes)
	}
	if start := AlignClusterStart(runes, pos); start != pos {
		return NextCluster(runes, start)
	}
	return pos
}

func DisplayWidth(runes []rune) int {
	total := 0
	for pos := 0; pos < len(runes); {
		next := NextCluster(runes, pos)
		total += ClusterWidth(runes[pos:next])
		pos = next
	}
	return total
}

func ClusterWidth(cluster []rune) int {
	if len(cluster) == 0 {
		return 0
	}
	w := RuneWidth(cluster[0])
	if w == 1 && len(cluster) > 1 {
		for _, r := range cluster[1:] {
			if r == 0xfe0f {
				return 2
			}
		}
	}
	return w
}

func StringWidth(s string) int {
	if s == "" {
		return 0
	}
	return DisplayWidth([]rune(s))
}

func TruncateCols(s string, maxCols int) string {
	if maxCols <= 0 || s == "" {
		return ""
	}
	runes := []rune(s)
	used := 0
	end := 0
	for pos := 0; pos < len(runes); {
		next := NextCluster(runes, pos)
		w := ClusterWidth(runes[pos:next])
		if used+w > maxCols {
			break
		}
		used += w
		end = next
		pos = next
	}
	return string(runes[:end])
}

// PadRightCols 按终端列宽而非 rune 数补空格，规避 Go %-Ns 在双宽 CJK/Emoji 下的对齐错位与光标列偏移。
func PadRightCols(s string, targetCols int) string {
	w := StringWidth(s)
	if w >= targetCols {
		return s
	}
	return s + strings.Repeat(" ", targetCols-w)
}
