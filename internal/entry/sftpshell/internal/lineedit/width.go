package lineedit

import "unicode"

// RuneWidth 以纯 Go 零外部依赖方式计算单个 Unicode 码点的终端显示列宽（0、1 或 2）。
func RuneWidth(r rune) int {
	if isZeroWidthRune(r) {
		return 0
	}
	if isWideRune(r) {
		return 2
	}
	return 1
}

// isZeroWidthRune 判定控制符、组合附标、变体选择符、零宽连接符与韩文后缀音素等零列宽字符。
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

// isWideRune 覆盖东亚宽/全角（CJK、假名、谚文、全角标点）与常见双宽 Emoji 区间。
func isWideRune(r rune) bool {
	switch {
	case r < 0x1100:
		return false
	case r <= 0x115f: // Hangul Jamo init
		return true
	case r == 0x2329 || r == 0x232a:
		return true
	case r >= 0x2e80 && r <= 0x303e: // CJK Radicals / Kangxi / Symbols
		return true
	case r >= 0x3040 && r <= 0x33ff: // Hiragana / Katakana / Bopomofo / CJK Compat
		return true
	case r >= 0x3400 && r <= 0x4dbf: // CJK Ext A
		return true
	case r >= 0x4e00 && r <= 0xa4cf: // CJK Unified Ideographs / Yi
		return true
	case r >= 0xa960 && r <= 0xa97f: // Hangul Jamo Ext A
		return true
	case r >= 0xac00 && r <= 0xd7a3: // Hangul Syllables
		return true
	case r >= 0xf900 && r <= 0xfaff: // CJK Compat Ideographs
		return true
	case r >= 0xfe10 && r <= 0xfe19:
		return true
	case r >= 0xfe30 && r <= 0xfe6f: // CJK Compat Forms / Small Forms
		return true
	case r >= 0xff01 && r <= 0xff60: // Fullwidth ASCII variants
		return true
	case r >= 0xffe0 && r <= 0xffe6: // Fullwidth symbol variants
		return true
	case r >= 0x1f300 && r <= 0x1faff: // Emoji / Symbols & Pictographs
		return true
	case r >= 0x20000 && r <= 0x3fffd: // CJK Ext B..G+
		return true
	default:
		return false
	}
}

func isClusterExtend(r rune) bool {
	if r >= 0x1f3fb && r <= 0x1f3ff { // Emoji skin tone modifiers
		return true
	}
	return isZeroWidthRune(r)
}

// NextCluster 从 rune 索引 pos 前进一个完整字素簇（基字符 + 组合附标/变体选择符/肤色修饰符/ZWJ 序列）。
func NextCluster(runes []rune, pos int) int {
	n := len(runes)
	if pos >= n {
		return n
	}
	i := pos + 1
	for i < n {
		r := runes[i]
		if r == 0x200d { // ZWJ 连接下一字符归属同一字素簇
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

// PrevCluster 从 rune 索引 pos 回退一个完整字素簇的起始下标。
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

// DisplayWidth 计算 rune 切片按字素簇折叠后的终端总显示列宽（绝不返回负值）。
func DisplayWidth(runes []rune) int {
	total := 0
	for pos := 0; pos < len(runes); {
		next := NextCluster(runes, pos)
		total += clusterWidth(runes[pos:next])
		pos = next
	}
	return total
}

func clusterWidth(cluster []rune) int {
	if len(cluster) == 0 {
		return 0
	}
	w := RuneWidth(cluster[0])
	// 含有 Emoji 变体选择符 U+FE0F 时按双宽显示对齐主流终端行为。
	if w == 1 && len(cluster) > 1 {
		for _, r := range cluster[1:] {
			if r == 0xfe0f {
				return 2
			}
		}
	}
	return w
}

// StringWidth 计算字符串按字素簇折叠后的终端显示列宽。
func StringWidth(s string) int {
	if s == "" {
		return 0
	}
	return DisplayWidth([]rune(s))
}
