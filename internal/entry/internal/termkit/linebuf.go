package termkit

import (
	"slices"
	"strings"
	"unicode"
)

type LineBuf struct {
	buf        []rune
	cursor     int
	viewOffset int
	maxRunes   int
}

func NewLineBuf(maxRunes int) LineBuf {
	return LineBuf{maxRunes: maxRunes}
}

func (l *LineBuf) SetText(s string) {
	rs := []rune(s)
	if l.maxRunes > 0 && len(rs) > l.maxRunes {
		rs = truncateRunesClusterSafe(rs, l.maxRunes)
	}
	l.buf = slices.Clone(rs)
	l.cursor = len(l.buf)
	l.viewOffset = 0
}

func (l *LineBuf) Text() string {
	return string(l.buf)
}

func (l *LineBuf) Runes() []rune {
	return slices.Clone(l.buf)
}

func (l *LineBuf) Cursor() int {
	return l.clampCursor(l.cursor)
}

func (l *LineBuf) SetCursor(pos int) {
	l.cursor = AlignClusterStart(l.buf, l.clampCursor(pos))
}

func (l *LineBuf) Clear() {
	l.buf = nil
	l.cursor = 0
	l.viewOffset = 0
}

func (l *LineBuf) InsertText(s string) bool {
	if s == "" {
		return false
	}
	var clean []rune
	for _, r := range s {
		if isEditableRune(r) {
			clean = append(clean, r)
		}
	}
	return l.InsertRunes(clean)
}

func (l *LineBuf) InsertPaste(raw string) bool {
	if raw == "" {
		return false
	}
	sanitized := SanitizeDisplay(strings.ReplaceAll(raw, "\t", " "))
	return l.InsertText(sanitized)
}

func (l *LineBuf) InsertRunes(rs []rune) bool {
	if len(rs) == 0 {
		return false
	}
	if l.maxRunes > 0 {
		rem := l.maxRunes - len(l.buf)
		if rem <= 0 {
			return false
		}
		if len(rs) > rem {
			rs = truncateRunesClusterSafe(rs, rem)
			if len(rs) == 0 {
				return false
			}
		}
	}
	cur := AlignClusterStart(l.buf, l.clampCursor(l.cursor))
	next := make([]rune, 0, len(l.buf)+len(rs))
	next = append(next, l.buf[:cur]...)
	next = append(next, rs...)
	next = append(next, l.buf[cur:]...)
	l.buf = next
	l.cursor = AlignClusterAfterInsert(l.buf, cur+len(rs))
	return true
}

func (l *LineBuf) MoveLeft() bool {
	cur := l.clampCursor(l.cursor)
	if cur == 0 {
		return false
	}
	l.cursor = PrevCluster(l.buf, cur)
	return true
}

func (l *LineBuf) MoveRight() bool {
	cur := l.clampCursor(l.cursor)
	if cur >= len(l.buf) {
		return false
	}
	l.cursor = NextCluster(l.buf, cur)
	return true
}

func (l *LineBuf) MoveHome() bool {
	if l.cursor == 0 {
		return false
	}
	l.cursor = 0
	return true
}

func (l *LineBuf) MoveEnd() bool {
	if l.cursor == len(l.buf) {
		return false
	}
	l.cursor = len(l.buf)
	return true
}

func (l *LineBuf) MoveWordLeft() bool {
	cur := l.clampCursor(l.cursor)
	if cur == 0 {
		return false
	}
	pos := prevWordBoundary(l.buf, cur)
	l.cursor = pos
	return pos != cur
}

func (l *LineBuf) MoveWordRight() bool {
	cur := l.clampCursor(l.cursor)
	if cur >= len(l.buf) {
		return false
	}
	pos := nextWordBoundary(l.buf, cur)
	l.cursor = pos
	return pos != cur
}

func (l *LineBuf) Backspace() bool {
	cur := l.clampCursor(l.cursor)
	if cur == 0 {
		return false
	}
	prev := PrevCluster(l.buf, cur)
	l.buf = slices.Delete(l.buf, prev, cur)
	l.cursor = prev
	return true
}

func (l *LineBuf) Delete() bool {
	cur := l.clampCursor(l.cursor)
	if cur >= len(l.buf) {
		return false
	}
	next := NextCluster(l.buf, cur)
	l.buf = slices.Delete(l.buf, cur, next)
	return true
}

func (l *LineBuf) KillToStart() bool {
	cur := l.clampCursor(l.cursor)
	if cur == 0 {
		return false
	}
	l.buf = slices.Delete(l.buf, 0, cur)
	l.cursor = 0
	return true
}

func (l *LineBuf) KillToEnd() bool {
	cur := l.clampCursor(l.cursor)
	if cur >= len(l.buf) {
		return false
	}
	l.buf = l.buf[:cur]
	return true
}

func (l *LineBuf) KillWordBack() bool {
	cur := l.clampCursor(l.cursor)
	if cur == 0 {
		return false
	}
	pos := prevWordBoundary(l.buf, cur)
	l.buf = slices.Delete(l.buf, pos, cur)
	l.cursor = pos
	return true
}

func (l *LineBuf) VisibleWindow(availCols int) (visible string, cursorCol int) {
	cur := AlignClusterStart(l.buf, l.clampCursor(l.cursor))
	if availCols <= 0 {
		return string(l.buf), DisplayWidth(l.buf[:cur])
	}
	offset := scrollViewOffset(l.buf, cur, l.clampCursor(l.viewOffset), availCols)
	end := offset
	used := 0
	for end < len(l.buf) {
		next := NextCluster(l.buf, end)
		w := ClusterWidth(l.buf[end:next])
		if used+w > availCols {
			break
		}
		used += w
		end = next
	}
	l.viewOffset = offset
	return string(l.buf[offset:end]), DisplayWidth(l.buf[offset:cur])
}

func scrollViewOffset(buf []rune, cur, offset, availCols int) int {
	cur = AlignClusterStart(buf, cur)
	offset = AlignClusterStart(buf, offset)
	if cur < offset {
		offset = cur
	}
	curW := 1
	if cur < len(buf) {
		curW = max(ClusterWidth(buf[cur:NextCluster(buf, cur)]), 1)
	}
	if curW <= availCols {
		for offset < cur && DisplayWidth(buf[offset:cur])+curW > availCols {
			offset = NextCluster(buf, offset)
		}
		return offset
	}
	for offset < cur && DisplayWidth(buf[offset:cur]) >= availCols {
		offset = NextCluster(buf, offset)
	}
	return offset
}

func truncateRunesClusterSafe(rs []rune, limit int) []rune {
	if limit <= 0 {
		return nil
	}
	if len(rs) <= limit {
		return rs
	}
	end := 0
	for end < len(rs) {
		next := NextCluster(rs, end)
		if next > limit {
			break
		}
		end = next
	}
	return rs[:end]
}

func prevWordBoundary(buf []rune, pos int) int {
	for pos > 0 {
		prev := PrevCluster(buf, pos)
		if !isWordSep(buf[prev]) {
			break
		}
		pos = prev
	}
	for pos > 0 {
		prev := PrevCluster(buf, pos)
		if isWordSep(buf[prev]) {
			break
		}
		pos = prev
	}
	return pos
}

func nextWordBoundary(buf []rune, pos int) int {
	n := len(buf)
	for pos < n && isWordSep(buf[pos]) {
		pos = NextCluster(buf, pos)
	}
	for pos < n && !isWordSep(buf[pos]) {
		pos = NextCluster(buf, pos)
	}
	return pos
}

func (l *LineBuf) clampCursor(pos int) int {
	if pos < 0 {
		return 0
	}
	if pos > len(l.buf) {
		return len(l.buf)
	}
	return pos
}

func isEditableRune(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return false
	}
	if r == '\u2028' || r == '\u2029' {
		return false
	}
	return !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r)
}

func isWordSep(r rune) bool {
	return unicode.IsSpace(r) || r == '/' || r == ':' || r == ',' || r == '@'
}
