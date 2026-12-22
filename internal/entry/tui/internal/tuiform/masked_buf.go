package tuiform

import (
	"strings"
	"unicode"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
)

const maxMaskedPassphraseBytes = 1024

// maskedByteBuf holds a fixed-capacity UTF-8 secret buffer that zeroes freed
// and discarded backing bytes immediately without ever converting to string.
type maskedByteBuf struct {
	buf        []byte
	cursorByte int
}

func (b *maskedByteBuf) open() {
	b.wipe()
	b.buf = make([]byte, 0, maxMaskedPassphraseBytes)
	b.cursorByte = 0
}

func (b *maskedByteBuf) close() {
	b.wipe()
	b.buf = nil
	b.cursorByte = 0
}

func (b *maskedByteBuf) wipe() {
	if cap(b.buf) > 0 {
		clear(b.buf[:cap(b.buf)])
	}
	b.buf = b.buf[:0]
	b.cursorByte = 0
}

func (b *maskedByteBuf) ensureBuf() {
	if cap(b.buf) < maxMaskedPassphraseBytes {
		b.wipe()
		b.buf = make([]byte, 0, maxMaskedPassphraseBytes)
	}
}

func (b *maskedByteBuf) clampCursor() int {
	if b.cursorByte < 0 {
		b.cursorByte = 0
	}
	if b.cursorByte > len(b.buf) {
		b.cursorByte = len(b.buf)
	}
	return b.cursorByte
}

func (b *maskedByteBuf) runeCount() int {
	if b == nil {
		return 0
	}
	return utf8.RuneCount(b.buf)
}

func (b *maskedByteBuf) byteLen() int {
	if b == nil {
		return 0
	}
	return len(b.buf)
}

func (b *maskedByteBuf) maskedDisplay() string {
	n := b.runeCount()
	if n <= 0 {
		return ""
	}
	return strings.Repeat("*", n)
}

func (b *maskedByteBuf) cursorCol() int {
	if b == nil {
		return 0
	}
	cur := min(max(b.cursorByte, 0), len(b.buf))
	return utf8.RuneCount(b.buf[:cur])
}

func (b *maskedByteBuf) viewport(maxCols int) (visible string, cursorCol int) {
	if b == nil {
		return "", 0
	}
	total := utf8.RuneCount(b.buf)
	cur := b.cursorCol()
	if maxCols <= 0 {
		return strings.Repeat("*", total), cur
	}
	offset := 0
	if cur >= maxCols {
		offset = cur - maxCols + 1
	}
	shown := max(min(total-offset, maxCols), 0)
	return strings.Repeat("*", shown), cur - offset
}

func (b *maskedByteBuf) take() []byte {
	payload := make([]byte, len(b.buf))
	copy(payload, b.buf)
	b.wipe()
	return payload
}

func (b *maskedByteBuf) handlePaste(s string) bool {
	if s == "" {
		return false
	}
	b.ensureBuf()
	inserted := false
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		if next, skipped := skipMaskedEscapeAt(s, i, r, size); skipped {
			i = next
			continue
		}
		if !isSafeMaskedRune(r) {
			i += size
			continue
		}
		if !b.insertRuneAtCursor(r) {
			break
		}
		inserted = true
		i += size
	}
	return inserted
}

func (b *maskedByteBuf) handleEditKey(msg tea.KeyPressMsg) bool {
	key := msg.String()
	if b.handleMoveKey(key) {
		return false
	}
	if mutated, handled := b.handleDeleteKey(key); handled {
		return mutated
	}
	return b.insertKeyBytes(msg)
}

func (b *maskedByteBuf) handleMoveKey(key string) bool {
	switch key {
	case "left", "ctrl+b":
		b.moveLeft()
	case "right", "ctrl+f":
		b.moveRight()
	case "home", "ctrl+a":
		b.cursorByte = 0
	case "end", "ctrl+e":
		b.cursorByte = len(b.buf)
	default:
		return false
	}
	return true
}

func (b *maskedByteBuf) handleDeleteKey(key string) (mutated, handled bool) {
	switch key {
	case "backspace", "ctrl+h":
		return b.deleteBackward(), true
	case "delete", "ctrl+d":
		return b.deleteForward(), true
	case "ctrl+u":
		return b.killToStart(), true
	case "ctrl+k":
		return b.killToEnd(), true
	default:
		return false, false
	}
}

func (b *maskedByteBuf) moveLeft() {
	cur := b.clampCursor()
	if cur <= 0 {
		return
	}
	_, sz := utf8.DecodeLastRune(b.buf[:cur])
	if sz <= 0 || sz > cur {
		sz = 1
	}
	b.cursorByte = cur - sz
}

func (b *maskedByteBuf) moveRight() {
	cur := b.clampCursor()
	if cur >= len(b.buf) {
		return
	}
	_, sz := utf8.DecodeRune(b.buf[cur:])
	if sz <= 0 || cur+sz > len(b.buf) {
		sz = 1
	}
	b.cursorByte = cur + sz
}

func (b *maskedByteBuf) deleteBackward() bool {
	cur := b.clampCursor()
	if cur <= 0 {
		return false
	}
	_, sz := utf8.DecodeLastRune(b.buf[:cur])
	if sz <= 0 || sz > cur {
		sz = 1
	}
	oldLen := len(b.buf)
	copy(b.buf[cur-sz:], b.buf[cur:])
	clear(b.buf[oldLen-sz : oldLen])
	b.buf = b.buf[:oldLen-sz]
	b.cursorByte = cur - sz
	return true
}

func (b *maskedByteBuf) deleteForward() bool {
	cur := b.clampCursor()
	if cur >= len(b.buf) {
		return false
	}
	_, sz := utf8.DecodeRune(b.buf[cur:])
	if sz <= 0 || cur+sz > len(b.buf) {
		sz = 1
	}
	oldLen := len(b.buf)
	copy(b.buf[cur:], b.buf[cur+sz:])
	clear(b.buf[oldLen-sz : oldLen])
	b.buf = b.buf[:oldLen-sz]
	return true
}

func (b *maskedByteBuf) killToStart() bool {
	cur := b.clampCursor()
	if cur <= 0 {
		return false
	}
	oldLen := len(b.buf)
	rem := oldLen - cur
	copy(b.buf[:rem], b.buf[cur:oldLen])
	clear(b.buf[rem:oldLen])
	b.buf = b.buf[:rem]
	b.cursorByte = 0
	return true
}

func (b *maskedByteBuf) killToEnd() bool {
	cur := b.clampCursor()
	if cur >= len(b.buf) {
		return false
	}
	clear(b.buf[cur:])
	b.buf = b.buf[:cur]
	return true
}

func (b *maskedByteBuf) insertKeyBytes(msg tea.KeyPressMsg) bool {
	b.ensureBuf()
	if msg.Code == tea.KeySpace && msg.Text == "" && msg.Mod == 0 {
		return b.insertRuneAtCursor(' ')
	}
	if len(msg.Text) == 0 {
		return false
	}
	inserted := false
	for _, r := range msg.Text {
		if !isSafeMaskedRune(r) {
			continue
		}
		if !b.insertRuneAtCursor(r) {
			break
		}
		inserted = true
	}
	return inserted
}

func (b *maskedByteBuf) insertRuneAtCursor(r rune) bool {
	var enc [utf8.UTFMax]byte
	n := utf8.EncodeRune(enc[:], r)
	if len(b.buf)+n > cap(b.buf) {
		clear(enc[:])
		return false
	}
	cur := b.clampCursor()
	oldLen := len(b.buf)
	b.buf = b.buf[:oldLen+n]
	copy(b.buf[cur+n:], b.buf[cur:oldLen])
	copy(b.buf[cur:cur+n], enc[:n])
	clear(enc[:])
	b.cursorByte = cur + n
	return true
}

func isSafeMaskedRune(r rune) bool {
	return !termkit.IsUnsafeDisplayRune(r) && !unicode.IsControl(r)
}

func skipMaskedEscapeAt(s string, i int, r rune, size int) (int, bool) {
	if r == 0x1b {
		return i + skipMasked7BitEscape(s[i:]), true
	}
	if r >= 0x80 && r <= 0x9f {
		return i + skipMasked8BitC1(s[i:], r, size), true
	}
	return i, false
}

func skipMasked7BitEscape(s string) int {
	if len(s) < 2 {
		return len(s)
	}
	switch s[1] {
	case '[':
		return skipMaskedCSIBody(s, 2)
	case ']':
		return skipMaskedSTBody(s, 2, true)
	case 'P', 'X', '^', '_':
		return skipMaskedSTBody(s, 2, false)
	default:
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

func skipMasked8BitC1(s string, r rune, size int) int {
	switch r {
	case 0x9b:
		return skipMaskedCSIBody(s, size)
	case 0x9d:
		return skipMaskedSTBody(s, size, true)
	case 0x90, 0x98, 0x9e, 0x9f:
		return skipMaskedSTBody(s, size, false)
	default:
		return size
	}
}

func skipMaskedCSIBody(s string, start int) int {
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

func skipMaskedSTBody(s string, start int, allowBEL bool) int {
	for i := start; i < len(s); {
		if allowBEL && s[i] == 0x07 {
			return i + 1
		}
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
			return i + 2
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		if r == 0x9c {
			return i + sz
		}
		i += sz
	}
	return len(s)
}
