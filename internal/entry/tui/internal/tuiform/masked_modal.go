package tuiform

import (
	"strings"
	"unicode"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const maxMaskedPassphraseBytes = 1024

type ModalOutcome uint8

const (
	ModalNone ModalOutcome = iota
	ModalCanceled
	ModalSubmitted
	ModalSubmitKeyFile
	ModalProbeRequested
	ModalReloadDocker
)

type MaskedInputModal struct {
	active     bool
	buf        []byte
	cursorByte int
	useKeyFile bool
	store      string
	submitting bool
	err        error
}

func (m *MaskedInputModal) Open(store string) {
	m.wipeBuf()
	m.buf = make([]byte, 0, maxMaskedPassphraseBytes)
	m.cursorByte = 0
	m.active = true
	m.useKeyFile = false
	m.store = strings.TrimSpace(store)
	m.submitting = false
	m.err = nil
}

func (m *MaskedInputModal) Close() {
	m.wipeBuf()
	m.buf = nil
	m.cursorByte = 0
	m.active = false
	m.submitting = false
	m.err = nil
}

func (m *MaskedInputModal) wipeBuf() {
	if cap(m.buf) > 0 {
		clear(m.buf[:cap(m.buf)])
	}
	m.buf = m.buf[:0]
	m.cursorByte = 0
}

func (m *MaskedInputModal) clampCursor() int {
	if m.cursorByte < 0 {
		m.cursorByte = 0
	}
	if m.cursorByte > len(m.buf) {
		m.cursorByte = len(m.buf)
	}
	return m.cursorByte
}

func (m *MaskedInputModal) ensureBuf() {
	if cap(m.buf) < maxMaskedPassphraseBytes {
		m.wipeBuf()
		m.buf = make([]byte, 0, maxMaskedPassphraseBytes)
	}
}

func (m *MaskedInputModal) Active() bool     { return m != nil && m.active }
func (m *MaskedInputModal) UseKeyFile() bool { return m != nil && m.useKeyFile }
func (m *MaskedInputModal) Store() string    { return m.store }
func (m *MaskedInputModal) Submitting() bool { return m != nil && m.submitting }
func (m *MaskedInputModal) Err() error       { return m.err }

func (m *MaskedInputModal) RuneCount() int {
	if m == nil {
		return 0
	}
	return utf8.RuneCount(m.buf)
}

func (m *MaskedInputModal) ByteLen() int {
	if m == nil {
		return 0
	}
	return len(m.buf)
}

func (m *MaskedInputModal) MaskedDisplay() string {
	n := m.RuneCount()
	if n <= 0 {
		return ""
	}
	return strings.Repeat("*", n)
}

func (m *MaskedInputModal) CursorCol() int {
	if m == nil || !m.active || m.useKeyFile {
		return 0
	}
	cur := min(max(m.cursorByte, 0), len(m.buf))
	return utf8.RuneCount(m.buf[:cur])
}

func (m *MaskedInputModal) Viewport(maxCols int) (visible string, cursorCol int) {
	if m == nil || !m.active || m.useKeyFile {
		return "", 0
	}
	total := utf8.RuneCount(m.buf)
	cur := m.CursorCol()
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

func (m *MaskedInputModal) SetResult(err error) {
	m.submitting = false
	if err == nil {
		m.Close()
		return
	}
	m.wipeBuf()
	m.err = err
}

func (m *MaskedInputModal) HandleKey(msg tea.KeyPressMsg) (ModalOutcome, []byte) {
	if !m.active {
		return ModalNone, nil
	}
	switch msg.String() {
	case "esc":
		m.Close()
		return ModalCanceled, nil
	case "tab":
		m.toggleMode()
		return ModalNone, nil
	case "enter":
		return m.submit()
	default:
		m.handleEditKey(msg)
		return ModalNone, nil
	}
}

func (m *MaskedInputModal) HandlePaste(s string) bool {
	if !m.active || m.useKeyFile || m.submitting || s == "" {
		return false
	}
	m.ensureBuf()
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
		if !m.insertRuneAtCursor(r) {
			break
		}
		inserted = true
		i += size
	}
	if inserted {
		m.err = nil
	}
	return inserted
}

func (m *MaskedInputModal) handleEditKey(msg tea.KeyPressMsg) {
	if m.useKeyFile || m.submitting {
		return
	}
	key := msg.String()
	if m.handleMoveKey(key) || m.handleDeleteKey(key) {
		return
	}
	m.insertKeyBytes(msg)
}

func (m *MaskedInputModal) handleMoveKey(key string) bool {
	switch key {
	case "left", "ctrl+b":
		m.moveLeft()
	case "right", "ctrl+f":
		m.moveRight()
	case "home", "ctrl+a":
		m.cursorByte = 0
	case "end", "ctrl+e":
		m.cursorByte = len(m.buf)
	default:
		return false
	}
	return true
}

func (m *MaskedInputModal) handleDeleteKey(key string) bool {
	switch key {
	case "backspace", "ctrl+h":
		m.deleteBackward()
	case "delete", "ctrl+d":
		m.deleteForward()
	case "ctrl+u":
		m.killToStart()
	case "ctrl+k":
		m.killToEnd()
	default:
		return false
	}
	return true
}

func (m *MaskedInputModal) moveLeft() {
	cur := m.clampCursor()
	if cur <= 0 {
		return
	}
	_, sz := utf8.DecodeLastRune(m.buf[:cur])
	if sz <= 0 || sz > cur {
		sz = 1
	}
	m.cursorByte = cur - sz
}

func (m *MaskedInputModal) moveRight() {
	cur := m.clampCursor()
	if cur >= len(m.buf) {
		return
	}
	_, sz := utf8.DecodeRune(m.buf[cur:])
	if sz <= 0 || cur+sz > len(m.buf) {
		sz = 1
	}
	m.cursorByte = cur + sz
}

func (m *MaskedInputModal) toggleMode() {
	if m.submitting {
		return
	}
	m.wipeBuf()
	m.useKeyFile = !m.useKeyFile
	m.err = nil
}

func (m *MaskedInputModal) submit() (ModalOutcome, []byte) {
	if m.submitting {
		return ModalNone, nil
	}
	if m.useKeyFile {
		m.wipeBuf()
		m.submitting = true
		m.err = nil
		return ModalSubmitKeyFile, nil
	}
	if len(m.buf) == 0 {
		m.err = i18n.E(i18n.KeyTUIErrVaultPassphraseEmpty)
		return ModalNone, nil
	}
	payload := make([]byte, len(m.buf))
	copy(payload, m.buf)
	m.wipeBuf()
	m.submitting = true
	m.err = nil
	return ModalSubmitted, payload
}

func (m *MaskedInputModal) deleteBackward() {
	cur := m.clampCursor()
	if cur <= 0 {
		return
	}
	_, sz := utf8.DecodeLastRune(m.buf[:cur])
	if sz <= 0 || sz > cur {
		sz = 1
	}
	oldLen := len(m.buf)
	copy(m.buf[cur-sz:], m.buf[cur:])
	clear(m.buf[oldLen-sz : oldLen])
	m.buf = m.buf[:oldLen-sz]
	m.cursorByte = cur - sz
	m.err = nil
}

func (m *MaskedInputModal) deleteForward() {
	cur := m.clampCursor()
	if cur >= len(m.buf) {
		return
	}
	_, sz := utf8.DecodeRune(m.buf[cur:])
	if sz <= 0 || cur+sz > len(m.buf) {
		sz = 1
	}
	oldLen := len(m.buf)
	copy(m.buf[cur:], m.buf[cur+sz:])
	clear(m.buf[oldLen-sz : oldLen])
	m.buf = m.buf[:oldLen-sz]
	m.err = nil
}

func (m *MaskedInputModal) killToStart() {
	cur := m.clampCursor()
	if cur <= 0 {
		return
	}
	oldLen := len(m.buf)
	rem := oldLen - cur
	copy(m.buf[:rem], m.buf[cur:oldLen])
	clear(m.buf[rem:oldLen])
	m.buf = m.buf[:rem]
	m.cursorByte = 0
	m.err = nil
}

func (m *MaskedInputModal) killToEnd() {
	cur := m.clampCursor()
	if cur >= len(m.buf) {
		return
	}
	clear(m.buf[cur:])
	m.buf = m.buf[:cur]
	m.err = nil
}

func (m *MaskedInputModal) insertKeyBytes(msg tea.KeyPressMsg) {
	m.ensureBuf()
	if msg.Code == tea.KeySpace && msg.Text == "" && msg.Mod == 0 {
		if m.insertRuneAtCursor(' ') {
			m.err = nil
		}
		return
	}
	if len(msg.Text) == 0 {
		return
	}
	for _, r := range msg.Text {
		if !isSafeMaskedRune(r) {
			continue
		}
		if !m.insertRuneAtCursor(r) {
			break
		}
		m.err = nil
	}
}

func (m *MaskedInputModal) insertRuneAtCursor(r rune) bool {
	var enc [utf8.UTFMax]byte
	n := utf8.EncodeRune(enc[:], r)
	if len(m.buf)+n > cap(m.buf) {
		clear(enc[:])
		return false
	}
	cur := m.clampCursor()
	oldLen := len(m.buf)
	m.buf = m.buf[:oldLen+n]
	copy(m.buf[cur+n:], m.buf[cur:oldLen])
	copy(m.buf[cur:cur+n], enc[:n])
	clear(enc[:])
	m.cursorByte = cur + n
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
