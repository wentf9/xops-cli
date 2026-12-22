package tuiform

import (
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/internal/i18n"
)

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
	maskedByteBuf
	active     bool
	useKeyFile bool
	store      string
	submitting bool
	err        error
}

func (m *MaskedInputModal) Open(store string) {
	m.open()
	m.active = true
	m.useKeyFile = false
	m.store = strings.TrimSpace(store)
	m.submitting = false
	m.err = nil
}

func (m *MaskedInputModal) Close() {
	m.close()
	m.active = false
	m.submitting = false
	m.err = nil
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
	return m.runeCount()
}

func (m *MaskedInputModal) ByteLen() int {
	if m == nil {
		return 0
	}
	return m.byteLen()
}

func (m *MaskedInputModal) MaskedDisplay() string {
	if m == nil {
		return ""
	}
	return m.maskedDisplay()
}

func (m *MaskedInputModal) CursorCol() int {
	if m == nil || !m.active || m.useKeyFile {
		return 0
	}
	return m.cursorCol()
}

func (m *MaskedInputModal) Viewport(maxCols int) (visible string, cursorCol int) {
	if m == nil || !m.active || m.useKeyFile {
		return "", 0
	}
	return m.viewport(maxCols)
}

func (m *MaskedInputModal) SetResult(err error) {
	m.submitting = false
	if err == nil {
		m.Close()
		return
	}
	m.wipe()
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
		if !m.useKeyFile && !m.submitting && m.handleEditKey(msg) {
			m.err = nil
		}
		return ModalNone, nil
	}
}

func (m *MaskedInputModal) HandlePaste(s string) bool {
	if !m.active || m.useKeyFile || m.submitting {
		return false
	}
	if m.handlePaste(s) {
		m.err = nil
		return true
	}
	return false
}

func (m *MaskedInputModal) toggleMode() {
	if m.submitting {
		return
	}
	m.wipe()
	m.useKeyFile = !m.useKeyFile
	m.err = nil
}

func (m *MaskedInputModal) submit() (ModalOutcome, []byte) {
	if m.submitting {
		return ModalNone, nil
	}
	if m.useKeyFile {
		m.wipe()
		m.submitting = true
		m.err = nil
		return ModalSubmitKeyFile, nil
	}
	if len(m.buf) == 0 {
		m.err = i18n.E(i18n.KeyTUIErrVaultPassphraseEmpty)
		return ModalNone, nil
	}
	payload := m.take()
	m.submitting = true
	m.err = nil
	return ModalSubmitted, payload
}
