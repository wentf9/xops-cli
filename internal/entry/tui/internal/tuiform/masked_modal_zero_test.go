package tuiform

import (
	"errors"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestMaskedInputModal_PreAllocatedFixedCapAndFullBackingZeroing(t *testing.T) {
	var m MaskedInputModal
	m.Open("offline")
	if cap(m.buf) != maxMaskedPassphraseBytes {
		t.Fatalf("Open 预分配容量期望 %d，实际=%d", maxMaskedPassphraseBytes, cap(m.buf))
	}
	backing := m.buf[:cap(m.buf)]

	for _, r := range "SuperSecretPassphrase!12345" {
		m.HandleKey(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	if len(m.buf) == 0 || &m.buf[0] != &backing[0] {
		t.Fatal("键入口令期间发生 append 扩容重分配，可能遗弃未零化旧堆前缀")
	}

	outcome, payload := m.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	if outcome != ModalSubmitted || string(payload) != "SuperSecretPassphrase!12345" {
		t.Fatalf("submit 返回异常: outcome=%v len=%d", outcome, len(payload))
	}
	clear(payload)
	assertAllZero(t, backing, "submit")

	m.SetResult(errors.New("wrong pass"))
	for _, r := range "RetryPass" {
		m.HandleKey(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	assertAllZero(t, backing, "toggleMode")

	m.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	for _, r := range "BeforeClose" {
		m.HandleKey(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Close()
	assertAllZero(t, backing, "Close")
}

func TestMaskedInputModal_CursorMidEditPasteAndImmediateTailZeroing(t *testing.T) {
	var m MaskedInputModal
	m.Open("offline")
	backing := m.buf[:cap(m.buf)]

	assertMaskedMidEditAndDeleteZeroing(t, &m, backing)
	assertMaskedPasteKillAndSubmitZeroing(t, &m, backing)
}

func assertMaskedMidEditAndDeleteZeroing(t *testing.T, m *MaskedInputModal, backing []byte) {
	t.Helper()
	for _, r := range "a中🔑b" {
		m.HandleKey(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	assertMaskedBackingInvariant(t, m, backing, "initial-type")
	assertMaskedCounts(t, m, "initial-type", 4, 4)

	m.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
	m.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
	assertMaskedCounts(t, m, "left-x2", 2, 4)
	m.HandleKey(tea.KeyPressMsg{Code: 'X', Text: "X"})
	assertMaskedCounts(t, m, "mid-insert", 3, 5)
	assertMaskedBackingInvariant(t, m, backing, "mid-insert")

	m.HandleKey(tea.KeyPressMsg{Code: tea.KeyDelete})
	assertMaskedCounts(t, m, "delete-forward", 3, 4)
	assertMaskedBackingInvariant(t, m, backing, "delete-forward")

	m.HandleKey(tea.KeyPressMsg{Code: tea.KeyBackspace})
	assertMaskedCounts(t, m, "backspace", 2, 3)
	assertMaskedBackingInvariant(t, m, backing, "backspace")

	m.HandleKey(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	assertMaskedCounts(t, m, "ctrl+u", 0, 1)
	assertMaskedBackingInvariant(t, m, backing, "ctrl+u")
}

func assertMaskedPasteKillAndSubmitZeroing(t *testing.T, m *MaskedInputModal, backing []byte) {
	t.Helper()
	if !m.HandlePaste("\x1b[31m12\r\n34\x1b[0m\t") {
		t.Fatal("HandlePaste 应返回 true")
	}
	assertMaskedCounts(t, m, "paste", 4, 5)
	m.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnd})
	m.HandleKey(tea.KeyPressMsg{Code: 'z', Text: "z"})
	m.HandleKey(tea.KeyPressMsg{Code: 'a', Mod: tea.ModCtrl})
	m.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	m.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	m.HandleKey(tea.KeyPressMsg{Code: 'k', Mod: tea.ModCtrl})
	assertMaskedBackingInvariant(t, m, backing, "ctrl+k")

	if !m.HandlePaste("34567890") {
		t.Fatal("二次 HandlePaste 应成功")
	}
	vis, col := m.Viewport(6)
	if vis != "*****" || col != 5 {
		t.Fatalf("Viewport(6) 期望 (*****, 5)，实际=(%q, %d)", vis, col)
	}

	outcome, payload := m.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	defer clear(payload)
	if outcome != ModalSubmitted || string(payload) != "1234567890" {
		t.Fatalf("提交结果失配: outcome=%v got=%q", outcome, string(payload))
	}
	assertAllZero(t, backing, "final-submit")
}

func assertMaskedCounts(t *testing.T, m *MaskedInputModal, stage string, wantCur, wantRunes int) {
	t.Helper()
	if m.CursorCol() != wantCur || m.RuneCount() != wantRunes {
		t.Fatalf("%s 光标/字符数异常: got=(cur=%d, runes=%d) want=(%d, %d)",
			stage, m.CursorCol(), m.RuneCount(), wantCur, wantRunes)
	}
}

func assertMaskedBackingInvariant(t *testing.T, m *MaskedInputModal, backing []byte, stage string) {
	t.Helper()
	if len(m.buf) > 0 && &m.buf[0] != &backing[0] {
		t.Fatalf("%s: 缓冲发生堆扩容重分配", stage)
	}
	assertAllZero(t, backing[len(m.buf):], stage+"-tail")
}

func assertAllZero(t *testing.T, buf []byte, stage string) {
	t.Helper()
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("%s 后偏移 %d 处残留非零字节 0x%02x", stage, i, b)
		}
	}
}

func TestMaskedInputModal_TabIgnoredWhileSubmitting(t *testing.T) {
	var m MaskedInputModal
	m.Open("offline")
	for _, r := range "secret" {
		m.HandleKey(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	outcome, payload := m.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	clear(payload)
	if outcome != ModalSubmitted || !m.Submitting() || m.UseKeyFile() {
		t.Fatalf("提交后状态异常: outcome=%v submitting=%v useKeyFile=%v", outcome, m.Submitting(), m.UseKeyFile())
	}
	tabOut, _ := m.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	if tabOut != ModalNone || m.UseKeyFile() || !m.Submitting() {
		t.Fatalf("提交期间按 Tab 应被忽略: outcome=%v useKeyFile=%v submitting=%v", tabOut, m.UseKeyFile(), m.Submitting())
	}

	m.SetResult(errors.New("retry"))
	m.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	if !m.UseKeyFile() {
		t.Fatal("非提交态 Tab 应切换至密钥文件模式")
	}
	kfOut, _ := m.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	if kfOut != ModalSubmitKeyFile || !m.Submitting() {
		t.Fatalf("密钥文件提交状态异常: outcome=%v submitting=%v", kfOut, m.Submitting())
	}
	m.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	if !m.UseKeyFile() || !m.Submitting() {
		t.Fatalf("密钥文件提交期间 Tab 被错误放行: useKeyFile=%v submitting=%v", m.UseKeyFile(), m.Submitting())
	}
}
