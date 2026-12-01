package tuiform

import (
	"errors"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// TestMaskedInputModal_PreAllocatedFixedCapAndFullBackingZeroing 白盒验证：
// Open 预分配 1024B 固定容量缓冲，连续键入不发生 append 扩容重分配，且 Close/toggleMode/submit/SetResult 全量零化底层数组。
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

	// submit 后原 backing 切片必须全量归零。
	outcome, payload := m.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	if outcome != ModalSubmitted || string(payload) != "SuperSecretPassphrase!12345" {
		t.Fatalf("submit 返回异常: outcome=%v len=%d", outcome, len(payload))
	}
	clear(payload)
	assertAllZero(t, backing, "submit")

	// SetResult(err) 后继续键入 -> toggleMode -> 全量归零。
	m.SetResult(errors.New("wrong pass"))
	for _, r := range "RetryPass" {
		m.HandleKey(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	assertAllZero(t, backing, "toggleMode")

	// Close 后全量归零。
	m.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	for _, r := range "BeforeClose" {
		m.HandleKey(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Close()
	assertAllZero(t, backing, "Close")
}

func assertAllZero(t *testing.T, buf []byte, stage string) {
	t.Helper()
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("%s 后偏移 %d 处残留非零字节 0x%02x", stage, i, b)
		}
	}
}
