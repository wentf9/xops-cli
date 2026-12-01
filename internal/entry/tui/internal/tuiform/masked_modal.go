package tuiform

import (
	"strings"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const maxMaskedPassphraseBytes = 1024

// ModalOutcome 描述模态弹窗处理单次按键后的状态机跃迁结果。
type ModalOutcome uint8

const (
	// ModalNone 表示弹窗保持打开且无需派发外部副作用。
	ModalNone ModalOutcome = iota
	// ModalCanceled 表示用户按 Esc/n 取消并关闭弹窗。
	ModalCanceled
	// ModalSubmitted 表示用户按 Enter 提交了有效输入。
	ModalSubmitted
	// ModalSubmitKeyFile 表示 Vault 解锁弹窗请求使用密钥文件解锁。
	ModalSubmitKeyFile
	// ModalProbeRequested 表示节点表单内按下 Ctrl+T 请求异步执行 ProbeShell。
	ModalProbeRequested
	// ModalReloadDocker 表示日志源弹窗按下 r 请求重新拉取远端 Docker 容器列表。
	ModalReloadDocker
)

// MaskedInputModal 实现纯 []byte 凭据库口令掩码输入弹窗：
//   - 全程严禁将口令缓冲转换为 Go 不可变 string；
//   - 在提交、取消、ESC、切换密钥文件模式与 Close 全路径均无条件执行 clear(buf) 零化内存；
//   - 展示层仅按 UTF-8 rune 计数渲染星号 "*"，绝不泄漏任何口令字节。
type MaskedInputModal struct {
	active     bool
	buf        []byte
	useKeyFile bool
	store      string
	submitting bool
	err        error
}

// Open 重置并打开 Vault 解锁弹窗：预分配固定容量 1024B 切片，杜绝 append 扩容遗弃未零化旧堆前缀。
func (m *MaskedInputModal) Open(store string) {
	m.wipeBuf()
	m.buf = make([]byte, 0, maxMaskedPassphraseBytes)
	m.active = true
	m.useKeyFile = false
	m.store = strings.TrimSpace(store)
	m.submitting = false
	m.err = nil
}

// Close 立即全容量零化口令缓冲并关闭弹窗（幂等安全，可重复调用）。
func (m *MaskedInputModal) Close() {
	m.wipeBuf()
	m.buf = nil
	m.active = false
	m.submitting = false
	m.err = nil
}

func (m *MaskedInputModal) wipeBuf() {
	if cap(m.buf) > 0 {
		clear(m.buf[:cap(m.buf)])
	}
	m.buf = m.buf[:0]
}

// Active / UseKeyFile / Store / Submitting / Err 提供只读状态访问器（绝不暴露原始 []byte）。
func (m *MaskedInputModal) Active() bool     { return m != nil && m.active }
func (m *MaskedInputModal) UseKeyFile() bool { return m != nil && m.useKeyFile }
func (m *MaskedInputModal) Store() string    { return m.store }
func (m *MaskedInputModal) Submitting() bool { return m != nil && m.submitting }
func (m *MaskedInputModal) Err() error       { return m.err }

// RuneCount 直接统计 []byte 内的 UTF-8 rune 数，零 string 转换。
func (m *MaskedInputModal) RuneCount() int {
	if m == nil {
		return 0
	}
	return utf8.RuneCount(m.buf)
}

// ByteLen 返回当前内存缓冲字节长度（供零化测试断言，绝不返回字节内容）。
func (m *MaskedInputModal) ByteLen() int {
	if m == nil {
		return 0
	}
	return len(m.buf)
}

// MaskedDisplay 按 rune 计数返回星号掩码串，绝不读取或格式化口令明文。
func (m *MaskedInputModal) MaskedDisplay() string {
	n := m.RuneCount()
	if n <= 0 {
		return ""
	}
	return strings.Repeat("*", n)
}

// SetResult 在异步解锁结果返回时更新弹窗状态：成功则清零关闭，失败则保留弹窗并全容量零化缓冲。
func (m *MaskedInputModal) SetResult(err error) {
	m.submitting = false
	if err == nil {
		m.Close()
		return
	}
	m.wipeBuf()
	m.err = err
}

// HandleKey 处理单个按键并返回跃迁结果与提交出的独立 []byte 副本（提交后内部缓冲立刻清零）。
// 调用方须在消费完返回的 payload 后无条件执行 clear(payload)。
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
	case "backspace":
		m.popLastRune()
		return ModalNone, nil
	default:
		m.appendKeyBytes(msg)
		return ModalNone, nil
	}
}

func (m *MaskedInputModal) toggleMode() {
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

func (m *MaskedInputModal) popLastRune() {
	if m.useKeyFile || len(m.buf) == 0 {
		return
	}
	_, size := utf8.DecodeLastRune(m.buf)
	if size <= 0 || size > len(m.buf) {
		size = 1
	}
	clear(m.buf[len(m.buf)-size:])
	m.buf = m.buf[:len(m.buf)-size]
	m.err = nil
}

func (m *MaskedInputModal) appendKeyBytes(msg tea.KeyPressMsg) {
	if m.useKeyFile || m.submitting {
		return
	}
	if cap(m.buf) < maxMaskedPassphraseBytes {
		m.buf = make([]byte, 0, maxMaskedPassphraseBytes)
	}
	if msg.Code == tea.KeySpace && msg.Text == "" {
		if len(m.buf)+1 <= maxMaskedPassphraseBytes {
			m.buf = append(m.buf, ' ')
			m.err = nil
		}
		return
	}
	if len(msg.Text) == 0 {
		return
	}
	for _, r := range msg.Text {
		if r < 0x20 || r == 0x7f {
			continue
		}
		var enc [utf8.UTFMax]byte
		n := utf8.EncodeRune(enc[:], r)
		if len(m.buf)+n > maxMaskedPassphraseBytes {
			clear(enc[:])
			break
		}
		m.buf = append(m.buf, enc[:n]...)
		clear(enc[:])
		m.err = nil
	}
}
