package sessrt

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

type escapeState uint8

const (
	escapeStateLineStart escapeState = iota // 行首（会话初始或 \r/\n 之后），可识别转义前缀
	escapeStateSawEscape                    // 已收到转义前缀字符，等待后续动作字节
	escapeStateNormal                       // 行中普通字节状态，遇 \r/\n 回到行首
)

const escapeSuspendCtrlZ byte = 0x1a

// EscapeFilterConfig 定义交互式 PTY 会话流式转义状态机 EscapeFilter 的配置（ADR-019 C1）。
type EscapeFilterConfig struct {
	Downstream     io.WriteCloser
	LocalNotice    io.Writer
	OnNotice       func(string) // 可选：直接向本地终端句柄同步输出转义通知的回调（避免经无缓冲管道竞态）
	EscapeSpec     option.EscapeCharSpec
	HostLabel      string
	HelpText       string // 可选：CLI 边界经 internal/i18n 预渲染的本地化 ~? 帮助文本；为空时使用规范英文兜底
	OnDisconnect   func()
	OnSuspend      func() error
	OnListChannels func() string
}

// EscapeFilter 是面向交互式 PTY 本地输入流的流式 OpenSSH 转义状态机（LineStart -> SawEscape -> Normal），
// 完整支持 ~~ / ~. / ~^Z / ~# / ~? 五组经典序列以及跨缓冲区切分输入（ADR-019 C1）。
type EscapeFilter struct {
	mu             sync.Mutex
	downstream     io.WriteCloser
	localNotice    io.Writer
	onNotice       func(string)
	escByte        byte
	escLabel       string
	hostLabel      string
	helpText       string
	onDisconnect   func()
	onSuspend      func() error
	onListChannels func() string
	state          escapeState
	disconnected   bool
}

// NewEscapeFilter 构造流式转义过滤器；若未启用转义或 Downstream 为 nil 则按默认 '~' 兜底并保持安全行为。
func NewEscapeFilter(cfg EscapeFilterConfig) *EscapeFilter {
	escByte, ok := cfg.EscapeSpec.Byte()
	escLabel := cfg.EscapeSpec.String()
	if !ok {
		escByte = '~'
		escLabel = "~"
	}
	return &EscapeFilter{
		downstream:     cfg.Downstream,
		localNotice:    cfg.LocalNotice,
		onNotice:       cfg.OnNotice,
		escByte:        escByte,
		escLabel:       escLabel,
		hostLabel:      cfg.HostLabel,
		helpText:       cfg.HelpText,
		onDisconnect:   cfg.OnDisconnect,
		onSuspend:      cfg.OnSuspend,
		onListChannels: cfg.OnListChannels,
		state:          escapeStateLineStart,
	}
}

// WithEscapeFilter 在同步作用域内挂载流式转义过滤器并执行 run，退出前清空回调引用，
// 允许调用方在同步作用域内安全传入引用借用句柄（如 TerminalHandle / *pool.Lease）的回调且不触发 linearlease 逃逸。
//
//xops:syncclosure
func WithEscapeFilter(
	downstream io.WriteCloser,
	onNotice func(string),
	spec option.EscapeCharSpec,
	hostLabel, helpText string,
	onDisconnect func(),
	onSuspend func() error,
	onListChannels func() string,
	run func(filtered io.WriteCloser) error,
) error {
	f := NewEscapeFilter(EscapeFilterConfig{
		Downstream:     downstream,
		OnNotice:       onNotice,
		EscapeSpec:     spec,
		HostLabel:      hostLabel,
		HelpText:       helpText,
		OnDisconnect:   onDisconnect,
		OnSuspend:      onSuspend,
		OnListChannels: onListChannels,
	})
	defer func() {
		f.mu.Lock()
		f.onNotice, f.onDisconnect, f.onSuspend, f.onListChannels = nil, nil, nil, nil
		f.mu.Unlock()
	}()
	return run(f)
}

// Write 按流式三态状态机逐字节处理输入并在触发转义动作前保证前置普通字节按序刷出；
// 遇 ~. 时写出本地断开提示、触发 OnDisconnect 并返回 ErrEscapeDisconnected 终止后续写入。
func (f *EscapeFilter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	f.mu.Lock()
	if f.disconnected {
		f.mu.Unlock()
		return 0, sessplan.ErrEscapeDisconnected
	}
	f.mu.Unlock()

	pending := make([]byte, 0, len(p))
	for _, b := range p {
		var action escapeAction
		pending, action = f.stepByte(b, pending)
		if action == escapeActionNone {
			continue
		}
		if err := f.flushPending(&pending); err != nil {
			return 0, err
		}
		if err := f.runAction(action); err != nil {
			return len(p), err
		}
	}
	if err := f.flushPending(&pending); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close 若在关闭瞬间尚有悬挂的单个转义前缀字节且未触发 ~. 断开，则尽力刷出后再关闭下游写入端。
func (f *EscapeFilter) Close() error {
	f.mu.Lock()
	flushEsc := !f.disconnected && f.state == escapeStateSawEscape
	esc := f.escByte
	f.state = escapeStateNormal
	ds := f.downstream
	f.mu.Unlock()
	if flushEsc && ds != nil {
		_, _ = ds.Write([]byte{esc})
	}
	if ds != nil {
		return ds.Close()
	}
	return nil
}

type escapeAction uint8

const (
	escapeActionNone escapeAction = iota
	escapeActionDisconnect
	escapeActionSuspend
	escapeActionListChannels
	escapeActionHelp
)

func (f *EscapeFilter) stepByte(b byte, pending []byte) ([]byte, escapeAction) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch f.state {
	case escapeStateLineStart:
		if b == f.escByte {
			f.state = escapeStateSawEscape
			return pending, escapeActionNone
		}
		pending = append(pending, b)
		if b != '\r' && b != '\n' {
			f.state = escapeStateNormal
		}
		return pending, escapeActionNone
	case escapeStateSawEscape:
		return f.stepSawEscapeLocked(b, pending)
	default:
		pending = append(pending, b)
		if b == '\r' || b == '\n' {
			f.state = escapeStateLineStart
		}
		return pending, escapeActionNone
	}
}

func (f *EscapeFilter) stepSawEscapeLocked(b byte, pending []byte) ([]byte, escapeAction) {
	switch b {
	case f.escByte:
		f.state = escapeStateNormal
		return append(pending, f.escByte), escapeActionNone
	case '.':
		f.state = escapeStateLineStart
		f.disconnected = true
		return pending, escapeActionDisconnect
	case escapeSuspendCtrlZ:
		f.state = escapeStateLineStart
		return pending, escapeActionSuspend
	case '#':
		f.state = escapeStateLineStart
		return pending, escapeActionListChannels
	case '?':
		f.state = escapeStateLineStart
		return pending, escapeActionHelp
	default:
		pending = append(pending, f.escByte, b)
		if b == '\r' || b == '\n' {
			f.state = escapeStateLineStart
		} else {
			f.state = escapeStateNormal
		}
		return pending, escapeActionNone
	}
}

func (f *EscapeFilter) flushPending(pending *[]byte) error {
	if len(*pending) == 0 {
		return nil
	}
	ds := f.downstream
	buf := *pending
	*pending = buf[:0]
	if ds == nil {
		return nil
	}
	_, err := ds.Write(buf)
	return err
}

func (f *EscapeFilter) runAction(act escapeAction) error {
	switch act {
	case escapeActionDisconnect:
		f.writeNotice(FormatDisconnectNotice(f.escLabel, f.hostLabel))
		if f.onDisconnect != nil {
			f.onDisconnect()
		}
		return sessplan.ErrEscapeDisconnected
	case escapeActionSuspend:
		f.runSuspend()
		return nil
	case escapeActionListChannels:
		if f.onListChannels != nil {
			f.writeNotice(f.onListChannels())
		} else {
			f.writeNotice(FormatActiveChannelSnapshot(f.escLabel, sessplan.ZeroVal[ports.ActiveChannelSnapshot](), ports.ErrUnsupported))
		}
		return nil
	case escapeActionHelp:
		f.writeNotice(FormatEscapeHelp(f.escLabel, f.helpText))
		return nil
	default:
		return nil
	}
}

func (f *EscapeFilter) runSuspend() {
	if f.onSuspend == nil {
		f.writeNotice(FormatSuspendUnsupportedNotice(f.escLabel))
		return
	}
	if err := f.onSuspend(); err != nil {
		if errors.Is(err, ports.ErrUnsupported) {
			f.writeNotice(FormatSuspendUnsupportedNotice(f.escLabel))
		} else {
			f.writeNotice(FormatSuspendFailedNotice(f.escLabel, err))
		}
	}
}

func (f *EscapeFilter) writeNotice(text string) {
	if text == "" {
		return
	}
	if f.onNotice != nil {
		f.onNotice(text)
		return
	}
	if f.localNotice != nil {
		_, _ = io.WriteString(f.localNotice, text)
	}
}

// FormatDisconnectNotice 格式化 ~. 本地断连提示（使用 \r\n 适配原始终端）。
func FormatDisconnectNotice(escLabel, hostLabel string) string {
	if strings.TrimSpace(hostLabel) == "" {
		return fmt.Sprintf("\r\n%s.\r\nConnection closed.\r\n", escLabel)
	}
	return fmt.Sprintf("\r\n%s.\r\nConnection to %s closed.\r\n", escLabel, hostLabel)
}

// FormatSuspendDeniedNotice 格式化孤儿进程组安全检查（INV-E1）拒绝 ~^Z 挂起的本地提示。
func FormatSuspendDeniedNotice(escLabel string) string {
	return fmt.Sprintf("\r\n%s^Z suspend denied: process group cannot be safely suspended\r\n", escLabel)
}

// FormatSuspendUnsupportedNotice 格式化当前终端或平台不支持 ~^Z 挂起的本地提示。
func FormatSuspendUnsupportedNotice(escLabel string) string {
	return fmt.Sprintf("\r\n%s^Z suspend is not supported on this terminal\r\n", escLabel)
}

// FormatSuspendFailedNotice 格式化 ~^Z 挂起失败的本地提示（保持连接不断开）。
func FormatSuspendFailedNotice(escLabel string, err error) string {
	return fmt.Sprintf("\r\n%s^Z suspend failed: %v\r\n", escLabel, err)
}

// FormatEscapeHelp 格式化 ~? 转义帮助文本：优先输出 CLI 预渲染的本地化帮助，否则回退规范英文帮助。
func FormatEscapeHelp(escLabel, preRendered string) string {
	if strings.TrimSpace(preRendered) != "" {
		norm := strings.ReplaceAll(strings.ReplaceAll(preRendered, "\r\n", "\n"), "\n", "\r\n")
		if !strings.HasPrefix(norm, "\r\n") {
			norm = "\r\n" + norm
		}
		if !strings.HasSuffix(norm, "\r\n") {
			norm += "\r\n"
		}
		return norm
	}
	return fmt.Sprintf(
		"\r\n%s?\r\nSupported escape sequences:\r\n %s.   - terminate connection\r\n %s^Z  - suspend ssh\r\n %s#   - list forwarded connections\r\n %s?   - this message\r\n %s%s   - send the escape character by typing it twice\r\n(Note that escapes are only recognized immediately after newline.)\r\n",
		escLabel, escLabel, escLabel, escLabel, escLabel, escLabel, escLabel,
	)
}

// FormatActiveChannelSnapshot 格式化 ~# 活跃会话与转发快照列表（使用 \r\n 适配原始终端）。
func FormatActiveChannelSnapshot(escLabel string, snap ports.ActiveChannelSnapshot, err error) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\r\n%s#\r\nThe following connections are open:\r\n", escLabel)
	if err != nil {
		if errors.Is(err, ports.ErrUnsupported) {
			b.WriteString("  (channel listing unsupported by transport)\r\n")
		} else {
			fmt.Fprintf(&b, "  (channel query failed: %v)\r\n", err)
		}
		return b.String()
	}
	fmt.Fprintf(&b, "  active sessions: %d\r\n", snap.ActiveSessions())
	for i, fwd := range snap.Forwards() {
		if fwd.TargetAddr() != "" {
			fmt.Fprintf(&b, "  #%d %s %s -> %s (bound: %s, conns: %d)\r\n", i, fwd.Direction(), fwd.BindAddr(), fwd.TargetAddr(), fwd.BoundAddr(), fwd.ActiveConns())
		} else {
			fmt.Fprintf(&b, "  #%d %s %s (bound: %s, conns: %d)\r\n", i, fwd.Direction(), fwd.BindAddr(), fwd.BoundAddr(), fwd.ActiveConns())
		}
	}
	return b.String()
}
