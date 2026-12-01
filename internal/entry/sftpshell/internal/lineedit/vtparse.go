package lineedit

import "unicode/utf8"

// EventKind 标识 VT/ANSI 流式输入解析器产出的按键或括号粘贴边界事件。
type EventKind uint8

const (
	EventInvalid EventKind = iota
	EventRune
	EventEnter
	EventBackspace
	EventDelete
	EventTab
	EventLeft
	EventRight
	EventUp
	EventDown
	EventHome
	EventEnd
	EventWordLeft
	EventWordRight
	EventCtrlA
	EventCtrlB
	EventCtrlC
	EventCtrlD
	EventCtrlE
	EventCtrlF
	EventCtrlG
	EventCtrlK
	EventCtrlL
	EventCtrlN
	EventCtrlP
	EventCtrlR
	EventCtrlU
	EventCtrlW
	EventAltD
	EventAltBackspace
	EventEscape
	EventPasteStart
	EventPasteEnd
)

// Event 表示单个已解码的终端输入事件（仅 EventRune 携带有效 Rune 字段）。
type Event struct {
	Kind EventKind
	Rune rune
}

type parseState uint8

const (
	stateGround parseState = iota
	stateUTF8
	stateEsc
	stateCSI
	stateSS3
	stateOSC
	stateOSCEsc
)

const maxSeqParams = 64

// VTParser 是有界纯内存字节流 VT100/ANSI/UTF-8 状态机：
// 支持逐字节或任意分片喂入，绝不 panic、绝不无限缓冲畸形序列，供生产行编辑与 FuzzLineEditVTParser 共享。
type VTParser struct {
	state       parseState
	utfBuf      [4]byte
	utfLen      int
	utfNeed     int
	csiBuf      [maxSeqParams]byte
	csiLen      int
	csiOverflow bool
	oscLen      int
	lastWasCR   bool
}

// Feed 喂入任意长度的原始终端输入字节并返回本次解码出的完整事件切片。
func (p *VTParser) Feed(data []byte) []Event {
	if p == nil || len(data) == 0 {
		return nil
	}
	out := make([]Event, 0, len(data))
	for _, b := range data {
		out = p.stepByte(b, out)
	}
	return out
}

// Flush 在输入流结束或需要强制收口悬空 ESC / 不完整 UTF-8 序列时刷新残留状态。
func (p *VTParser) Flush() []Event {
	if p == nil {
		return nil
	}
	var out []Event
	if p.state == stateEsc {
		out = append(out, Event{Kind: EventEscape})
	}
	p.resetToGround()
	return out
}

func (p *VTParser) resetToGround() {
	p.state = stateGround
	p.utfLen = 0
	p.utfNeed = 0
	p.csiLen = 0
	p.csiOverflow = false
	p.oscLen = 0
}

func (p *VTParser) stepByte(b byte, out []Event) []Event {
	switch p.state {
	case stateUTF8:
		return p.stepUTF8(b, out)
	case stateEsc:
		return p.stepEsc(b, out)
	case stateCSI:
		return p.stepCSI(b, out)
	case stateSS3:
		return p.stepSS3(b, out)
	case stateOSC:
		return p.stepOSC(b, out)
	case stateOSCEsc:
		return p.stepOSCEsc(b, out)
	default:
		return p.stepGround(b, out)
	}
}

func (p *VTParser) stepGround(b byte, out []Event) []Event {
	// 折叠 CRLF (\r\n) 为单一 EventEnter。
	if b == '\n' && p.lastWasCR {
		p.lastWasCR = false
		return out
	}
	p.lastWasCR = false

	if b == 0x1b {
		p.state = stateEsc
		return out
	}
	if b < 0x20 || b == 0x7f {
		return p.decodeControlByte(b, out)
	}
	if b < 0x80 {
		return append(out, Event{Kind: EventRune, Rune: rune(b)})
	}
	return p.startUTF8(b, out)
}

func (p *VTParser) decodeControlByte(b byte, out []Event) []Event {
	if b == '\r' {
		p.lastWasCR = true
		return append(out, Event{Kind: EventEnter})
	}
	if kind, ok := controlByteEvent(b); ok {
		return append(out, Event{Kind: kind})
	}
	return out
}

func controlByteEvent(b byte) (EventKind, bool) {
	switch b {
	case '\n':
		return EventEnter, true
	case 0x08, 0x7f:
		return EventBackspace, true
	case 0x09:
		return EventTab, true
	case 0x01:
		return EventCtrlA, true
	case 0x02:
		return EventCtrlB, true
	case 0x03:
		return EventCtrlC, true
	case 0x04:
		return EventCtrlD, true
	case 0x05:
		return EventCtrlE, true
	case 0x06:
		return EventCtrlF, true
	case 0x07:
		return EventCtrlG, true
	case 0x0b:
		return EventCtrlK, true
	case 0x0c:
		return EventCtrlL, true
	case 0x0e:
		return EventCtrlN, true
	case 0x10:
		return EventCtrlP, true
	case 0x12:
		return EventCtrlR, true
	case 0x15:
		return EventCtrlU, true
	case 0x17:
		return EventCtrlW, true
	default:
		return EventInvalid, false
	}
}

func (p *VTParser) startUTF8(b byte, out []Event) []Event {
	need := utf8LeadLength(b)
	if need == 0 {
		return out
	}
	p.utfBuf[0] = b
	p.utfLen = 1
	p.utfNeed = need
	p.state = stateUTF8
	return out
}

func utf8LeadLength(b byte) int {
	switch {
	case b&0xe0 == 0xc0:
		return 2
	case b&0xf0 == 0xe0:
		return 3
	case b&0xf8 == 0xf0:
		return 4
	default:
		return 0
	}
}

func (p *VTParser) stepUTF8(b byte, out []Event) []Event {
	// 非续字节说明前序 UTF-8 被截断，丢弃残片并立即在 ground 态重新解析当前字节。
	if b&0xc0 != 0x80 {
		p.resetToGround()
		return p.stepGround(b, out)
	}
	p.utfBuf[p.utfLen] = b
	p.utfLen++
	if p.utfLen < p.utfNeed {
		return out
	}
	r, sz := utf8.DecodeRune(p.utfBuf[:p.utfLen])
	need := p.utfNeed
	p.resetToGround()
	if r == utf8.RuneError && sz == 1 {
		return out
	}
	if sz == need {
		// 8-bit C1 控制符（如 UTF-8 编码的 U+009B）直接安全忽略或映射，防止进入行缓冲。
		if r == 0x9b {
			p.state = stateCSI
			return out
		}
		if r >= 0x80 && r <= 0x9f {
			return out
		}
		return append(out, Event{Kind: EventRune, Rune: r})
	}
	return out
}

func (p *VTParser) stepEsc(b byte, out []Event) []Event {
	switch b {
	case '[':
		p.csiLen = 0
		p.csiOverflow = false
		p.state = stateCSI
		return out
	case 'O':
		p.state = stateSS3
		return out
	case ']':
		p.oscLen = 0
		p.state = stateOSC
		return out
	case 0x1b:
		p.state = stateGround
		return append(out, Event{Kind: EventEscape})
	case 'b', 'B':
		p.state = stateGround
		return append(out, Event{Kind: EventWordLeft})
	case 'f', 'F':
		p.state = stateGround
		return append(out, Event{Kind: EventWordRight})
	case 'd', 'D':
		p.state = stateGround
		return append(out, Event{Kind: EventAltD})
	case 0x7f, 0x08:
		p.state = stateGround
		return append(out, Event{Kind: EventAltBackspace})
	default:
		p.state = stateGround
		out = append(out, Event{Kind: EventEscape})
		return p.stepGround(b, out)
	}
}

func (p *VTParser) stepCSI(b byte, out []Event) []Event {
	if b >= 0x40 && b <= 0x7e {
		params := ""
		if !p.csiOverflow {
			params = string(p.csiBuf[:p.csiLen])
		}
		overflow := p.csiOverflow
		p.resetToGround()
		if overflow {
			return out
		}
		if kind, ok := decodeCSI(params, b); ok {
			return append(out, Event{Kind: kind})
		}
		return out
	}
	if b >= 0x20 && b <= 0x3f {
		if p.csiLen < maxSeqParams {
			p.csiBuf[p.csiLen] = b
			p.csiLen++
		} else {
			p.csiOverflow = true
		}
		return out
	}
	// 非法 CSI 中断字节（例如 ESC 嵌套或控制字节），安全复位并回退 ground 态。
	p.resetToGround()
	return p.stepGround(b, out)
}

func decodeCSI(params string, final byte) (EventKind, bool) {
	if final == '~' {
		return decodeCSITilde(params)
	}
	if params == "" {
		return decodePlainCSI(final)
	}
	if params == "1;5" || params == "1;3" || params == "5" || params == "3" {
		switch final {
		case 'D':
			return EventWordLeft, true
		case 'C':
			return EventWordRight, true
		}
	}
	return EventInvalid, false
}

func decodePlainCSI(final byte) (EventKind, bool) {
	switch final {
	case 'A':
		return EventUp, true
	case 'B':
		return EventDown, true
	case 'C':
		return EventRight, true
	case 'D':
		return EventLeft, true
	case 'H':
		return EventHome, true
	case 'F':
		return EventEnd, true
	default:
		return EventInvalid, false
	}
}

func decodeCSITilde(params string) (EventKind, bool) {
	switch params {
	case "1", "7":
		return EventHome, true
	case "3":
		return EventDelete, true
	case "4", "8":
		return EventEnd, true
	case "200":
		return EventPasteStart, true
	case "201":
		return EventPasteEnd, true
	default:
		return EventInvalid, false
	}
}

func (p *VTParser) stepSS3(b byte, out []Event) []Event {
	p.resetToGround()
	if kind, ok := decodePlainCSI(b); ok {
		return append(out, Event{Kind: kind})
	}
	return out
}

func (p *VTParser) stepOSC(b byte, out []Event) []Event {
	p.oscLen++
	if b == 0x07 || p.oscLen > 256 {
		p.resetToGround()
		return out
	}
	if b == 0x1b {
		p.state = stateOSCEsc
	}
	return out
}

func (p *VTParser) stepOSCEsc(b byte, out []Event) []Event {
	p.resetToGround()
	if b == '\\' {
		return out
	}
	return p.stepGround(b, out)
}
