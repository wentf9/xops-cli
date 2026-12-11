package lineedit

import "unicode/utf8"

type EventKind uint8

const (
	EventInvalid EventKind = iota
	EventRune
	EventEnter
	EventCtrlJ
	EventBackspace
	EventDelete
	EventTab
	EventShiftTab
	EventPageUp
	EventPageDown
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
	EventCtrlS
	EventCtrlU
	EventCtrlW
	EventAltD
	EventAltBackspace
	EventEscape
	EventPasteStart
	EventPasteEnd
)

type Event struct {
	Kind EventKind
	Rune rune
}

type parseState uint8

const (
	stateGround parseState = iota
	stateUTF8
	stateEsc
	stateEscEsc
	stateCSI
	stateSS3
	stateOSC
	stateOSCEsc
)

const maxSeqParams = 64

type VTParser struct {
	state       parseState
	utfBuf      [4]byte
	utfLen      int
	utfNeed     int
	csiBuf      [maxSeqParams]byte
	csiLen      int
	csiOverflow bool
	metaPrefix  bool
	oscLen      int
	lastWasCR   bool
	escSeq      uint64
}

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

func (p *VTParser) Flush() []Event {
	if p == nil {
		return nil
	}
	var out []Event
	switch p.state {
	case stateEsc:
		out = append(out, Event{Kind: EventEscape})
	case stateEscEsc:
		out = append(out, Event{Kind: EventEscape}, Event{Kind: EventEscape})
	}
	p.resetToGround()
	return out
}

func (p *VTParser) PendingEsc() bool {
	return p != nil && (p.state == stateEsc || p.state == stateEscEsc)
}

func (p *VTParser) EscSeq() uint64 {
	if p == nil {
		return 0
	}
	return p.escSeq
}

func (p *VTParser) FlushPendingEsc() []Event {
	if p == nil {
		return nil
	}
	switch p.state {
	case stateEsc:
		p.state = stateGround
		return []Event{{Kind: EventEscape}}
	case stateEscEsc:
		p.state = stateGround
		return []Event{{Kind: EventEscape}, {Kind: EventEscape}}
	default:
		return nil
	}
}

func (p *VTParser) resetToGround() {
	p.state = stateGround
	p.utfLen = 0
	p.utfNeed = 0
	p.csiLen = 0
	p.csiOverflow = false
	p.metaPrefix = false
	p.oscLen = 0
}

func (p *VTParser) stepByte(b byte, out []Event) []Event {
	switch p.state {
	case stateUTF8:
		return p.stepUTF8(b, out)
	case stateEsc:
		return p.stepEsc(b, out)
	case stateEscEsc:
		return p.stepEscEsc(b, out)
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
	if b == '\n' && p.lastWasCR {
		p.lastWasCR = false
		return out
	}
	p.lastWasCR = false

	if b == 0x1b {
		p.state = stateEsc
		p.escSeq++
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
		return EventCtrlJ, true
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
	case 0x13:
		return EventCtrlS, true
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

const (
	utf8ContMask   byte = 0xc0
	utf8ContPrefix byte = 0x80
)

func (p *VTParser) stepUTF8(b byte, out []Event) []Event {
	if b&utf8ContMask != utf8ContPrefix {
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
		// 8-bit C1 控制符（如 UTF-8 U+009B）直接忽略或映射，防止进入行缓冲。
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
		// macOS Terminal/tmux 的 Meta+方向键发送 \x1b\x1b[C/D，须暂留 stateEscEsc 并递增 escSeq 重置定时，待后续 CSI/SS3 区分词跳或回放 EventEscape。
		p.state = stateEscEsc
		p.escSeq++
		return out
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

func (p *VTParser) stepEscEsc(b byte, out []Event) []Event {
	switch b {
	case '[':
		p.csiLen = 0
		p.csiOverflow = false
		p.metaPrefix = true
		p.state = stateCSI
		return out
	case 'O':
		p.metaPrefix = true
		p.state = stateSS3
		return out
	case 0x1b:
		p.escSeq++
		return append(out, Event{Kind: EventEscape})
	default:
		p.state = stateEsc
		out = append(out, Event{Kind: EventEscape})
		return p.stepEsc(b, out)
	}
}

func (p *VTParser) stepCSI(b byte, out []Event) []Event {
	if b >= 0x40 && b <= 0x7e {
		params := ""
		if !p.csiOverflow {
			params = string(p.csiBuf[:p.csiLen])
		}
		overflow, meta := p.csiOverflow, p.metaPrefix
		p.resetToGround()
		if overflow {
			return out
		}
		return appendCSIEvents(out, params, b, meta)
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
	if p.metaPrefix {
		out = append(out, Event{Kind: EventEscape})
	}
	p.resetToGround()
	return p.stepGround(b, out)
}

func (p *VTParser) stepSS3(b byte, out []Event) []Event {
	meta := p.metaPrefix
	p.resetToGround()
	return appendCSIEvents(out, "", b, meta)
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
