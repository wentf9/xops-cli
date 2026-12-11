package lineedit

import "strings"

func appendCSIEvents(out []Event, params string, final byte, meta bool) []Event {
	if meta && params == "" && (final == 'C' || final == 'D') {
		if final == 'C' {
			return append(out, Event{Kind: EventWordRight})
		}
		return append(out, Event{Kind: EventWordLeft})
	}
	if meta {
		out = append(out, Event{Kind: EventEscape})
	}
	if kind, ok := decodeCSI(params, final); ok {
		return append(out, Event{Kind: kind})
	}
	return out
}

func decodeCSI(params string, final byte) (EventKind, bool) {
	switch final {
	case '~':
		return decodeCSITilde(params)
	case 'u':
		return decodeKittyCSIu(params)
	}
	if params == "" {
		return decodePlainCSI(final)
	}
	return decodeModifiedCSI(params, final)
}

func decodeModifiedCSI(params string, final byte) (EventKind, bool) {
	switch params {
	case "1;5", "1;3", "5", "3":
		switch final {
		case 'D':
			return EventWordLeft, true
		case 'C':
			return EventWordRight, true
		case 'H':
			return EventHome, true
		case 'F':
			return EventEnd, true
		}
	case "1;2":
		if final == 'H' {
			return EventHome, true
		}
		if final == 'F' {
			return EventEnd, true
		}
	}
	return EventInvalid, false
}

const (
	kittyModCapsLock      = 64
	kittyModNumLock       = 128
	kittyLockBits         = kittyModCapsLock | kittyModNumLock
	csiModifierWireOffset = 1
)

// decodeKittyCSIu 按 Kitty CSI u 协议仅放行按下/重复事件（空/:1/:2）并严格校验 3 段文法，其余事件（如 :3 释放）一律失败关闭忽略。
func decodeKittyCSIu(params string) (EventKind, bool) {
	if strings.Count(params, ";") > 2 || strings.HasSuffix(params, ";") {
		return EventInvalid, false
	}
	keyPart, rest, _ := strings.Cut(params, ";")
	code, keySub, hasKeySub := strings.Cut(keyPart, ":")
	modPart, textPart, hasText := strings.Cut(rest, ";")
	modStr, evType, hasColon := strings.Cut(modPart, ":")
	if hasKeySub && !isKittyDigitColon(keySub, true) {
		return EventInvalid, false
	}
	if hasText && !isKittyDigitColon(textPart, false) {
		return EventInvalid, false
	}
	if (hasColon && evType == "") || (evType != "" && evType != "1" && evType != "2") {
		return EventInvalid, false
	}
	mask, ok := parseKittyModMask(modStr)
	if !ok {
		return EventInvalid, false
	}
	return matchKittyKey(code, mask)
}

func matchKittyKey(code string, mask int) (EventKind, bool) {
	switch code {
	case "13":
		return matchKittyPlain(mask, EventEnter)
	case "27":
		return matchKittyPlain(mask, EventEscape)
	case "127", "8":
		if mask == 2 {
			return EventAltBackspace, true
		}
		return matchKittyPlain(mask, EventBackspace)
	case "9":
		if mask == 1 {
			return EventShiftTab, true
		}
		return matchKittyPlain(mask, EventTab)
	default:
		return EventInvalid, false
	}
}

func isKittyDigitColon(s string, allowEmpty bool) bool {
	if s == "" || s[len(s)-1] == ':' {
		return false
	}
	if !allowEmpty && (s[0] == ':' || strings.Contains(s, "::")) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if (s[i] < '0' || s[i] > '9') && s[i] != ':' {
			return false
		}
	}
	return true
}

func parseKittyModMask(s string) (int, bool) {
	if s == "" {
		return 0, true
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' || n > 1000 {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	if n < csiModifierWireOffset {
		return 0, false
	}
	return (n - csiModifierWireOffset) &^ kittyLockBits, true
}

func matchKittyPlain(mask int, kind EventKind) (EventKind, bool) {
	if mask == 0 {
		return kind, true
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
	case 'Z':
		return EventShiftTab, true
	default:
		return EventInvalid, false
	}
}

func decodeCSITilde(params string) (EventKind, bool) {
	switch params {
	case "1", "7", "1;5", "1;3", "1;2":
		return EventHome, true
	case "3", "3;2":
		return EventDelete, true
	case "3;5", "3;3":
		return EventAltD, true
	case "4", "8", "4;5", "4;3", "4;2":
		return EventEnd, true
	case "5":
		return EventPageUp, true
	case "6":
		return EventPageDown, true
	case "200":
		return EventPasteStart, true
	case "201":
		return EventPasteEnd, true
	default:
		return EventInvalid, false
	}
}
