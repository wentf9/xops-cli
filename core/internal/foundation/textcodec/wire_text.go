// Package textcodec 提供跨运行时共享的纯内存线缆文本解码原语。
package textcodec

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const EncodingGB18030 = "gb18030"

type WireTextResult struct {
	Text     string
	Encoding string
	Lossy    bool
}

func DecodeWireText(raw []byte) WireTextResult {
	if utf8.Valid(raw) {
		return WireTextResult{Text: string(raw)}
	}
	if text, err := decodeStrictGB18030(raw); err == nil {
		return WireTextResult{Text: text, Encoding: EncodingGB18030}
	}
	return WireTextResult{
		Text:  strings.ToValidUTF8(string(raw), "\uFFFD"),
		Lossy: true,
	}
}

func DecodeWirePrefix(raw []byte) WireTextResult {
	if utf8.Valid(raw) {
		return WireTextResult{Text: string(raw)}
	}
	if trimmed, ok := trimIncompleteUTF8End(raw); ok {
		return WireTextResult{Text: string(trimmed)}
	}
	if text, err := decodeStrictGB18030(raw); err == nil {
		return WireTextResult{Text: text, Encoding: EncodingGB18030}
	}
	if res := decodeGB18030Prefix(raw); !res.Lossy {
		return res
	}
	return WireTextResult{
		Text:  strings.ToValidUTF8(string(raw), "\uFFFD"),
		Lossy: true,
	}
}

func DecodeWireSuffix(raw []byte) WireTextResult {
	if utf8.Valid(raw) {
		return WireTextResult{Text: string(raw)}
	}
	trimmed, hasUTF8Trim := trimIncompleteUTF8Start(raw)
	if hasUTF8Trim && hasNonASCII(trimmed) {
		return WireTextResult{Text: string(trimmed)}
	}
	if text, err := decodeStrictGB18030(raw); err == nil {
		return WireTextResult{Text: text, Encoding: EncodingGB18030}
	}
	if hasUTF8Trim {
		return WireTextResult{Text: string(trimmed)}
	}
	if res := decodeGB18030Suffix(raw); !res.Lossy {
		return res
	}
	return WireTextResult{
		Text:  strings.ToValidUTF8(string(raw), "\uFFFD"),
		Lossy: true,
	}
}

func FindCleanDecodeSplit(buf []byte) int {
	if len(buf) <= 1 || utf8.Valid(buf) {
		return len(buf)
	}
	maxDrop := min(3, len(buf)-1)
	for drop := 1; drop <= maxDrop; drop++ {
		cut := len(buf) - drop
		if utf8.RuneStart(buf[cut]) && !utf8.FullRune(buf[cut:]) && utf8.Valid(buf[:cut]) {
			return cut
		}
	}
	if _, err := decodeStrictGB18030(buf); err == nil {
		return len(buf)
	}
	for drop := 1; drop <= maxDrop; drop++ {
		cut := len(buf) - drop
		if isIncompleteGB18030End(buf[cut:]) {
			if _, err := decodeStrictGB18030(buf[:cut]); err == nil {
				return cut
			}
		}
	}
	return len(buf)
}

func decodeStrictGB18030(raw []byte) (string, error) {
	if len(raw) == 0 || bytes.Contains(raw, []byte{0}) {
		return "", domi18n.E(domi18n.KeyCommonInvalidUTF8)
	}
	decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(raw)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(decoded) || bytes.ContainsRune(decoded, utf8.RuneError) {
		return "", domi18n.E(domi18n.KeyCommonInvalidUTF8)
	}
	return string(decoded), nil
}

func hasNonASCII(b []byte) bool {
	for _, c := range b {
		if c >= utf8.RuneSelf {
			return true
		}
	}
	return false
}

func trimIncompleteUTF8End(raw []byte) ([]byte, bool) {
	maxDrop := min(utf8.UTFMax-1, len(raw)-1)
	for drop := 1; drop <= maxDrop; drop++ {
		cut := len(raw) - drop
		if utf8.RuneStart(raw[cut]) && !utf8.FullRune(raw[cut:]) && utf8.Valid(raw[:cut]) {
			return raw[:cut], true
		}
	}
	return nil, false
}

func trimIncompleteUTF8Start(raw []byte) ([]byte, bool) {
	maxSkip := min(utf8.UTFMax-1, len(raw)-1)
	skip := 0
	for skip < maxSkip && !utf8.RuneStart(raw[skip]) {
		skip++
	}
	if skip > 0 && utf8.Valid(raw[skip:]) {
		return raw[skip:], true
	}
	return nil, false
}

func decodeGB18030Prefix(raw []byte) WireTextResult {
	if bytes.Contains(raw, []byte{0}) {
		return WireTextResult{Lossy: true}
	}
	maxDrop := min(3, len(raw)-1)
	for drop := 1; drop <= maxDrop; drop++ {
		cut := len(raw) - drop
		if !isIncompleteGB18030End(raw[cut:]) {
			continue
		}
		head := raw[:cut]
		if utf8.Valid(head) {
			if !hasNonASCII(head) {
				return WireTextResult{Text: string(head), Encoding: EncodingGB18030}
			}
			continue
		}
		if text, err := decodeStrictGB18030(head); err == nil {
			return WireTextResult{Text: text, Encoding: EncodingGB18030}
		}
	}
	return WireTextResult{Lossy: true}
}

func decodeGB18030Suffix(raw []byte) WireTextResult {
	if bytes.Contains(raw, []byte{0}) {
		return WireTextResult{Lossy: true}
	}
	maxSkip := min(3, len(raw)-1)
	for skip := maxSkip; skip >= 1; skip-- {
		if !isIncompleteGB18030Start(raw[:skip]) {
			continue
		}
		rest := raw[skip:]
		if utf8.Valid(rest) {
			if !hasNonASCII(rest) {
				return WireTextResult{Text: string(rest), Encoding: EncodingGB18030}
			}
			continue
		}
		if text, err := decodeStrictGB18030(rest); err == nil {
			return WireTextResult{Text: text, Encoding: EncodingGB18030}
		}
	}
	return WireTextResult{Lossy: true}
}

func isGBLead(b byte) bool  { return b >= 0x81 && b <= 0xFE }
func isGBDigit(b byte) bool { return b >= 0x30 && b <= 0x39 }
func isGBTrail(b byte) bool { return (b >= 0x40 && b <= 0x7E) || (b >= 0x80 && b <= 0xFE) }

func isIncompleteGB18030End(tail []byte) bool {
	switch len(tail) {
	case 1:
		return isGBLead(tail[0])
	case 2:
		return isGBLead(tail[0]) && isGBDigit(tail[1])
	case 3:
		return isGBLead(tail[0]) && isGBDigit(tail[1]) && isGBLead(tail[2])
	default:
		return false
	}
}

func isIncompleteGB18030Start(head []byte) bool {
	switch len(head) {
	case 1:
		return isGBTrail(head[0]) || isGBDigit(head[0])
	case 2:
		return isGBLead(head[0]) && isGBDigit(head[1])
	case 3:
		return isGBDigit(head[0]) && isGBLead(head[1]) && isGBDigit(head[2])
	default:
		return false
	}
}
