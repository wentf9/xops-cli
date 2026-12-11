package interact

import (
	"bytes"
	"context"
	"errors"
	"io"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const showCursorSeq = "\x1b[?25h"

func (i *Interaction) resolvePromptStyler(caps termstyle.StreamCaps) termstyle.Styler {
	if i == nil || !i.valid {
		return termstyle.Disabled()
	}
	p := i.colorPolicy.Load()
	if p == nil {
		return termstyle.Disabled()
	}
	return p.StylerFor(caps)
}

func (i *Interaction) promptLine(ctx context.Context, renderPrompt func(termstyle.Styler) string, noEcho bool) ([]byte, error) {
	if !i.CanInteract() {
		return nil, ports.ErrInteractionUnavailable
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.CanInteract() {
		return nil, ports.ErrInteractionUnavailable
	}
	endHooks := i.beginPromptHooks()
	defer endHooks()
	renderForCaps := func(caps termstyle.StreamCaps) string {
		if renderPrompt == nil {
			return ""
		}
		return renderPrompt(i.resolvePromptStyler(caps))
	}
	var (
		line []byte
		err  error
	)
	if i.streamMode {
		line, err = i.promptStreamLine(ctx, renderForCaps)
	} else {
		line, err = promptTTYLineOS(ctx, i.inFile, i.outFile, i.allowDevTTY, renderForCaps, noEcho, &i.skipNextLF)
	}
	if err != nil {
		return nil, err
	}
	return stripPromptNavEscapes(line), nil
}

func (i *Interaction) promptStreamLine(ctx context.Context, renderPrompt func(termstyle.StreamCaps) string) ([]byte, error) {
	caps := termstyle.StreamCaps{IsTTY: i.interactive, VTEnabled: i.interactive}
	if _, err := io.WriteString(i.streamOut, renderPrompt(caps)); err != nil {
		return nil, err
	}
	return readBoundedStreamLine(ctx, i.streamIn, &i.skipNextLF)
}

func resetPromptLineBuf(out []byte) []byte {
	if cap(out) < maxPromptLineBytes {
		return make([]byte, 0, maxPromptLineBytes)
	}
	return out[:0]
}

func readBoundedStreamLine(ctx context.Context, r io.Reader, skipNextLF *bool) ([]byte, error) {
	return readBoundedStreamLineBuf(ctx, r, skipNextLF, make([]byte, 0, maxPromptLineBytes))
}

func readBoundedStreamLineBuf(ctx context.Context, r io.Reader, skipNextLF *bool, out []byte) ([]byte, error) {
	out = resetPromptLineBuf(out)
	var one [1]byte
	defer clear(one[:])
	first := true
	for {
		if err := ctx.Err(); err != nil {
			clear(out[:cap(out)])
			return nil, err
		}
		n, err := r.Read(one[:])
		if n > 0 {
			done, appendErr := appendPromptByte(&out, one[0], &first, skipNextLF)
			if appendErr != nil {
				clear(out[:cap(out)])
				drainStreamToNewline(ctx, r, skipNextLF)
				return nil, appendErr
			}
			if done {
				return out, nil
			}
		}
		if err != nil {
			return finishStreamLineOnErr(out, err)
		}
	}
}

func appendPromptByte(out *[]byte, ch byte, first, skipNextLF *bool) (bool, error) {
	if shouldSkipTrailingLF(ch, first, skipNextLF) {
		return false, nil
	}
	if isLineTerminator(ch, skipNextLF) {
		return true, nil
	}
	if len(*out) >= maxPromptLineBytes {
		return false, i18n.EF(ports.ErrLimitExceeded, i18n.KeyInteractLineTooLong, i18n.Int("max", maxPromptLineBytes))
	}
	*out = append(*out, ch)
	return false, nil
}

func shouldSkipTrailingLF(ch byte, first, skipNextLF *bool) bool {
	if !*first {
		return false
	}
	*first = false
	if skipNextLF == nil || !*skipNextLF {
		return false
	}
	*skipNextLF = false
	return ch == '\n'
}

func isLineTerminator(ch byte, skipNextLF *bool) bool {
	if ch == '\n' {
		return true
	}
	if ch == '\r' {
		if skipNextLF != nil {
			*skipNextLF = true
		}
		return true
	}
	return false
}

func drainStreamToNewline(ctx context.Context, r io.Reader, skipNextLF *bool) {
	var one [1]byte
	defer clear(one[:])
	for ctx.Err() == nil {
		n, err := r.Read(one[:])
		if err != nil || (n > 0 && isLineTerminator(one[0], skipNextLF)) {
			return
		}
	}
}

func finishStreamLineOnErr(out []byte, err error) ([]byte, error) {
	if errors.Is(err, io.EOF) {
		if len(out) > 0 {
			return out, nil
		}
		clear(out[:cap(out)])
		return nil, ports.ErrInteractionCanceled
	}
	clear(out[:cap(out)])
	return nil, err
}

func trimLineEnding(raw []byte) []byte {
	return bytes.TrimRight(raw, "\r\n")
}

// stripPromptNavEscapes 原地剥离方向/导航键 CSI/SS3 序列并清零尾部残留，防无回显或规范模式下误按方向键污染口令或误拒。
func stripPromptNavEscapes(raw []byte) []byte {
	dst := 0
	for src := 0; src < len(raw); {
		if n := matchPromptNavEscape(raw[src:]); n > 0 {
			src += n
			continue
		}
		raw[dst] = raw[src]
		dst++
		src++
	}
	clear(raw[dst:])
	return raw[:dst]
}

func matchPromptNavEscape(s []byte) int {
	if len(s) < 3 || s[0] != 0x1b {
		return 0
	}
	if s[1] == 'O' {
		if isSS3NavFinal(s[2]) {
			return 3
		}
		return 0
	}
	if s[1] != '[' {
		return 0
	}
	idx := 2
	for idx < len(s) && isCSINavParam(s[idx]) {
		idx++
	}
	if idx < len(s) && isCSINavFinal(s[idx]) {
		return idx + 1
	}
	return 0
}

func isCSINavParam(b byte) bool {
	return (b >= '0' && b <= '9') || b == ';'
}

func isCSINavFinal(b byte) bool {
	switch b {
	case 'A', 'B', 'C', 'D', 'E', 'F', 'H', '~':
		return true
	default:
		return false
	}
}

func isSS3NavFinal(b byte) bool {
	switch b {
	case 'A', 'B', 'C', 'D', 'F', 'H':
		return true
	default:
		return false
	}
}

type utf16StepStatus uint8

const (
	utf16Continue utf16StepStatus = iota
	utf16Done
	utf16TooLong
)

type utf16LineDecoder struct {
	out         []byte
	pendingHigh uint16
	hasHigh     bool
	sawCR       bool
	maxBytes    int
}

func newUTF16LineDecoder(maxBytes int) utf16LineDecoder {
	var out []byte
	if maxBytes > 0 {
		out = make([]byte, 0, maxBytes)
	}
	return utf16LineDecoder{out: out, maxBytes: maxBytes}
}

func (d *utf16LineDecoder) consumeChunk(units []uint16, mayHaveMoreInLine bool) (done, tooLong bool) {
	if d.sawCR {
		d.sawCR = false
		return true, false
	}
	for idx, u := range units {
		switch d.consumeUnit(u, idx, len(units), mayHaveMoreInLine) {
		case utf16Done:
			return true, false
		case utf16TooLong:
			d.wipe()
			return hasUTF16LineTerminator(units[idx:], mayHaveMoreInLine), true
		}
	}
	return false, false
}

func (d *utf16LineDecoder) consumeUnit(u uint16, idx, total int, mayHaveMoreInLine bool) utf16StepStatus {
	if d.hasHigh {
		high := d.pendingHigh
		d.pendingHigh, d.hasHigh = 0, false
		if u >= 0xDC00 && u <= 0xDFFF {
			return d.appendRune(utf16.DecodeRune(rune(high), rune(u)))
		}
		if st := d.appendRune(utf8.RuneError); st != utf16Continue {
			return st
		}
	}
	if u == '\n' {
		return utf16Done
	}
	if u == '\r' {
		if idx+1 == total && mayHaveMoreInLine {
			d.sawCR = true
			return utf16Continue
		}
		return utf16Done
	}
	if u >= 0xD800 && u <= 0xDBFF {
		d.pendingHigh, d.hasHigh = u, true
		return utf16Continue
	}
	if u >= 0xDC00 && u <= 0xDFFF {
		return d.appendRune(utf8.RuneError)
	}
	return d.appendRune(rune(u))
}

func (d *utf16LineDecoder) appendRune(r rune) utf16StepStatus {
	var tmp [utf8.UTFMax]byte
	defer clear(tmp[:])
	n := utf8.EncodeRune(tmp[:], r)
	if len(d.out)+n > d.maxBytes {
		return utf16TooLong
	}
	d.out = append(d.out, tmp[:n]...)
	return utf16Continue
}

func (d *utf16LineDecoder) finishEOF() ([]byte, bool) {
	if d.hasHigh {
		d.pendingHigh, d.hasHigh = 0, false
		if d.appendRune(utf8.RuneError) == utf16TooLong {
			d.wipe()
			return nil, true
		}
	}
	return d.takeBytes(), false
}

func (d *utf16LineDecoder) takeBytes() []byte {
	out := d.out
	d.out = nil
	d.pendingHigh = 0
	d.hasHigh = false
	d.sawCR = false
	return out
}

func (d *utf16LineDecoder) wipe() {
	if cap(d.out) > 0 {
		clear(d.out[:cap(d.out)])
	}
	d.out = nil
	d.pendingHigh = 0
	d.hasHigh = false
	d.sawCR = false
}

func hasUTF16LineTerminator(units []uint16, mayHaveMoreInLine bool) bool {
	for i, u := range units {
		if u == '\n' {
			return true
		}
		if u == '\r' && (i+1 < len(units) || !mayHaveMoreInLine) {
			return true
		}
	}
	return false
}
