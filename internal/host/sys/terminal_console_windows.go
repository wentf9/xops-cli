//go:build windows

package sys

import (
	"context"
	"runtime"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/sys/windows"
)

func (r *windowsCancelableFileReader) drainPendingUTF8(p []byte) int {
	if len(r.pendingUTF8) == 0 {
		return 0
	}
	n := copy(p, r.pendingUTF8)
	rem := copy(r.pendingUTF8, r.pendingUTF8[n:])
	clear(r.pendingUTF8[rem:])
	r.pendingUTF8 = r.pendingUTF8[:rem]
	return n
}

func (r *windowsCancelableFileReader) readHandleOnce(ctx context.Context, inH windows.Handle, p []byte) (int, bool, error) {
	if !r.isConsole {
		var done uint32
		err := windows.ReadFile(inH, p, &done, nil)
		runtime.KeepAlive(r.in)
		return r.mapReadResult(ctx, done, err)
	}
	return r.readConsoleUTF8Once(ctx, inH, p)
}

// readConsoleUTF8Once 改用 ReadConsole 读取 UTF-16 再增量解码 UTF-8，规避 ReadFile 受活动代码页（如 CP936）影响导致中文与代理对损坏。
func (r *windowsCancelableFileReader) readConsoleUTF8Once(ctx context.Context, inH windows.Handle, p []byte) (int, bool, error) {
	var chunk [256]uint16
	defer clear(chunk[:])
	wantUnits := min(max(len(p)/utf8.UTFMax, 1), len(chunk))

	var done uint32
	err := windows.ReadConsole(inH, &chunk[0], uint32(wantUnits), &done, nil)
	runtime.KeepAlive(r.in)
	nUnits, retry, mappedErr := r.mapReadResult(ctx, done, err)
	if retry || mappedErr != nil {
		return 0, retry, mappedErr
	}
	r.appendConsoleUTF16(chunk[:nUnits])
	if len(r.pendingUTF8) == 0 {
		return 0, true, nil
	}
	return r.drainPendingUTF8(p), false, nil
}

func (r *windowsCancelableFileReader) appendConsoleUTF16(units []uint16) {
	var tmp [utf8.UTFMax]byte
	defer clear(tmp[:])
	for _, u := range units {
		r.appendConsoleUTF16Unit(u, &tmp)
	}
}

func (r *windowsCancelableFileReader) appendConsoleUTF16Unit(u uint16, tmp *[utf8.UTFMax]byte) {
	if r.hasHigh {
		high := r.pendingHigh
		r.pendingHigh, r.hasHigh = 0, false
		if u >= 0xDC00 && u <= 0xDFFF {
			n := utf8.EncodeRune(tmp[:], utf16.DecodeRune(rune(high), rune(u)))
			r.pendingUTF8 = append(r.pendingUTF8, tmp[:n]...)
			return
		}
		n := utf8.EncodeRune(tmp[:], utf8.RuneError)
		r.pendingUTF8 = append(r.pendingUTF8, tmp[:n]...)
	}
	if u >= 0xD800 && u <= 0xDBFF {
		r.pendingHigh, r.hasHigh = u, true
		return
	}
	rn := rune(u)
	if u >= 0xDC00 && u <= 0xDFFF {
		rn = utf8.RuneError
	}
	n := utf8.EncodeRune(tmp[:], rn)
	r.pendingUTF8 = append(r.pendingUTF8, tmp[:n]...)
}
