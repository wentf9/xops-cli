package engineutil

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/foundation/textcodec"
)

const maxOutputDecodeLineBytes = 64 * 1024

//xops:opaque
//xops:failclosed
type OutputEncoding uint8

const (
	OutputEncodingInvalid OutputEncoding = iota
	OutputEncodingAuto
	OutputEncodingUTF8
	OutputEncodingRaw
)

func ParseOutputEncoding(raw string) (OutputEncoding, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "auto":
		return OutputEncodingAuto, nil
	case "utf8", "utf-8":
		return OutputEncodingUTF8, nil
	case "raw":
		return OutputEncodingRaw, nil
	default:
		return OutputEncodingInvalid, domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "encoding"),
			domi18n.BoundStr("value", raw),
		)
	}
}

func (e OutputEncoding) IsValid() bool {
	return e >= OutputEncodingAuto && e <= OutputEncodingRaw
}

func (e OutputEncoding) IsZero() bool { return e == OutputEncodingInvalid }

func (e OutputEncoding) String() string {
	switch e {
	case OutputEncodingAuto:
		return "auto"
	case OutputEncodingUTF8:
		return "utf8"
	case OutputEncodingRaw:
		return "raw"
	default:
		return "invalid"
	}
}

func (e OutputEncoding) DecodeBytes(raw []byte) []byte {
	if len(raw) == 0 || e == OutputEncodingRaw || !e.IsValid() {
		return raw
	}
	if utf8.Valid(raw) {
		return raw
	}
	res := textcodec.DecodeWireText(raw)
	if e == OutputEncodingAuto {
		if !res.Lossy && res.Encoding != "" {
			return []byte(res.Text)
		}
		return raw
	}
	return []byte(res.Text)
}

func (e OutputEncoding) DecoderFunc() func([]byte) []byte {
	if !e.IsValid() || e == OutputEncodingRaw {
		return nil
	}
	return e.DecodeBytes
}

// 按行缓冲解码，避免多字节 GBK/UTF-8 字符跨 SSH 帧拆分导致编码误判；raw/无效策略直接透传。
func (e OutputEncoding) WrapWriter(dst io.Writer) (io.Writer, func() error) {
	if dst == nil || !e.IsValid() || e == OutputEncodingRaw {
		return dst, func() error { return nil }
	}
	w := &outputDecodingWriter{dst: dst, enc: e}
	return w, w.Flush
}

type outputDecodingWriter struct {
	mu      sync.Mutex
	dst     io.Writer
	enc     OutputEncoding
	pending []byte
}

func (w *outputDecodingWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pending = append(w.pending, p...)
	for {
		nl := bytes.IndexByte(w.pending, '\n')
		if nl < 0 {
			break
		}
		line := w.pending[:nl+1]
		if err := w.writeDecodedLocked(line); err != nil {
			w.pending = w.pending[nl+1:]
			return 0, err
		}
		w.pending = w.pending[nl+1:]
	}
	if len(w.pending) >= maxOutputDecodeLineBytes {
		if err := w.flushOversizedLocked(); err != nil {
			return 0, err
		}
	}
	if len(w.pending) == 0 {
		w.pending = w.pending[:0]
	}
	return len(p), nil
}

func (w *outputDecodingWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.pending) == 0 {
		return nil
	}
	chunk := w.pending
	w.pending = nil
	return w.writeDecodedLocked(chunk)
}

func (w *outputDecodingWriter) flushOversizedLocked() error {
	if w.enc == OutputEncodingAuto && bytes.Contains(w.pending, []byte{0}) {
		chunk := w.pending
		w.pending = nil
		_, err := w.dst.Write(chunk)
		return err
	}
	if utf8.Valid(w.pending) {
		chunk := w.pending
		w.pending = nil
		_, err := w.dst.Write(chunk)
		return err
	}
	cut := textcodec.FindCleanDecodeSplit(w.pending)
	head := w.pending[:cut]
	tail := append([]byte(nil), w.pending[cut:]...)
	w.pending = tail
	return w.writeDecodedLocked(head)
}

func (w *outputDecodingWriter) writeDecodedLocked(raw []byte) error {
	decoded := w.enc.DecodeBytes(raw)
	if len(decoded) == 0 {
		return nil
	}
	_, err := w.dst.Write(decoded)
	return err
}
