package lineedit_test

import (
	"slices"
	"testing"
	"unicode"

	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
)

func FuzzLineEditVTParser(f *testing.F) {
	seeds := [][]byte{
		[]byte("ls -la\r"),
		[]byte("get \xe4\xb8\xad\xe6\x96\x87.txt\n"),
		[]byte("\x1b[A\x1b[B\x1b[C\x1b[D\x1b[H\x1b[F\x1b[3~\x1b[1;5C\x1b[1;5D"),
		[]byte("\x1b\x1b[A\x1b\x1b[D\x1b\x1b\x1b[B"),
		[]byte("\x1bOA\x1bOB\x1bOC\x1bOD\x1bOH\x1bOF"),
		[]byte("\x1b[200~hello\nworld\r\n!rm -rf /\x1b[201~"),
		[]byte("\x1b]0;evil-title\x07\x1b[31mred\x1b[0m"),
		[]byte("\xc2\x9b31m8bit-csi\xc2\x9d0;title\xc2\x9c\xe2\x80\xaefake.txt"),
		[]byte("\x1b[999999999999999999999999999999999999999999999999999999999999999999999999m"),
		{0xff, 0xfe, 0x80, 0xc0, 0xe0, 0x1b, 0x1b, 0x00, 0x7f},
		[]byte("e\u0301\U0001f468\u200d\U0001f4bb"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		assertVTParserInvariants(t, data)
		assertSanitizeAndWidthInvariants(t, data)
	})
}

func assertVTParserInvariants(t *testing.T, data []byte) {
	t.Helper()
	var p1 lineedit.VTParser
	whole := append(p1.Feed(data), p1.Flush()...)

	var p2 lineedit.VTParser
	var streamed []lineedit.Event
	for i := range data {
		evs := p2.Feed(data[i : i+1])
		for _, ev := range evs {
			if ev.Kind == lineedit.EventInvalid {
				t.Fatalf("解码出非法 EventInvalid: data=%x", data)
			}
		}
		streamed = append(streamed, evs...)
	}
	streamed = append(streamed, p2.Flush()...)
	if !slices.Equal(whole, streamed) {
		t.Fatalf("整块喂入与逐字节喂入事件不一致: data=%x whole=%+v streamed=%+v", data, whole, streamed)
	}
}

func assertSanitizeAndWidthInvariants(t *testing.T, data []byte) {
	t.Helper()
	clean := lineedit.SanitizeDisplay(string(data))
	for _, r := range clean {
		if isForbiddenSanitizedRune(r) {
			t.Fatalf("SanitizeDisplay 泄漏不安全字符 U+%04X: clean=%q", r, clean)
		}
	}
	if w := lineedit.StringWidth(clean); w < 0 {
		t.Fatalf("StringWidth 返回负值: %d", w)
	}
}

func isForbiddenSanitizedRune(r rune) bool {
	return r <= 0x1f || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Cf, r)
}
