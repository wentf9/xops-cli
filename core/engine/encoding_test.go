package engine_test

import (
	"bytes"
	"errors"
	"testing"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/engine"
)

func TestOutputEncodingParseAndDecode(t *testing.T) {
	var zero engine.OutputEncoding
	if zero.IsValid() || !zero.IsZero() || zero.String() != "invalid" {
		t.Fatalf("零值状态异常: valid=%v zero=%v str=%q", zero.IsValid(), zero.IsZero(), zero.String())
	}
	for _, tc := range []struct {
		in   string
		want engine.OutputEncoding
		str  string
	}{
		{"auto", engine.OutputEncodingAuto, "auto"},
		{"UTF8", engine.OutputEncodingUTF8, "utf8"},
		{"utf-8", engine.OutputEncodingUTF8, "utf8"},
		{"raw", engine.OutputEncodingRaw, "raw"},
	} {
		got, err := engine.ParseOutputEncoding(tc.in)
		if err != nil || got != tc.want || got.String() != tc.str || !got.IsValid() {
			t.Fatalf("ParseOutputEncoding(%q) = (%v, %v), want %v", tc.in, got, err, tc.want)
		}
	}
	if _, err := engine.ParseOutputEncoding("latin1"); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("非法编码期望 ErrInvalidRequest，实际=%v", err)
	}

	gbkVersionWord := []byte{0xB0, 0xE6, 0xB1, 0xBE}
	gbkVer := append(append([]byte("Microsoft Windows ["), gbkVersionWord...), []byte(" 10.0]\r\n")...)
	wantUTF8 := "Microsoft Windows [版本 10.0]\r\n"

	if got := string(engine.OutputEncodingAuto.DecodeBytes(gbkVer)); got != wantUTF8 {
		t.Fatalf("auto 解码 GBK 失败: got=%q want=%q", got, wantUTF8)
	}
	if got := string(engine.OutputEncodingUTF8.DecodeBytes(gbkVer)); got != wantUTF8 {
		t.Fatalf("utf8 解码 GBK 失败: got=%q want=%q", got, wantUTF8)
	}
	if got := engine.OutputEncodingRaw.DecodeBytes(gbkVer); !bytes.Equal(got, gbkVer) {
		t.Fatalf("raw 必须零修改保留原字节: got=%x want=%x", got, gbkVer)
	}

	binPayload := []byte{0x89, 'P', 'N', 'G', 0x00, 0xFF, 0xFE}
	if got := engine.OutputEncodingAuto.DecodeBytes(binPayload); !bytes.Equal(got, binPayload) {
		t.Fatalf("auto 对二进制流必须原样透传: got=%x want=%x", got, binPayload)
	}
	if got := engine.OutputEncodingUTF8.DecodeBytes(binPayload); !utf8.Valid(got) {
		t.Fatalf("utf8 输出必须为合法 UTF-8: got=%x", got)
	}
}

func TestWrapOutputDecodingWriter_SplitGBKAcrossChunks(t *testing.T) {
	var dst bytes.Buffer
	w, flush := engine.OutputEncodingAuto.WrapWriter(&dst)
	chunks := [][]byte{
		[]byte("Windows ["),
		{0xB0},
		{0xE6, 0xB1},
		{0xBE, ']', '\r', '\n'},
		{0xB0, 0xE6},
	}
	for _, c := range chunks {
		n, err := w.Write(c)
		if err != nil || n != len(c) {
			t.Fatalf("Write(%x): n=%d err=%v", c, n, err)
		}
	}
	if err := flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	want := "Windows [版本]\r\n版"
	if dst.String() != want {
		t.Fatalf("跨帧 GBK 解码失配: got=%q want=%q", dst.String(), want)
	}
}
