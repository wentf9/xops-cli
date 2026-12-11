package interact

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/ports"
)

func TestStripPromptNavEscapes(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain_ascii", "secret123", "secret123"},
		{"csi_arrows", "\x1b[A\x1b[Byes\x1b[C\x1b[D", "yes"},
		{"csi_modified_and_tilde", "p@\x1b[1;5Dss\x1b[3~w0\x1b[5~rd\x1b[H\x1b[F", "p@ssw0rd"},
		{"ss3_arrows_and_home_end", "\x1bOA\x1bOBok\x1bOC\x1bOD\x1bOH\x1bOF", "ok"},
		{"only_arrows", "\x1b[A\x1b[B\x1b[C\x1b[D", ""},
		{"incomplete_esc_preserved", "abc\x1b[", "abc\x1b["},
		{"utf8_with_arrows", "密码\x1b[D口令\x1b[C", "密码口令"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			buf := []byte(tc.in)
			got := stripPromptNavEscapes(buf)
			if string(got) != tc.want {
				t.Fatalf("stripPromptNavEscapes(%q) = %q, want %q", tc.in, string(got), tc.want)
			}
			for idx := len(got); idx < len(buf); idx++ {
				if buf[idx] != 0 {
					t.Fatalf("尾部字节 [%d] 未清零: got=%#x", idx, buf[idx])
				}
			}
		})
	}
}

func TestUTF16LineDecoder_SurrogatesChunksAndBoundaries(t *testing.T) {
	t.Run("bmp_chinese_and_crlf", verifyUTF16BMPChineseAndCRLF)
	t.Run("surrogate_pair_split_across_chunks", verifyUTF16SurrogateSplit)
	t.Run("crlf_split_across_chunks_and_bare_cr", verifyUTF16CRLFSplitAndBareCR)
	t.Run("unpaired_surrogates_and_eof", verifyUTF16UnpairedAndEOF)
	t.Run("max_bytes_limit_and_wipe", verifyUTF16MaxBytesAndWipe)
}

func verifyUTF16BMPChineseAndCRLF(t *testing.T) {
	dec := newUTF16LineDecoder(64)
	units := utf16.Encode([]rune("你好世界\r\n"))
	done, tooLong := dec.consumeChunk(units, false)
	if !done || tooLong {
		t.Fatalf("consumeChunk = (done=%v, tooLong=%v), want (true, false)", done, tooLong)
	}
	if got := string(dec.takeBytes()); got != "你好世界" {
		t.Fatalf("decoded = %q, want %q", got, "你好世界")
	}
}

func verifyUTF16SurrogateSplit(t *testing.T) {
	dec := newUTF16LineDecoder(64)
	all := utf16.Encode([]rune("a😀𠮷b\r\n"))
	done, tooLong := dec.consumeChunk(all[:2], true)
	if done || tooLong {
		t.Fatalf("首块 = (done=%v, tooLong=%v), want (false, false)", done, tooLong)
	}
	done, tooLong = dec.consumeChunk(all[2:], false)
	if !done || tooLong {
		t.Fatalf("次块 = (done=%v, tooLong=%v), want (true, false)", done, tooLong)
	}
	if got := string(dec.takeBytes()); got != "a😀𠮷b" {
		t.Fatalf("跨块代理对解码 = %q, want %q", got, "a😀𠮷b")
	}
}

func verifyUTF16CRLFSplitAndBareCR(t *testing.T) {
	dec := newUTF16LineDecoder(64)
	done, tooLong := dec.consumeChunk([]uint16{'o', 'k', '\r'}, true)
	if done || tooLong {
		t.Fatalf("跨块 CR 首块应等待后续 LF: done=%v tooLong=%v", done, tooLong)
	}
	done, tooLong = dec.consumeChunk([]uint16{'\n'}, false)
	if !done || tooLong || string(dec.takeBytes()) != "ok" {
		t.Fatalf("跨块 CRLF 完成异常: done=%v tooLong=%v", done, tooLong)
	}

	decBare := newUTF16LineDecoder(64)
	done, tooLong = decBare.consumeChunk([]uint16{'y', 'e', 's', '\r'}, false)
	if !done || tooLong || string(decBare.takeBytes()) != "yes" {
		t.Fatalf("裸 CR 终止异常: done=%v tooLong=%v", done, tooLong)
	}
}

func verifyUTF16UnpairedAndEOF(t *testing.T) {
	dec := newUTF16LineDecoder(64)
	done, tooLong := dec.consumeChunk([]uint16{0xD83D, 'x', 0xDE00, 0xD83D}, false)
	if done || tooLong {
		t.Fatalf("consumeChunk = (done=%v, tooLong=%v), want (false, false)", done, tooLong)
	}
	out, eofTooLong := dec.finishEOF()
	if eofTooLong {
		t.Fatal("finishEOF 不应超限")
	}
	want := string([]rune{utf8.RuneError, 'x', utf8.RuneError, utf8.RuneError})
	if string(out) != want {
		t.Fatalf("孤立代理对解码 = %q, want %q", string(out), want)
	}
}

func verifyUTF16MaxBytesAndWipe(t *testing.T) {
	decSame := newUTF16LineDecoder(4)
	done, tooLong := decSame.consumeChunk(utf16.Encode([]rune("abcde\r\n")), false)
	if !done || !tooLong {
		t.Fatalf("同块超限期望 (done=true, tooLong=true), got (%v, %v)", done, tooLong)
	}

	decSplit := newUTF16LineDecoder(4)
	done, tooLong = decSplit.consumeChunk(utf16.Encode([]rune("abcde")), true)
	if done || !tooLong {
		t.Fatalf("无行结束符超限期望 (done=false, tooLong=true), got (%v, %v)", done, tooLong)
	}

	decWipe := newUTF16LineDecoder(32)
	if cap(decWipe.out) != 32 {
		t.Fatalf("newUTF16LineDecoder(32) 应预分配容量 32，实际=%d", cap(decWipe.out))
	}
	backing := decWipe.out[:cap(decWipe.out)]
	backing[24] = 0xAA
	backing[31] = 0x55
	_, _ = decWipe.consumeChunk(utf16.Encode([]rune("secretPassphrase123")), true)
	_, _ = decWipe.consumeChunk([]uint16{0xD83D}, true)
	if len(decWipe.out) == 0 || &decWipe.out[0] != &backing[0] {
		t.Fatal("consumeChunk 期间发生堆扩容重分配，可能遗弃未零化口令前缀")
	}
	if cap(decWipe.out) != 32 {
		t.Fatalf("consumeChunk 后容量变化: got=%d want=32", cap(decWipe.out))
	}
	decWipe.wipe()
	if !bytes.Equal(backing, make([]byte, 32)) || decWipe.hasHigh || decWipe.pendingHigh != 0 {
		t.Fatalf("wipe 未彻底清零全容量底层缓冲与代理状态: buf=%x hasHigh=%v high=%#x", backing, decWipe.hasHigh, decWipe.pendingHigh)
	}
}

type partialThenErrReader struct {
	data    []byte
	pos     int
	err     error
	onAfter func()
}

func (r *partialThenErrReader) Read(p []byte) (int, error) {
	if r.pos < len(r.data) {
		n := copy(p, r.data[r.pos:])
		r.pos += n
		if r.pos == len(r.data) && r.onAfter != nil {
			r.onAfter()
		}
		return n, nil
	}
	return 0, r.err
}

func TestReadBoundedStreamLine_FixedCapAndZeroingOnErrorCancel(t *testing.T) {
	t.Run("preallocated_fixed_cap_no_realloc", verifyStreamFixedCapNoRealloc)
	t.Run("cancel_wipes_full_cap", verifyStreamCancelWipesFullCap)
	t.Run("read_err_wipes_full_cap", verifyStreamReadErrWipesFullCap)
	t.Run("overflow_and_eof_wipe_full_cap", verifyStreamOverflowAndEOFWipe)
}

func verifyStreamFixedCapNoRealloc(t *testing.T) {
	got, err := readBoundedStreamLine(context.Background(), strings.NewReader("stream-secret\n"), nil)
	if err != nil {
		t.Fatalf("readBoundedStreamLine 失败: %v", err)
	}
	if string(got) != "stream-secret" {
		t.Fatalf("读取结果 = %q, want %q", string(got), "stream-secret")
	}
	if cap(got) != maxPromptLineBytes {
		t.Fatalf("返回缓冲容量 = %d, want %d（零扩容预分配）", cap(got), maxPromptLineBytes)
	}
}

func verifyStreamCancelWipesFullCap(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src := &partialThenErrReader{
		data:    []byte("secret-prefix"),
		err:     io.EOF,
		onAfter: cancel,
	}
	backing := make([]byte, maxPromptLineBytes)
	backing[maxPromptLineBytes-1] = 0xAA
	if _, err := readBoundedStreamLineBuf(ctx, src, nil, backing[:0]); !errors.Is(err, context.Canceled) {
		t.Fatalf("取消读取期望 context.Canceled, got=%v", err)
	}
	if !bytes.Equal(backing, make([]byte, maxPromptLineBytes)) {
		t.Fatal("取消后未彻底清零全容量底层缓冲")
	}
}

func verifyStreamReadErrWipesFullCap(t *testing.T) {
	backing := make([]byte, maxPromptLineBytes)
	backing[maxPromptLineBytes-1] = 0x55
	srcErr := &partialThenErrReader{data: []byte("partial"), err: io.ErrUnexpectedEOF}
	if _, err := readBoundedStreamLineBuf(context.Background(), srcErr, nil, backing[:0]); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("读错误期望 ErrUnexpectedEOF, got=%v", err)
	}
	if !bytes.Equal(backing, make([]byte, maxPromptLineBytes)) {
		t.Fatal("读错误后未彻底清零全容量底层缓冲")
	}
}

func verifyStreamOverflowAndEOFWipe(t *testing.T) {
	backing := make([]byte, maxPromptLineBytes)
	backing[maxPromptLineBytes-1] = 0x66
	over := strings.NewReader(strings.Repeat("z", maxPromptLineBytes+6) + "\nnext\n")
	if _, err := readBoundedStreamLineBuf(context.Background(), over, nil, backing[:0]); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("超长流期望 ErrLimitExceeded, got=%v", err)
	}
	if !bytes.Equal(backing, make([]byte, maxPromptLineBytes)) {
		t.Fatal("超长拒绝后未彻底清零全容量底层缓冲")
	}
	next, err := readBoundedStreamLine(context.Background(), over, nil)
	if err != nil || string(next) != "next" {
		t.Fatalf("超长排空后下一行 = (%q, %v), want (next, nil)", string(next), err)
	}

	backing[0] = 0x77
	backing[maxPromptLineBytes-1] = 0x88
	if _, err := readBoundedStreamLineBuf(context.Background(), strings.NewReader(""), nil, backing[:0]); !errors.Is(err, ports.ErrInteractionCanceled) {
		t.Fatalf("空 EOF 期望 ErrInteractionCanceled, got=%v", err)
	}
	if !bytes.Equal(backing, make([]byte, maxPromptLineBytes)) {
		t.Fatal("空 EOF 后未彻底清零全容量底层缓冲")
	}
}
