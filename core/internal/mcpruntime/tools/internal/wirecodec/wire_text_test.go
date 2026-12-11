package wirecodec_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"go.uber.org/goleak"
	"golang.org/x/text/encoding/simplifiedchinese"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
)

func mustEncodeGB18030(t *testing.T, s string) []byte {
	t.Helper()
	b, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte(s))
	if err != nil {
		t.Fatalf("GB18030 encode %q: %v", s, err)
	}
	return b
}

func TestDecodeWireText_UTF8GB18030AndBinaryFallback(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, sample := range []string{"", "hello world\n", "你好世界 🚀\r\n"} {
		res := wirecodec.DecodeWireText([]byte(sample))
		if res.Text != sample || res.Encoding != "" || res.Lossy {
			t.Fatalf("UTF-8 样本 %q 解码失配: %+v", sample, res)
		}
	}

	winText := "Microsoft Windows [版本 10.0.22631.4460]\r\n系统找不到指定的路径。扩展字：𠮷\r\n"
	gbBytes := mustEncodeGB18030(t, winText)
	if utf8.Valid(gbBytes) {
		t.Fatalf("测试前置失配：GB18030 字节不应恰好合法 UTF-8")
	}
	resGB := wirecodec.DecodeWireText(gbBytes)
	if resGB.Text != winText || resGB.Encoding != wirecodec.EncodingGB18030 || resGB.Lossy {
		t.Fatalf("GB18030 解码失配: got=%+v wantText=%q", resGB, winText)
	}
	if _, err := protocol.MarshalCanonical(map[string]any{"stdout": resGB.Text}); err != nil {
		t.Fatalf("MarshalCanonical 拒绝 GB18030 解码结果: %v", err)
	}

	binaryCases := [][]byte{
		append(mustEncodeGB18030(t, "中文"), 0x00, 'a'),
		{0x00, 0xFF, 0xFE, 0x01},
		{0xFF, 0xFE, 0x80, 0x81},
		mustEncodeGB18030(t, "中")[:1],
	}
	for i, raw := range binaryCases {
		res := wirecodec.DecodeWireText(raw)
		if !res.Lossy || res.Encoding != "" || !utf8.ValidString(res.Text) || !strings.ContainsRune(res.Text, utf8.RuneError) {
			t.Fatalf("二进制样本[%d] 期望有损退化且合法 UTF-8，实际=%+v", i, res)
		}
		if _, err := protocol.MarshalCanonical(map[string]any{"out": res.Text}); err != nil {
			t.Fatalf("MarshalCanonical 拒绝有损退化样本[%d]: %v", i, err)
		}
	}
}

func TestDecodeWirePrefixAndSuffix_UTF8FirstAndGB18030RedTeam(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertEvenTruncatedUTF8NeverMojibakes(t)
	assertGB18030PrefixSuffixAndFourByteSplits(t)
	assertStrayBytesNeverSilentlyStripped(t)
}

func assertEvenTruncatedUTF8NeverMojibakes(t *testing.T) {
	t.Helper()
	for _, line := range []string{"你好世界\n", "成功输出\n", "版本信息\n", "任务完成\n", "系统正常\n"} {
		stream := bytes.Repeat([]byte(line), 500)
		pref := wirecodec.DecodeWirePrefix(stream[:1024])
		if pref.Encoding != "" || pref.Lossy || !utf8.ValidString(pref.Text) || !strings.Contains(pref.Text, line) {
			t.Fatalf("UTF-8 前缀 1024B 截断(%q) 误译或失真: enc=%q lossy=%v", line, pref.Encoding, pref.Lossy)
		}
		suf := wirecodec.DecodeWireSuffix(stream[len(stream)-4100:])
		if suf.Encoding != "" || suf.Lossy || !utf8.ValidString(suf.Text) || !strings.Contains(suf.Text, line) {
			t.Fatalf("UTF-8 尾部 4100B 截断(%q) 误译或失真: enc=%q lossy=%v", line, suf.Encoding, suf.Lossy)
		}
	}
	assertEmojiAndSingleRuneUTF8Splits(t)
}

func assertEmojiAndSingleRuneUTF8Splits(t *testing.T) {
	t.Helper()
	emoji := []byte("hi🚀")
	for _, cut := range []int{4, 5} {
		p := wirecodec.DecodeWirePrefix(emoji[:cut])
		if p.Text != "hi" || p.Encoding != "" || p.Lossy {
			t.Fatalf("DecodeWirePrefix(hi🚀[:%d]) 失配: %+v", cut, p)
		}
	}
	suffixCases := []struct {
		raw  []byte
		want string
	}{
		{[]byte("🚀你好\n")[2:], "你好\n"},
		{[]byte("中\n")[2:], "\n"},
		{[]byte("𠮷\n")[1:], "\n"},
	}
	for _, tc := range suffixCases {
		if s := wirecodec.DecodeWireSuffix(tc.raw); s.Text != tc.want || s.Encoding != "" || s.Lossy {
			t.Fatalf("DecodeWireSuffix(%x) 失配: got=%+v want=%q", tc.raw, s, tc.want)
		}
	}
}

func assertGB18030PrefixSuffixAndFourByteSplits(t *testing.T) {
	t.Helper()
	beiOK := mustEncodeGB18030(t, "北ok\n")
	if res := wirecodec.DecodeWireSuffix(beiOK); res.Text != "北ok\n" || res.Encoding != wirecodec.EncodingGB18030 || res.Lossy {
		t.Fatalf("DecodeWireSuffix(北ok\\n) 不得吞掉首汉字: %+v", res)
	}
	gbSrc := mustEncodeGB18030(t, "中文头部\n命令输出\n中文尾部")
	if p := wirecodec.DecodeWirePrefix(gbSrc[:len(gbSrc)-1]); p.Text != "中文头部\n命令输出\n中文尾" || p.Encoding != wirecodec.EncodingGB18030 || p.Lossy {
		t.Fatalf("DecodeWirePrefix(GBK 断尾) 失配: %+v", p)
	}
	if s := wirecodec.DecodeWireSuffix(gbSrc[1:]); s.Text != "文头部\n命令输出\n中文尾部" || s.Encoding != wirecodec.EncodingGB18030 || s.Lossy {
		t.Fatalf("DecodeWireSuffix(GBK 断头) 失配: %+v", s)
	}
	assertFourByteGB18030Splits(t)
}

func assertFourByteGB18030Splits(t *testing.T) {
	t.Helper()
	gb4Pref := mustEncodeGB18030(t, "中文𠮷")
	for _, drop := range []int{1, 2, 3} {
		p := wirecodec.DecodeWirePrefix(gb4Pref[:len(gb4Pref)-drop])
		if p.Text != "中文" || p.Encoding != wirecodec.EncodingGB18030 || p.Lossy {
			t.Fatalf("DecodeWirePrefix(中文𠮷 drop=%d) 失配: %+v", drop, p)
		}
	}
	gb4Suf := mustEncodeGB18030(t, "𠮷结束\n")
	for _, skip := range []int{1, 2} {
		s := wirecodec.DecodeWireSuffix(gb4Suf[skip:])
		if s.Text != "结束\n" || s.Encoding != wirecodec.EncodingGB18030 || s.Lossy {
			t.Fatalf("DecodeWireSuffix(𠮷结束\\n[%d:]) 失配（禁止出现幻影数字）: %+v", skip, s)
		}
	}
	hiGB4 := append([]byte("hi"), mustEncodeGB18030(t, "𠮷")[:2]...)
	if p := wirecodec.DecodeWirePrefix(hiGB4); p.Text != "hi" || p.Encoding != wirecodec.EncodingGB18030 || p.Lossy {
		t.Fatalf("DecodeWirePrefix(hi+𠮷[:2]) 失配: %+v", p)
	}
}

func assertStrayBytesNeverSilentlyStripped(t *testing.T) {
	t.Helper()
	if p := wirecodec.DecodeWirePrefix([]byte("你好\x81")); !p.Lossy || p.Encoding != "" || p.Text != "你好\uFFFD" {
		t.Fatalf("DecodeWirePrefix(你好\\x81) 必须有损退化，实际=%+v", p)
	}
	if p := wirecodec.DecodeWirePrefix([]byte{'a', 'b', 'c', 0xFF, 0xFE}); !p.Lossy || !utf8.ValidString(p.Text) {
		t.Fatalf("非法二进制末尾不应误判为无损: %+v", p)
	}
	if s := wirecodec.DecodeWireSuffix([]byte{0xFF, 'a', 'b', 'c'}); !s.Lossy || !utf8.ValidString(s.Text) {
		t.Fatalf("非法二进制开头不应误判为无损: %+v", s)
	}
	if s := wirecodec.DecodeWireSuffix(append([]byte{0x34, 0xB2, 0x35}, []byte("你好")...)); !s.Lossy || s.Encoding != "" {
		t.Fatalf("多字节 UTF-8 前接杂字节不应误标 gb18030: %+v", s)
	}
}

func TestValidateSliceAndCapUTF8Lines(t *testing.T) {
	defer goleak.VerifyNone(t)

	s, e, hasRange, err := wirecodec.ValidateFileReadLines(algebraic.Some(2), algebraic.Some(3))
	if err != nil || !hasRange || s != 2 || e != 3 {
		t.Fatalf("ValidateFileReadLines 正常区间失配: (%d,%d,%v,%v)", s, e, hasRange, err)
	}
	for _, tc := range [][2]algebraic.Option[int]{
		{algebraic.Some(0), algebraic.None[int]()},
		{algebraic.None[int](), algebraic.Some(0)},
		{algebraic.Some(5), algebraic.Some(2)},
	} {
		if _, _, _, err := wirecodec.ValidateFileReadLines(tc[0], tc[1]); !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("非法行号区间 %+v 期望 ErrInvalidParams，实际=%v", tc, err)
		}
	}

	sl := wirecodec.SliceUTF8Lines("l1\r\nl2\r\nl3\r\nl4\n", 2, 3, true, true)
	if sl.TotalLines != 4 || sl.ReturnedStartLine != 2 || sl.ReturnedEndLine != 3 || !sl.Truncated || sl.Content != "2: l2\n3: l3" {
		t.Fatalf("SliceUTF8Lines 结果失配: %+v", sl)
	}
	over := wirecodec.SliceUTF8Lines("a\nb\n", 10, 20, true, false)
	if over.TotalLines != 2 || over.ReturnedStartLine != 0 || over.ReturnedEndLine != 0 || !over.Truncated || over.Content != "" {
		t.Fatalf("越界行号切片结果失配: %+v", over)
	}

	cjkFull := wirecodec.SliceUTF8Lines("你好\n世界\n", 0, 0, false, false)
	cap4 := wirecodec.CapUTF8LinesResult(cjkFull, 4)
	if cap4.Content != "你" || cap4.ReturnedStartLine != 1 || cap4.ReturnedEndLine != 1 || !cap4.Truncated {
		t.Fatalf("CapUTF8LinesResult(4B) 失配: %+v", cap4)
	}
	cap1 := wirecodec.CapUTF8LinesResult(wirecodec.SliceUTF8Lines("你好", 0, 0, false, false), 1)
	if cap1.Content != "" || cap1.ReturnedStartLine != 0 || cap1.ReturnedEndLine != 0 || !cap1.Truncated {
		t.Fatalf("CapUTF8LinesResult(1B) 失配: %+v", cap1)
	}
	midSlice := wirecodec.SliceUTF8Lines("a\nb\nc\n", 2, 3, true, false)
	capMid := wirecodec.CapUTF8LinesResult(midSlice, 2)
	if capMid.Content != "b\n" || capMid.ReturnedStartLine != 2 || capMid.ReturnedEndLine != 2 || !capMid.Truncated {
		t.Fatalf("CapUTF8LinesResult(中段 2B) 失配: %+v", capMid)
	}
}
