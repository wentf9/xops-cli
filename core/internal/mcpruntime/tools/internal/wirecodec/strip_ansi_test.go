package wirecodec_test

import (
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"errors"
	"testing"
	"unicode/utf8"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
)

func TestStripANSI(t *testing.T) {
	defer goleak.VerifyNone(t)
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain_fast_path", "hello\tworld\r\nline2\n", "hello\tworld\r\nline2\n"},
		{"sgr_colors", "\x1b[1;32mOK\x1b[0m: \x1b[31merr\x1b[m\n", "OK: err\n"},
		{"ubuntu_osc_3008", "\x1b]3008;start=id1;user=ops\x1b\\ops@host:~$ \x1b]3008;end=id1\x1b\\ls\n", "ops@host:~$ ls\n"},
		{"conpty_clutter", "\x1b[?25l\x1b[2J\x1b[H\x1b]0;C:\\Windows\\System32\\cmd.exe\x07Microsoft Windows\r\n\x1b[?9001h\x1b[?25h", "Microsoft Windows\r\n"},
		{"utf8_preserved_with_ansi", "\x1b[36m部署成功 🚀 中文测试\x1b[0m\n", "部署成功 🚀 中文测试\n"},
		{"utf8_inside_osc_title", "\x1b]0;中文窗口标题🚀\x07hello\n", "hello\n"},
		{"two_byte_and_nf_esc", "\x1b(B\x1b)0\x1b=hello\x1b>\x1b7\x1b8world", "helloworld"},
		{"dcs_sequence", "\x1bP+q544e\x1b\\after-dcs", "after-dcs"},
		{"c0_and_del_clutter", "a\x00\x07\x08\x0e\x0f\x7fb\t\r\n", "ab\t\r\n"},
		{"truncated_sequences", "keep\x1b[31;1", "keep"},
		{"truncated_osc", "keep\x1b]0;unterminated", "keep"},
		{"interrupted_csi_then_csi", "\x1b[31\x1b[32mgreen\x1b[0m", "green"},
		{"broken_esc_before_utf8", "\x1b中文\n", "中文\n"},
		{"broken_csi_before_utf8", "\x1b[31中文\n", "中文\n"},
		{"broken_nf_before_utf8", "\x1b(中文\n", "中文\n"},
		{"broken_osc_esc_before_utf8", "\x1b]0;title\x1b中文\n", "中文\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := wirecodec.StripANSI(tc.in)
			if got != tc.want {
				t.Fatalf("StripANSI(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if utf8.ValidString(tc.in) && !utf8.ValidString(got) {
				t.Fatalf("合法 UTF-8 输入经 StripANSI 后产生非法 UTF-8: %q", got)
			}
		})
	}
}

func TestValidatePTYWaitMS(t *testing.T) {
	defer goleak.VerifyNone(t)
	if ms, ok, err := wirecodec.ValidatePTYWaitMS(algebraic.None[int]()); err != nil || ok || ms != 0 {
		t.Fatalf("缺省 wait_ms 期望 (0,false,nil)，实际 (%d,%v,%v)", ms, ok, err)
	}
	for _, valid := range []int{1, 250, 30000} {
		ms, ok, err := wirecodec.ValidatePTYWaitMS(algebraic.Some(valid))
		if err != nil || !ok || ms != valid {
			t.Fatalf("合法 wait_ms=%d 期望通过，实际 (%d,%v,%v)", valid, ms, ok, err)
		}
	}
	for _, bad := range []int{-100, 0, 30001, 60000} {
		if _, _, err := wirecodec.ValidatePTYWaitMS(algebraic.Some(bad)); !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("越界 wait_ms=%d 期望 ErrInvalidParams，实际=%v", bad, err)
		}
	}
}

func TestValidatePTYIdleMS(t *testing.T) {
	defer goleak.VerifyNone(t)
	validCases := []struct {
		name            string
		idle            algebraic.Option[int]
		hasWaitMS       bool
		defaultForWrite bool
		waitMS          int
		want            int
	}{
		{"read_no_wait", algebraic.None[int](), false, false, 0, 0},
		{"read_with_wait", algebraic.None[int](), true, false, 500, 0},
		{"write_no_wait", algebraic.None[int](), false, true, 0, 0},
		{"write_default_cap", algebraic.None[int](), true, true, 500, wirecodec.DefaultPTYWriteIdleMS},
		{"write_default_clamped", algebraic.None[int](), true, true, 35, 35},
		{"explicit_zero", algebraic.Some(0), true, false, 1000, 0},
		{"explicit_one", algebraic.Some(1), true, false, 1000, 1},
		{"explicit_mid", algebraic.Some(150), true, false, 1000, 150},
		{"explicit_max", algebraic.Some(wirecodec.MaxPTYIdleMS), true, false, 1000, wirecodec.MaxPTYIdleMS},
	}
	for _, tc := range validCases {
		got, err := wirecodec.ValidatePTYIdleMS(tc.idle, tc.hasWaitMS, tc.defaultForWrite, tc.waitMS)
		if err != nil || got != tc.want {
			t.Fatalf("%s: got (%d, %v), want (%d, nil)", tc.name, got, err, tc.want)
		}
	}

	invalidCases := []struct {
		name      string
		idle      int
		hasWaitMS bool
	}{
		{"missing_wait_zero", 0, false},
		{"missing_wait_pos", 100, false},
		{"neg_one", -1, true},
		{"neg_hundred", -100, true},
		{"over_max", wirecodec.MaxPTYIdleMS + 1, true},
		{"way_over_max", 30000, true},
	}
	for _, tc := range invalidCases {
		if _, err := wirecodec.ValidatePTYIdleMS(algebraic.Some(tc.idle), tc.hasWaitMS, true, 1000); !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("%s: 期望 ErrInvalidParams，实际=%v", tc.name, err)
		}
	}
}

func decodeStructuredMap(t *testing.T, fn func() (protocol.CallToolResult, error)) map[string]any {
	t.Helper()
	res, err := fn()
	if err != nil {
		t.Fatalf("编码结果失败: %v", err)
	}
	var m map[string]any
	if uErr := jsonv2.Unmarshal(res.StructuredContent, &m); uErr != nil {
		t.Fatalf("Unmarshal StructuredContent 失败: %v", uErr)
	}
	return m
}

func TestEncodePTYReadResult_AndTimeout(t *testing.T) {
	defer goleak.VerifyNone(t)

	rawANSI := []byte("\x1b[32mhello 中文\x1b[0m\r\n")
	m1 := decodeStructuredMap(t, func() (protocol.CallToolResult, error) {
		return wirecodec.EncodePTYReadResult(rawANSI, false, 0, true, false)
	})
	if m1["data"] != "hello 中文\r\n" || m1["is_utf8"] != true {
		t.Fatalf("strip_ansi 结果失配: %+v", m1)
	}
	if _, hasB64 := m1["data_b64"]; hasB64 {
		t.Fatalf("UTF-8 且未传 include_b64 时必须省略 data_b64: %+v", m1)
	}

	m2 := decodeStructuredMap(t, func() (protocol.CallToolResult, error) {
		return wirecodec.EncodePTYReadResult(rawANSI, false, 5, true, true)
	})
	if m2["data"] != "hello 中文\r\n" || m2["data_b64"] != base64.StdEncoding.EncodeToString(rawANSI) {
		t.Fatalf("strip_ansi 绝不可篡改 data_b64: %+v", m2)
	}

	rawBin := []byte{0x00, 0xff, 0xfe, 0x80}
	m3 := decodeStructuredMap(t, func() (protocol.CallToolResult, error) {
		return wirecodec.EncodePTYReadResult(rawBin, false, 0, false, false)
	})
	if m3["is_utf8"] != false || m3["lossy"] != true || m3["data_b64"] != base64.StdEncoding.EncodeToString(rawBin) {
		t.Fatalf("二进制 PTY 输出结果失配: %+v", m3)
	}

	splitUTF8 := []byte("你好")[:4]
	m4 := decodeStructuredMap(t, func() (protocol.CallToolResult, error) {
		return wirecodec.EncodePTYReadResult(splitUTF8, false, 0, false, false)
	})
	if m4["data"] != "你" || m4["is_utf8"] != false || m4["data_b64"] != base64.StdEncoding.EncodeToString(splitUTF8) {
		t.Fatalf("截断 UTF-8 边缘契约失配: %+v", m4)
	}

	mT := decodeStructuredMap(t, wirecodec.EncodePTYReadTimeoutResult)
	if mT["data"] != "" || mT["eof"] != false || mT["timed_out"] != true || mT["dropped_bytes"] != float64(0) {
		t.Fatalf("wait_ms 超时响应失配: %+v", mT)
	}
}

func TestEncodePTYReadResult_SplitUTF8LosslessAndGB18030(t *testing.T) {
	defer goleak.VerifyNone(t)

	full := []byte("你好")
	chunk1, chunk2 := full[:4], full[4:]
	m1 := decodeStructuredMap(t, func() (protocol.CallToolResult, error) {
		return wirecodec.EncodePTYReadResult(chunk1, false, 0, false, false)
	})
	m2 := decodeStructuredMap(t, func() (protocol.CallToolResult, error) {
		return wirecodec.EncodePTYReadResult(chunk2, false, 0, false, false)
	})
	if m1["is_utf8"] != false || m1["data"] != "你" || m2["is_utf8"] != false {
		t.Fatalf("跨分片 UTF-8 状态失配: m1=%+v m2=%+v", m1, m2)
	}
	b1, err1 := base64.StdEncoding.DecodeString(m1["data_b64"].(string))
	b2, err2 := base64.StdEncoding.DecodeString(m2["data_b64"].(string))
	if err1 != nil || err2 != nil || string(append(b1, b2...)) != "你好" {
		t.Fatalf("跨分片 data_b64 拼接未还原原始 UTF-8: err1=%v err2=%v got=%q", err1, err2, append(b1, b2...))
	}

	gbkRaw := mustEncodeGB18030(t, "\x1b[32m版本测试\r\n\x1b[0m")
	mg := decodeStructuredMap(t, func() (protocol.CallToolResult, error) {
		return wirecodec.EncodePTYReadResult(gbkRaw, false, 0, true, false)
	})
	if mg["is_utf8"] != false || mg["encoding"] != wirecodec.EncodingGB18030 || mg["data"] != "版本测试\r\n" {
		t.Fatalf("GB18030 ConPTY 解码或剥离失配: %+v", mg)
	}
	if _, hasLossy := mg["lossy"]; hasLossy {
		t.Fatalf("无损 GB18030 不得设置 lossy: %+v", mg)
	}
	if mg["data_b64"] != base64.StdEncoding.EncodeToString(gbkRaw) {
		t.Fatalf("GB18030 ConPTY 必须附带未剥离原始 data_b64: %+v", mg)
	}
}
