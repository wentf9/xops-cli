package textcodec_test

import (
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"

	"github.com/wentf9/xops-cli/core/internal/foundation/textcodec"
)

func TestDecodeWireTextPrefixSuffixAndCleanSplit(t *testing.T) {
	if res := textcodec.DecodeWireText([]byte("hello 世界")); res.Text != "hello 世界" || res.Encoding != "" || res.Lossy {
		t.Fatalf("UTF-8 decode mismatch: %+v", res)
	}
	gbBytes, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte("你好世界"))
	if err != nil {
		t.Fatalf("encode GB18030: %v", err)
	}
	if res := textcodec.DecodeWireText(gbBytes); res.Text != "你好世界" || res.Encoding != textcodec.EncodingGB18030 || res.Lossy {
		t.Fatalf("GB18030 decode mismatch: %+v", res)
	}
	if res := textcodec.DecodeWireText([]byte{0x00, 0x81, 0xff}); !res.Lossy || res.Encoding != "" {
		t.Fatalf("binary NUL fallback mismatch: %+v", res)
	}
	utf8Raw := []byte("你好世界")
	if cut := textcodec.FindCleanDecodeSplit(utf8Raw[:len(utf8Raw)-1]); cut != len(utf8Raw)-3 {
		t.Fatalf("FindCleanDecodeSplit(UTF-8 split) = %d, want %d", cut, len(utf8Raw)-3)
	}
	if cut := textcodec.FindCleanDecodeSplit(gbBytes[:len(gbBytes)-1]); cut != len(gbBytes)-2 {
		t.Fatalf("FindCleanDecodeSplit(GBK split) = %d, want %d", cut, len(gbBytes)-2)
	}
	if res := textcodec.DecodeWirePrefix(utf8Raw[:len(utf8Raw)-1]); res.Text != "你好世" || res.Encoding != "" || res.Lossy {
		t.Fatalf("DecodeWirePrefix(UTF-8) = %+v", res)
	}
	if res := textcodec.DecodeWireSuffix(utf8Raw[1:]); res.Text != "好世界" || res.Encoding != "" || res.Lossy {
		t.Fatalf("DecodeWireSuffix(UTF-8) = %+v", res)
	}
}
