package secret

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

var (
	_ fmt.Stringer   = EphemeralBox{}
	_ fmt.GoStringer = EphemeralBox{}
)

type seqEntropyReader struct{ next byte }

func (r *seqEntropyReader) Read(p []byte) (int, error) {
	for i := range p {
		r.next++
		p[i] = r.next
	}
	return len(p), nil
}

type failingEntropyReader struct{}

func (failingEntropyReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestEphemeralBox_SealOpenWipeAndTamper(t *testing.T) {
	rng := &seqEntropyReader{}
	samples := []string{"", "s", "sudo-pass-short", strings.Repeat("long-secret-block-0123456789-", 4)}
	for _, want := range samples {
		sealed := mustSealSample(t, rng, want)
		assertEphemeralRedactionAndEarlyWipe(t, sealed, want)
		assertEphemeralTamperAndWipe(t, sealed)
	}
}

func mustSealSample(t *testing.T, rng io.Reader, want string) *EphemeralBox {
	t.Helper()
	var sealed *EphemeralBox
	err := WithBytes([]byte(want), func(box *SecretBox) error {
		var sErr error
		sealed, sErr = SealEphemeral(rng, box)
		if sErr != nil {
			return sErr
		}
		box.Wipe()
		if box.IsValid() || !box.IsWiped() {
			t.Fatal("原始 SecretBox 应已立即零化")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("SealEphemeral(%q): %v", want, err)
	}
	if !sealed.IsValid() || sealed.IsWiped() {
		t.Fatalf("新封存 EphemeralBox 状态异常: valid=%v wiped=%v", sealed.IsValid(), sealed.IsWiped())
	}
	if len(want) > 4 && bytes.Contains(sealed.ciphertext, []byte(want)) {
		t.Fatalf("EphemeralBox 密文区不得直接包含明文片段")
	}
	return sealed
}

func assertEphemeralRedactionAndEarlyWipe(t *testing.T, sealed *EphemeralBox, want string) {
	t.Helper()
	if (EphemeralBox{}).String() != redactedSecretPlaceholder || (EphemeralBox{}).GoString() != redactedSecretPlaceholder {
		t.Fatalf("值接收者 String/GoString 必须返回脱敏占位符")
	}
	if sealed.String() != redactedSecretPlaceholder || sealed.GoString() != redactedSecretPlaceholder {
		t.Fatalf("String/GoString 必须返回脱敏占位符: %q / %q", sealed.String(), sealed.GoString())
	}
	if _, jErr := json.Marshal(sealed); jErr == nil {
		t.Fatal("EphemeralBox 禁止被 json/v2 序列化")
	}
	var observedEarlyWipe bool
	err := sealed.OpenWithWiper(func(box *SecretBox, wipe func()) error {
		if !bytes.Equal(box.raw, []byte(want)) {
			t.Fatalf("OpenWithWiper 解封明文失配: got=%d want=%d", len(box.raw), len(want))
		}
		wipe()
		observedEarlyWipe = !box.IsValid() && box.IsWiped()
		return nil
	})
	if err != nil || !observedEarlyWipe {
		t.Fatalf("OpenWithWiper 提前零化失败: err=%v observed=%v", err, observedEarlyWipe)
	}
	var reopenedMatch bool
	if err := sealed.Open(func(box *SecretBox) error {
		reopenedMatch = bytes.Equal(box.raw, []byte(want))
		return nil
	}); err != nil || !reopenedMatch {
		t.Fatalf("Open 解封失配: err=%v match=%v", err, reopenedMatch)
	}
}

func assertEphemeralTamperAndWipe(t *testing.T, sealed *EphemeralBox) {
	t.Helper()
	if len(sealed.ciphertext) > 0 {
		sealed.ciphertext[0] ^= 0xff
		if err := sealed.Open(func(*SecretBox) error { return nil }); !errors.Is(err, ErrSecretInvalid) {
			t.Fatalf("篡改密文必须返回 ErrSecretInvalid，实际=%v", err)
		}
		sealed.ciphertext[0] ^= 0xff
	}
	sealed.tag[0] ^= 0x01
	if err := sealed.Open(func(*SecretBox) error { return nil }); !errors.Is(err, ErrSecretInvalid) {
		t.Fatalf("篡改 MAC 标签必须返回 ErrSecretInvalid，实际=%v", err)
	}
	sealed.tag[0] ^= 0x01

	sealed.Wipe()
	if sealed.IsValid() || !sealed.IsWiped() {
		t.Fatalf("Wipe 后状态异常: valid=%v wiped=%v", sealed.IsValid(), sealed.IsWiped())
	}
	for _, b := range sealed.key {
		if b != 0 {
			t.Fatal("Wipe 必须清零临时密钥")
		}
	}
	if err := sealed.Open(func(*SecretBox) error { return nil }); !errors.Is(err, ErrSecretWiped) {
		t.Fatalf("Wipe 后 Open 必须返回 ErrSecretWiped，实际=%v", err)
	}
}

func TestEphemeralBox_FailClosedZeroAndErrors(t *testing.T) {
	var zero EphemeralBox
	if zero.IsValid() || zero.IsWiped() {
		t.Fatal("零值 EphemeralBox 必须无效且未置 wiped")
	}
	if err := zero.Open(func(*SecretBox) error { return nil }); !errors.Is(err, ErrSecretInvalid) {
		t.Fatalf("零值 EphemeralBox.Open 必须返回 ErrSecretInvalid，实际=%v", err)
	}
	var nilBox *EphemeralBox
	if err := nilBox.Open(func(*SecretBox) error { return nil }); !errors.Is(err, ErrSecretInvalid) {
		t.Fatalf("nil EphemeralBox.Open 必须返回 ErrSecretInvalid，实际=%v", err)
	}
	if _, err := SealEphemeral(nil, nil); !errors.Is(err, ErrSecretInvalid) {
		t.Fatalf("nil 参数 SealEphemeral 必须返回 ErrSecretInvalid，实际=%v", err)
	}
	err := WithBytes([]byte("pw"), func(box *SecretBox) error {
		if _, sErr := SealEphemeral(failingEntropyReader{}, box); !errors.Is(sErr, io.ErrUnexpectedEOF) {
			t.Fatalf("熵源失败必须传播错误，实际=%v", sErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithBytes: %v", err)
	}
}
