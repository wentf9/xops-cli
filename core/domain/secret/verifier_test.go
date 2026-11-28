package secret

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"testing"
)

func testVerifierKey(seed byte) [sha256.Size]byte {
	var key [sha256.Size]byte
	for i := range key {
		key[i] = seed + byte(i) + 1
	}
	return key
}

func TestVerifierZeroValueAndInvalidInputsFailClosed(t *testing.T) {
	var zero Verifier
	var nilV *Verifier
	if zero.IsValid() || !zero.IsZero() || nilV.IsValid() || !nilV.IsZero() {
		t.Fatal("零值或 nil Verifier 必须无效")
	}
	if zero.VerifyBytes([]byte("tok")) || zero.VerifyBytes(nil) || nilV.VerifyBytes([]byte("tok")) {
		t.Fatal("零值或 nil Verifier.VerifyBytes 必须失败关闭返回 false")
	}
	if zero.String() != "[REDACTED]" || zero.GoString() != "[REDACTED]" ||
		(Verifier{}).String() != "[REDACTED]" || (Verifier{}).GoString() != "[REDACTED]" {
		t.Fatal("Verifier String/GoString 必须始终返回恒定脱敏占位符")
	}

	var zeroKey [sha256.Size]byte
	var zeroBox SecretBox
	if _, err := NewVerifier(testVerifierKey(1), nil); !errors.Is(err, ErrSecretInvalid) {
		t.Fatalf("NewVerifier(nil box) = %v, 期望 ErrSecretInvalid", err)
	}
	if _, err := NewVerifier(testVerifierKey(1), &zeroBox); !errors.Is(err, ErrSecretInvalid) {
		t.Fatalf("NewVerifier(zero box) = %v, 期望 ErrSecretInvalid", err)
	}
	zeroBox.Wipe()
	if _, err := NewVerifier(testVerifierKey(1), &zeroBox); !errors.Is(err, ErrSecretWiped) {
		t.Fatalf("NewVerifier(wiped box) = %v, 期望 ErrSecretWiped", err)
	}
	if err := WithBytes([]byte("bearer-secret"), func(box *SecretBox) error {
		if _, err := NewVerifier(zeroKey, box); !errors.Is(err, ErrSecretInvalid) {
			t.Fatalf("NewVerifier(zero key) = %v, 期望 ErrSecretInvalid", err)
		}
		if zero.VerifyBox(box) || nilV.VerifyBox(box) {
			t.Fatal("零值或 nil Verifier.VerifyBox 必须失败关闭返回 false")
		}
		return nil
	}); err != nil {
		t.Fatalf("WithBytes 失败: %v", err)
	}

	nilV.Wipe()
	zero.Wipe()
}

func TestVerifierVerifyBytesBoxWipeAndNoPlaintext(t *testing.T) {
	key := testVerifierKey(7)
	token := []byte("xops-bearer-secret-token-2026")
	var v *Verifier
	if err := WithBytes(bytes.Clone(token), func(box *SecretBox) error {
		var err error
		v, err = NewVerifier(key, box)
		return err
	}); err != nil {
		t.Fatalf("NewVerifier 失败: %v", err)
	}
	if !v.IsValid() || v.IsZero() || v.String() != "[REDACTED]" || v.GoString() != "[REDACTED]" {
		t.Fatal("有效 Verifier 状态或脱敏输出异常")
	}
	// 白盒确认内部仅存密钥与 HMAC 摘要，不包含原始明文。
	if bytes.Contains(v.expectedMAC[:], token[:8]) || bytes.Equal(v.expectedMAC[:], key[:]) {
		t.Fatal("Verifier expectedMAC 不得包含明文或退化为密钥")
	}
	if !v.VerifyBytes(token) {
		t.Fatal("VerifyBytes 对匹配明文应返回 true")
	}
	for _, bad := range [][]byte{
		nil, {}, []byte("xops-bearer-secret-token-2025"),
		[]byte("xops-bearer-secret-token-2026 "), []byte("short"),
	} {
		if v.VerifyBytes(bad) {
			t.Fatalf("VerifyBytes(%q) 应返回 false", string(bad))
		}
	}
	assertVerifierBoxCases(t, v, token)

	// Wipe 后内部密钥与 MAC 全部清零，后续所有核验恒失败关闭。
	v.Wipe()
	v.Wipe()
	if v.IsValid() || !v.IsZero() || !allBytesZero(v.key[:]) || !allBytesZero(v.expectedMAC[:]) {
		t.Fatal("Wipe 后 Verifier 必须清零 key/expectedMAC 并永久失效")
	}
	if v.VerifyBytes(token) {
		t.Fatal("Wipe 后 VerifyBytes 必须返回 false")
	}
}

func assertVerifierBoxCases(t *testing.T, v *Verifier, token []byte) {
	t.Helper()
	var zeroBox SecretBox
	if v.VerifyBox(nil) || v.VerifyBox(&zeroBox) {
		t.Fatal("VerifyBox 对 nil 或零值 SecretBox 必须返回 false")
	}
	if err := WithBytes(bytes.Clone(token), func(good *SecretBox) error {
		if !v.VerifyBox(good) {
			t.Fatal("VerifyBox 对匹配 SecretBox 应返回 true")
		}
		good.Wipe()
		if v.VerifyBox(good) {
			t.Fatal("VerifyBox 对已 Wipe SecretBox 必须返回 false")
		}
		return nil
	}); err != nil {
		t.Fatalf("WithBytes(good) 失败: %v", err)
	}
	if err := WithBytes([]byte("wrong-bearer-token"), func(bad *SecretBox) error {
		if v.VerifyBox(bad) {
			t.Fatal("VerifyBox 对失配 SecretBox 应返回 false")
		}
		return nil
	}); err != nil {
		t.Fatalf("WithBytes(bad) 失败: %v", err)
	}
}

func TestVerifierEmptySecretAndDistinctKeys(t *testing.T) {
	key1, key2 := testVerifierKey(11), testVerifierKey(29)
	var vEmpty, v1, v2 *Verifier
	if err := WithBytes([]byte{}, func(emptyBox *SecretBox) error {
		var err error
		vEmpty, err = NewVerifier(key1, emptyBox)
		return err
	}); err != nil {
		t.Fatalf("空机密 NewVerifier 失败: %v", err)
	}
	if !vEmpty.VerifyBytes(nil) || !vEmpty.VerifyBytes([]byte{}) || vEmpty.VerifyBytes([]byte("a")) {
		t.Fatal("空机密 Verifier 仅应匹配空输入")
	}
	if err := WithBytes([]byte("same-token"), func(box *SecretBox) error {
		var err error
		if v1, err = NewVerifier(key1, box); err != nil {
			return err
		}
		v2, err = NewVerifier(key2, box)
		return err
	}); err != nil {
		t.Fatalf("同明文异密钥 NewVerifier 失败: %v", err)
	}
	if bytes.Equal(v1.expectedMAC[:], v2.expectedMAC[:]) {
		t.Fatal("不同随机密钥对同一机密必须产出不同 MAC")
	}
}

func TestVerifierJSONv2NativeSemanticError(t *testing.T) {
	var v *Verifier
	if err := WithBytes([]byte("no-serialize-verifier"), func(box *SecretBox) error {
		var err error
		v, err = NewVerifier(testVerifierKey(3), box)
		return err
	}); err != nil {
		t.Fatalf("NewVerifier 失败: %v", err)
	}
	if _, err := jsonv2.Marshal(v); !isJSONv2SemanticError(err) {
		t.Fatalf("jsonv2.Marshal(*Verifier) = %v, 期望 *jsonv2.SemanticError", err)
	}
	if _, err := jsonv2.Marshal(*v); !isJSONv2SemanticError(err) {
		t.Fatalf("jsonv2.Marshal(Verifier) = %v, 期望 *jsonv2.SemanticError", err)
	}
	var buf bytes.Buffer
	if err := jsonv2.MarshalEncode(jsontext.NewEncoder(&buf), v); !isJSONv2SemanticError(err) {
		t.Fatalf("jsonv2.MarshalEncode(*Verifier) = %v, 期望 *jsonv2.SemanticError", err)
	}
	var zero Verifier
	if _, err := jsonv2.Marshal(zero); !isJSONv2SemanticError(err) {
		t.Fatalf("jsonv2.Marshal(zero Verifier) = %v, 期望 *jsonv2.SemanticError", err)
	}
}

func FuzzVerifier(f *testing.F) {
	f.Add([]byte("token-a"), []byte("token-a"), byte(1))
	f.Add([]byte("token-a"), []byte("token-b"), byte(2))
	f.Add([]byte{}, []byte("x"), byte(3))
	f.Fuzz(func(t *testing.T, target, candidate []byte, seed byte) {
		key := testVerifierKey(seed)
		var v *Verifier
		if err := WithBytes(bytes.Clone(target), func(box *SecretBox) error {
			var err error
			v, err = NewVerifier(key, box)
			return err
		}); err != nil {
			t.Fatalf("NewVerifier 意外失败: %v", err)
		}
		want := bytes.Equal(target, candidate)
		if got := v.VerifyBytes(candidate); got != want {
			t.Fatalf("VerifyBytes = %v, want %v", got, want)
		}
		if err := WithBytes(bytes.Clone(candidate), func(candBox *SecretBox) error {
			if got := v.VerifyBox(candBox); got != want {
				t.Fatalf("VerifyBox = %v, want %v", got, want)
			}
			return nil
		}); err != nil {
			t.Fatalf("WithBytes(candidate) 失败: %v", err)
		}
	})
}

func TestIsValidBearerTokenAndBearerVerifiers(t *testing.T) {
	key := testVerifierKey(41)
	maxTok := bytes.Repeat([]byte("a"), MaxBearerTokenBytes)
	overTok := bytes.Repeat([]byte("a"), MaxBearerTokenBytes+1)

	if !IsValidBearerToken([]byte("xops_tok-123.+/=")) || !IsValidBearerToken(maxTok) || !IsValidBearerToken([]byte("tok-αβ")) {
		t.Fatal("合法可见 UTF-8 Bearer 令牌应返回 true")
	}
	for _, bad := range [][]byte{
		nil, {}, []byte(" "), []byte("\t"), []byte("\n"), []byte("\r\n"),
		[]byte("tok "), []byte(" tok"), []byte("tok\n"), []byte("tok\r\n"),
		[]byte("bad tok"), []byte("bad\x00tok"), []byte("bad\x1ftok"), []byte("bad\x7ftok"),
		overTok, {0xff, 0xfe},
	} {
		if IsValidBearerToken(bad) {
			t.Fatalf("IsValidBearerToken(%q) 应返回 false", bad)
		}
	}

	// 零密钥、nil、零值与已 Wipe SecretBox 均失败关闭。
	var zeroKey [sha256.Size]byte
	var zeroBox SecretBox
	if _, err := NewBearerTokenVerifier(key, nil); !errors.Is(err, ErrSecretInvalid) {
		t.Fatalf("NewBearerTokenVerifier(nil) = %v", err)
	}
	if _, err := NewBearerTokenFileVerifier(key, &zeroBox); !errors.Is(err, ErrSecretInvalid) {
		t.Fatalf("NewBearerTokenFileVerifier(zeroBox) = %v", err)
	}
	zeroBox.Wipe()
	if _, err := NewBearerTokenFileVerifier(key, &zeroBox); !errors.Is(err, ErrSecretWiped) {
		t.Fatalf("NewBearerTokenFileVerifier(wiped) = %v", err)
	}
	_ = WithBytes([]byte("tok"), func(box *SecretBox) error {
		if _, err := NewBearerTokenVerifier(zeroKey, box); !errors.Is(err, ErrSecretInvalid) {
			t.Fatalf("NewBearerTokenVerifier(zeroKey) = %v", err)
		}
		if _, err := NewBearerTokenFileVerifier(zeroKey, box); !errors.Is(err, ErrSecretInvalid) {
			t.Fatalf("NewBearerTokenFileVerifier(zeroKey) = %v", err)
		}
		return nil
	})

	assertBearerTokenVerifierRejectCases(t, key, overTok)
	assertBearerTokenVerifierAcceptCases(t, key, maxTok)
}

func assertBearerTokenVerifierRejectCases(t *testing.T, key [sha256.Size]byte, overTok []byte) {
	t.Helper()
	// 严格模式（不剥换行）与文件模式（至多剥单个 \r\n 或 \n）的精确错误分类。
	strictCases := []struct {
		name    string
		raw     []byte
		wantErr error
	}{
		{"strict_empty", []byte{}, ErrEmptyBearerToken},
		{"strict_lf", []byte("\n"), ErrInvalidBearerToken},
		{"strict_crlf", []byte("\r\n"), ErrInvalidBearerToken},
		{"strict_tok_lf", []byte("tok\n"), ErrInvalidBearerToken},
		{"strict_tok_crlf", []byte("tok\r\n"), ErrInvalidBearerToken},
		{"strict_space_trail", []byte("tok "), ErrInvalidBearerToken},
		{"strict_over_max", overTok, ErrInvalidBearerToken},
		{"strict_invalid_utf8", []byte{0xff, 0xfe}, ErrInvalidBearerToken},
		{"strict_ctrl_del", []byte("tok\x7f"), ErrInvalidBearerToken},
	}
	for _, tc := range strictCases {
		_ = WithBytes(bytes.Clone(tc.raw), func(box *SecretBox) error {
			if _, err := NewBearerTokenVerifier(key, box); !errors.Is(err, ErrSecretInvalid) || !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: err=%v, want ErrSecretInvalid + %v", tc.name, err, tc.wantErr)
			}
			return nil
		})
	}

	fileCases := []struct {
		name    string
		raw     []byte
		wantErr error
	}{
		{"file_empty", []byte{}, ErrEmptyBearerToken},
		{"file_only_lf", []byte("\n"), ErrEmptyBearerToken},
		{"file_only_crlf", []byte("\r\n"), ErrEmptyBearerToken},
		{"file_only_cr", []byte("\r"), ErrInvalidBearerToken},
		{"file_double_lf", []byte("\n\n"), ErrInvalidBearerToken},
		{"file_double_crlf", []byte("\r\n\r\n"), ErrInvalidBearerToken},
		{"file_spaces_tab_lf", []byte(" \t\n"), ErrInvalidBearerToken},
		{"file_tok_space_lf", []byte("tok \n"), ErrInvalidBearerToken},
		{"file_lead_space_lf", []byte(" tok\n"), ErrInvalidBearerToken},
		{"file_tok_double_lf", []byte("tok\n\n"), ErrInvalidBearerToken},
		{"file_over_max_lf", append(bytes.Clone(overTok), '\n'), ErrInvalidBearerToken},
		{"file_invalid_utf8_lf", []byte{0xff, 0xfe, '\n'}, ErrInvalidBearerToken},
		{"file_ctrl_char", []byte("tok\x07\n"), ErrInvalidBearerToken},
	}
	for _, tc := range fileCases {
		_ = WithBytes(bytes.Clone(tc.raw), func(box *SecretBox) error {
			if _, err := NewBearerTokenFileVerifier(key, box); !errors.Is(err, ErrSecretInvalid) || !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: err=%v, want ErrSecretInvalid + %v", tc.name, err, tc.wantErr)
			}
			return nil
		})
	}
}

func assertBearerTokenVerifierAcceptCases(t *testing.T, key [sha256.Size]byte, maxTok []byte) {
	t.Helper()
	var vExact, vLF, vCRLF, vMax *Verifier
	if err := WithBytes([]byte("my-bearer-token-42"), func(box *SecretBox) error {
		var err error
		vExact, err = NewBearerTokenVerifier(key, box)
		return err
	}); err != nil {
		t.Fatalf("NewBearerTokenVerifier(valid): %v", err)
	}
	if err := WithBytes([]byte("my-bearer-token-42\n"), func(box *SecretBox) error {
		var err error
		vLF, err = NewBearerTokenFileVerifier(key, box)
		return err
	}); err != nil {
		t.Fatalf("NewBearerTokenFileVerifier(LF): %v", err)
	}
	if err := WithBytes([]byte("my-bearer-token-42\r\n"), func(box *SecretBox) error {
		var err error
		vCRLF, err = NewBearerTokenFileVerifier(key, box)
		return err
	}); err != nil {
		t.Fatalf("NewBearerTokenFileVerifier(CRLF): %v", err)
	}
	if err := WithBytes(append(bytes.Clone(maxTok), '\r', '\n'), func(box *SecretBox) error {
		var err error
		vMax, err = NewBearerTokenFileVerifier(key, box)
		return err
	}); err != nil {
		t.Fatalf("NewBearerTokenFileVerifier(4096B+CRLF): %v", err)
	}
	for _, v := range []*Verifier{vExact, vLF, vCRLF} {
		if !v.VerifyBytes([]byte("my-bearer-token-42")) || v.VerifyBytes([]byte("my-bearer-token-42\n")) || v.VerifyBytes([]byte("wrong")) {
			t.Fatal("Bearer Verifier 必须精确匹配规范令牌并拒绝带换行或错误候选")
		}
		v.Wipe()
	}
	if !vMax.VerifyBytes(maxTok) {
		t.Fatal("4096B+CRLF 剥离后应精确匹配 4096B 令牌")
	}
	vMax.Wipe()
}
