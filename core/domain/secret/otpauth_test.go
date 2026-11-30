package secret

import (
	"errors"
	"strings"
	"testing"
)

func TestOTPAuthAlgorithmCodecAndZeroValue(t *testing.T) {
	var zero OTPAuthAlgorithm
	if zero.IsValid() || !zero.IsZero() || zero.String() != "invalid" {
		t.Fatalf("零值算法状态非法: valid=%v zero=%v str=%q", zero.IsValid(), zero.IsZero(), zero.String())
	}
	if _, err := zero.MarshalText(); !errors.Is(err, ErrInvalidOTPAuth) {
		t.Fatalf("零值 MarshalText = %v, 期望 ErrInvalidOTPAuth", err)
	}
	var nilAlgo *OTPAuthAlgorithm
	if err := nilAlgo.UnmarshalText([]byte("SHA1")); !errors.Is(err, ErrNilReceiver) {
		t.Fatalf("nil UnmarshalText = %v, 期望 ErrNilReceiver", err)
	}
	for _, tc := range []struct {
		raw  string
		want OTPAuthAlgorithm
		text string
	}{
		{"sha1", OTPAuthSHA1, "SHA1"},
		{" SHA256 ", OTPAuthSHA256, "SHA256"},
		{"Sha512", OTPAuthSHA512, "SHA512"},
	} {
		assertOTPAuthAlgoRoundTrip(t, tc.raw, tc.want, tc.text)
	}
	if _, err := ParseOTPAuthAlgorithm("MD5"); !errors.Is(err, ErrInvalidOTPAuth) {
		t.Fatalf("未知算法解析 = %v, 期望 ErrInvalidOTPAuth", err)
	}
}

func assertOTPAuthAlgoRoundTrip(t *testing.T, raw string, want OTPAuthAlgorithm, text string) {
	t.Helper()
	got, err := ParseOTPAuthAlgorithm(raw)
	if err != nil || got != want || !got.IsValid() || got.String() != text {
		t.Fatalf("ParseOTPAuthAlgorithm(%q) = (%v, %v), 期望 %v", raw, got, err, want)
	}
	enc, err := got.MarshalText()
	if err != nil || string(enc) != text {
		t.Fatalf("MarshalText(%v) = (%q, %v)", got, enc, err)
	}
	var roundTrip OTPAuthAlgorithm
	if err := roundTrip.UnmarshalText(enc); err != nil || roundTrip != want {
		t.Fatalf("UnmarshalText(%q) = (%v, %v)", enc, roundTrip, err)
	}
}

func TestWithCanonicalOTPAuthURISuccessAndNormalization(t *testing.T) {
	cases := []struct {
		name    string
		rawSeed string
		spec    OTPAuthSpec
		wantURI string
	}{
		{
			name:    "RFC6238标准种子与默认参数",
			rawSeed: "gezd gn bv gy3t qojq gezd gnbv gy3t qojq",
			spec:    OTPAuthSpec{Issuer: "XOps Corp", Account: "ops/admin@prod+1"},
			wantURI: "otpauth://totp/XOps%20Corp:ops%2Fadmin%40prod%2B1?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=XOps%20Corp&algorithm=SHA1&digits=6&period=30",
		},
		{
			name:    "带连字符与RFC4648合规填充及自定义参数",
			rawSeed: "mzxw-6ytb-oi======",
			spec:    OTPAuthSpec{Issuer: "", Account: "alice_~-1.2", Algorithm: OTPAuthSHA256, Digits: 8, Period: 60},
			wantURI: "otpauth://totp/alice_~-1.2?secret=MZXW6YTBOI&algorithm=SHA256&digits=8&period=60",
		},
		{
			name:    "SHA512与合法残余长度2且尾随位归零",
			rawSeed: "MY======",
			spec:    OTPAuthSpec{Issuer: "Sec&Ops?", Account: "user#1%20", Algorithm: OTPAuthSHA512, Digits: 10, Period: 15},
			wantURI: "otpauth://totp/Sec%26Ops%3F:user%231%2520?secret=MY&issuer=Sec%26Ops%3F&algorithm=SHA512&digits=10&period=15",
		},
		{
			name:    "合法残余长度7且尾随位归零",
			rawSeed: "MZXW6YQ=",
			spec:    OTPAuthSpec{Account: "bob"},
			wantURI: "otpauth://totp/bob?secret=MZXW6YQ&algorithm=SHA1&digits=6&period=30",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertCanonicalOTPAuthURI(t, tc.rawSeed, tc.spec, tc.wantURI)
		})
	}
}

func assertCanonicalOTPAuthURI(t *testing.T, rawSeed string, spec OTPAuthSpec, wantURI string) {
	t.Helper()
	called := false
	err := WithBytes([]byte(rawSeed), func(seed *SecretBox) error {
		return WithCanonicalOTPAuthURI(seed, spec, func(uriBox *SecretBox) error {
			called = true
			if !uriBox.IsValid() {
				t.Fatal("回调内 uriBox 必须有效")
			}
			return WithBytes([]byte(wantURI), func(want *SecretBox) error {
				if !uriBox.Equal(want) {
					t.Fatalf("规范化 URI 与预期不匹配 (gotLen=%d wantLen=%d)", uriBox.Len(), want.Len())
				}
				return nil
			})
		})
	})
	if err != nil {
		t.Fatalf("WithCanonicalOTPAuthURI 失败: %v", err)
	}
	if !called {
		t.Fatal("回调未执行")
	}
}

func TestWithCanonicalOTPAuthURIRejectsNilAndWipedBox(t *testing.T) {
	validSpec := OTPAuthSpec{Issuer: "XOps", Account: "admin"}
	var nilBox *SecretBox
	var zeroBox SecretBox
	if err := WithCanonicalOTPAuthURI(nilBox, validSpec, func(*SecretBox) error { return nil }); !errors.Is(err, ErrSecretInvalid) {
		t.Fatalf("nil seed = %v, 期望 ErrSecretInvalid", err)
	}
	if err := WithCanonicalOTPAuthURI(&zeroBox, validSpec, func(*SecretBox) error { return nil }); !errors.Is(err, ErrSecretInvalid) {
		t.Fatalf("zero seed = %v, 期望 ErrSecretInvalid", err)
	}
	wiped := &SecretBox{}
	wiped.Wipe()
	if err := WithCanonicalOTPAuthURI(wiped, validSpec, func(*SecretBox) error { return nil }); !errors.Is(err, ErrSecretWiped) {
		t.Fatalf("wiped seed = %v, 期望 ErrSecretWiped", err)
	}
	err := WithBytes([]byte("JBSWY3DPEHPK3PXP"), func(seed *SecretBox) error {
		return WithCanonicalOTPAuthURI(seed, validSpec, nil)
	})
	if !errors.Is(err, ErrNilCallback) {
		t.Fatalf("nil callback = %v, 期望 ErrNilCallback", err)
	}
}

func TestWithCanonicalOTPAuthURIRejectsInvalidBase32Seeds(t *testing.T) {
	validSpec := OTPAuthSpec{Issuer: "XOps", Account: "admin"}
	badSeeds := []string{
		"", "   ---   ", "========",
		"JBSWY3DP1", "JBSWY3DP0", "JBSWY3DP8",
		"A", "AAA", "AAAAAA",
		"MZ======", "MZXB====", "MZXW7===", "MZXW6YR=",
		"MY===", "MY==AA==",
		strings.Repeat("A", maxOTPAuthSeedBytes+8),
	}
	for _, raw := range badSeeds {
		err := WithBytes([]byte(raw), func(seed *SecretBox) error {
			return WithCanonicalOTPAuthURI(seed, validSpec, func(*SecretBox) error {
				t.Fatalf("非法 Base32 %q 不应进入回调", raw)
				return nil
			})
		})
		if !errors.Is(err, ErrInvalidBase32) {
			t.Fatalf("非法 Base32 %q = %v, 期望 ErrInvalidBase32", raw, err)
		}
	}
}

func TestWithCanonicalOTPAuthURIRejectsInvalidSpecs(t *testing.T) {
	badSpecs := []OTPAuthSpec{
		{Account: ""},
		{Account: "bad\nline"},
		{Account: string([]byte{0xff, 0xfe})},
		{Account: strings.Repeat("a", maxOTPAuthLabelBytes+1)},
		{Issuer: "has:colon", Account: "admin"},
		{Issuer: "bad\x00null", Account: "admin"},
		{Account: "admin", Algorithm: OTPAuthAlgorithm(99)},
		{Account: "admin", Digits: 5},
		{Account: "admin", Digits: 11},
		{Account: "admin", Period: -1},
		{Account: "admin", Period: maxOTPAuthPeriod + 1},
	}
	for i, sp := range badSpecs {
		err := WithBytes([]byte("JBSWY3DPEHPK3PXP"), func(seed *SecretBox) error {
			return WithCanonicalOTPAuthURI(seed, sp, func(*SecretBox) error {
				t.Fatalf("case %d 非法 spec 不应进入回调", i)
				return nil
			})
		})
		if !errors.Is(err, ErrInvalidOTPAuth) {
			t.Fatalf("case %d = %v, 期望 ErrInvalidOTPAuth", i, err)
		}
	}
}
