package inventory

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"testing"
)

func TestRememberPromptedMode_ParseAndCodecRoundTrip(t *testing.T) {
	cases := []struct {
		raw  string
		want RememberPromptedMode
	}{
		{raw: "never", want: RememberNever},
		{raw: "ask", want: RememberAsk},
		{raw: "always", want: RememberAlways},
	}
	for _, tc := range cases {
		assertRememberModeRoundTrip(t, tc.raw, tc.want)
	}
}

func assertRememberModeRoundTrip(t *testing.T, raw string, want RememberPromptedMode) {
	t.Helper()
	got, err := ParseRememberPromptedMode(raw)
	if err != nil || got != want || !got.IsValid() || got.IsZero() || got.String() != raw {
		t.Fatalf("ParseRememberPromptedMode(%q) 失配: got=%v err=%v", raw, got, err)
	}
	txt, err := got.MarshalText()
	if err != nil || string(txt) != raw {
		t.Fatalf("MarshalText(%q) 失配: txt=%q err=%v", raw, txt, err)
	}
	appended, err := got.AppendText([]byte("mode="))
	if err != nil || string(appended) != "mode="+raw {
		t.Fatalf("AppendText(%q) 失配: got=%q err=%v", raw, appended, err)
	}
	var rt RememberPromptedMode
	if err := rt.UnmarshalText(txt); err != nil || rt != want {
		t.Fatalf("UnmarshalText(%q) 失配: rt=%v err=%v", raw, rt, err)
	}
	jRaw, err := jsonv2.Marshal(got)
	if err != nil || string(jRaw) != `"`+raw+`"` {
		t.Fatalf("JSON Marshal(%q) 失配: raw=%s err=%v", raw, jRaw, err)
	}
	var jRT RememberPromptedMode
	if err := jsonv2.Unmarshal(jRaw, &jRT); err != nil || jRT != want {
		t.Fatalf("JSON Unmarshal(%q) 失配: rt=%v err=%v", raw, jRT, err)
	}
}

func TestRememberPromptedMode_FailClosedZeroAndInvalid(t *testing.T) {
	var zero RememberPromptedMode
	if !zero.IsZero() || zero.IsValid() || zero.String() != "invalid" {
		t.Fatalf("零值 RememberPromptedMode 必须失败关闭: zero=%v valid=%v str=%q", zero.IsZero(), zero.IsValid(), zero.String())
	}
	if _, err := zero.MarshalText(); !errors.Is(err, ErrInvalidNode) {
		t.Fatalf("零值 MarshalText 期望 ErrInvalidNode，实际=%v", err)
	}
	outOfRange := RememberPromptedMode(99)
	if outOfRange.IsValid() || outOfRange.IsZero() || outOfRange.String() != "invalid" {
		t.Fatalf("越界 RememberPromptedMode(99) 必须失败关闭: valid=%v str=%q", outOfRange.IsValid(), outOfRange.String())
	}
	if _, err := outOfRange.AppendText(nil); !errors.Is(err, ErrInvalidNode) {
		t.Fatalf("越界 AppendText 期望 ErrInvalidNode，实际=%v", err)
	}
	if got, err := ParseRememberPromptedMode("  ALWAYS "); err != nil || got != RememberAlways {
		t.Fatalf("ParseRememberPromptedMode(\"  ALWAYS \") 期望 RememberAlways，实际: got=%v err=%v", got, err)
	}
	for _, bad := range []string{"", "invalid", "yes", "true", "auto", "ask\n", "never\x00"} {
		if m, err := ParseRememberPromptedMode(bad); !errors.Is(err, ErrInvalidNode) || m != RememberInvalid {
			t.Fatalf("非法输入 %q 期望 ErrInvalidNode，实际: m=%v err=%v", bad, m, err)
		}
	}
	var nilPtr *RememberPromptedMode
	if err := nilPtr.UnmarshalText([]byte("ask")); !errors.Is(err, ErrNilReceiver) {
		t.Fatalf("nil 接收者 UnmarshalText 期望 ErrNilReceiver，实际=%v", err)
	}
}
