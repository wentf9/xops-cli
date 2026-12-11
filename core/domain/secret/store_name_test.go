package secret

import (
	"errors"
	"slices"
	"testing"
)

func TestValidateAndParseStoreName(t *testing.T) {
	for _, ok := range []string{"offline", "os_keychain", "vault-1.prod", "_ci"} {
		if err := ValidateStoreName(ok); err != nil {
			t.Errorf("ValidateStoreName(%q) unexpected error: %v", ok, err)
		}
		got, err := ParseStoreName(ok)
		if err != nil || got != ok {
			t.Errorf("ParseStoreName(%q) = (%q, %v)", ok, got, err)
		}
	}
	for _, bad := range []string{"", " ", "bad/store", `bad\store`, "bad store", "-lead", "trail.", "CON", "nul.bak", "COM1", "CONIN$", "COM\u00b2", "中文"} {
		if err := ValidateStoreName(bad); !errors.Is(err, ErrInvalidRef) {
			t.Errorf("ValidateStoreName(%q) = %v, want ErrInvalidRef", bad, err)
		}
	}
}

func TestNormalizeAndMergeStoreNames(t *testing.T) {
	norm, err := NormalizeStoreNames([]string{"offline", "os_keychain", "offline"})
	if err != nil || !slices.Equal(norm, []string{"offline", "os_keychain"}) {
		t.Fatalf("NormalizeStoreNames = (%v, %v)", norm, err)
	}
	if empty, err := NormalizeStoreNames([]string{}); err != nil || empty != nil {
		t.Fatalf("NormalizeStoreNames(empty) = (%#v, %v), want (nil, nil)", empty, err)
	}
	if _, err := NormalizeStoreNames([]string{"offline", "CON"}); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("NormalizeStoreNames(CON) = %v, want ErrInvalidRef", err)
	}
	merged, err := MergeStoreNames([]string{"b", "a"}, nil, []string{"c", "a"})
	if err != nil || !slices.Equal(merged, []string{"a", "b", "c"}) {
		t.Fatalf("MergeStoreNames = (%v, %v)", merged, err)
	}
	if empty, err := MergeStoreNames(nil, []string{}); err != nil || empty != nil {
		t.Fatalf("MergeStoreNames(empty) = (%#v, %v), want (nil, nil)", empty, err)
	}
}
