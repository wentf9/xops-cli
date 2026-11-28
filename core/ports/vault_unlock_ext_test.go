package ports_test

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestVaultUnlockMode_CodecAndFailClosed(t *testing.T) {
	var zeroMode ports.VaultUnlockMode
	if zeroMode.IsValid() || !zeroMode.IsZero() || zeroMode.String() != "invalid" {
		t.Fatalf("零值 VaultUnlockMode 应无效: valid=%v zero=%v str=%q", zeroMode.IsValid(), zeroMode.IsZero(), zeroMode.String())
	}
	if _, err := zeroMode.MarshalText(); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 MarshalText 期望 ErrInvalidArgument，实际=%v", err)
	}
	for _, tc := range []struct {
		raw  string
		want ports.VaultUnlockMode
	}{
		{"passphrase", ports.VaultUnlockModePassphrase},
		{"key_file", ports.VaultUnlockModeKeyFile},
	} {
		assertVaultUnlockModeRoundTrip(t, tc.raw, tc.want)
	}
	for _, bad := range []string{"", "invalid", "key-file", "KEY_FILE", "prompt"} {
		if got, err := ports.ParseVaultUnlockMode(bad); !errors.Is(err, ports.ErrInvalidArgument) || got != ports.VaultUnlockModeInvalid {
			t.Fatalf("ParseVaultUnlockMode(%q) 期望失败关闭，实际 (%v, %v)", bad, got, err)
		}
	}
}

func assertVaultUnlockModeRoundTrip(t *testing.T, raw string, want ports.VaultUnlockMode) {
	t.Helper()
	got, err := ports.ParseVaultUnlockMode(raw)
	if err != nil || got != want || !got.IsValid() || got.IsZero() || got.String() != raw {
		t.Fatalf("ParseVaultUnlockMode(%q) = (%v, %v), want %v", raw, got, err, want)
	}
	txt, err := got.MarshalText()
	if err != nil || string(txt) != raw {
		t.Fatalf("MarshalText(%v) = (%q, %v)", got, txt, err)
	}
	var round ports.VaultUnlockMode
	if err := round.UnmarshalText(txt); err != nil || round != want {
		t.Fatalf("UnmarshalText(%q) = (%v, %v)", txt, round, err)
	}
}

func TestVaultStatus_ControlPolicyAndJSONv2(t *testing.T) {
	var zeroSt ports.VaultStatus
	if zeroSt.IsValid() || !zeroSt.NonInteractive() || zeroSt.EffectiveUnlockMode() != ports.VaultUnlockModeInvalid ||
		zeroSt.UnlockMode().IsSome() || zeroSt.PromptTimeout().IsSome() {
		t.Fatal("零值 VaultStatus 未满足失败关闭不变量")
	}

	compat, err := ports.NewVaultStatus(ports.VaultStatusSpec{State: ports.VaultStateLocked, KnownStores: []string{"offline"}})
	if err != nil {
		t.Fatalf("NewVaultStatus(compat): %v", err)
	}
	if compat.UnlockMode().IsSome() || compat.EffectiveUnlockMode() != ports.VaultUnlockModePassphrase ||
		compat.NonInteractive() || compat.PromptTimeout().IsSome() {
		t.Fatalf("兼容 VaultStatus 属性异常: %+v", compat)
	}

	assertFullVaultStatusRoundTrip(t)
	assertInvalidVaultStatusRejected(t)
}

func assertFullVaultStatusRoundTrip(t *testing.T) {
	t.Helper()
	pt := algebraic.FromStdDuration(15 * time.Second)
	full, err := ports.NewVaultStatus(ports.VaultStatusSpec{
		State:          ports.VaultStateUnlocked,
		KnownStores:    []string{"ci"},
		Detail:         "key-file-store",
		UnlockMode:     algebraic.Some(ports.VaultUnlockModeKeyFile),
		NonInteractive: true,
		PromptTimeout:  algebraic.Some(pt),
	})
	if err != nil {
		t.Fatalf("NewVaultStatus(full): %v", err)
	}
	gotPT, okPT := full.PromptTimeout().Get()
	if full.EffectiveUnlockMode() != ports.VaultUnlockModeKeyFile || !full.NonInteractive() || !okPT || !gotPT.Equal(pt) {
		t.Fatalf("full VaultStatus 属性异常: %+v", full)
	}
	rawJSON, err := jsonv2.Marshal(full, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("jsonv2.Marshal: %v", err)
	}
	var decoded ports.VaultStatus
	if err := jsonv2.Unmarshal(rawJSON, &decoded); err != nil || !full.Equal(decoded) {
		t.Fatalf("VaultStatus JSON v2 往返失配: err=%v decoded=%+v", err, decoded)
	}
	diffNI, _ := ports.NewVaultStatus(ports.VaultStatusSpec{
		State: ports.VaultStateUnlocked, KnownStores: []string{"ci"}, Detail: "key-file-store",
		UnlockMode: algebraic.Some(ports.VaultUnlockModeKeyFile), NonInteractive: false, PromptTimeout: algebraic.Some(pt),
	})
	if full.Equal(diffNI) {
		t.Fatal("NonInteractive 差异必须使 VaultStatus.Equal 返回 false")
	}
}

func assertInvalidVaultStatusRejected(t *testing.T) {
	t.Helper()
	for _, badSpec := range []ports.VaultStatusSpec{
		{State: ports.VaultStateLocked, UnlockMode: algebraic.Some(ports.VaultUnlockModeInvalid)},
		{State: ports.VaultStateLocked, PromptTimeout: algebraic.Some(algebraic.ZeroDuration())},
		{State: ports.VaultStateLocked, PromptTimeout: algebraic.Some(algebraic.FromStdDuration(-time.Second))},
	} {
		if _, err := ports.NewVaultStatus(badSpec); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("非法 VaultStatusSpec %+v 期望 ErrInvalidArgument，实际=%v", badSpec, err)
		}
	}
	for _, badJSON := range []string{
		`{"state":"locked","unlock_mode":"bogus"}`,
		`{"state":"locked","prompt_timeout":"0s"}`,
		`{"state":"locked","prompt_timeout":"-1s"}`,
	} {
		var st ports.VaultStatus
		if err := jsonv2.Unmarshal([]byte(badJSON), &st); err == nil {
			t.Fatalf("非法 VaultStatus JSON %s 必须失败关闭", badJSON)
		}
	}
}
