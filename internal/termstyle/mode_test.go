package termstyle

import (
	"errors"
	"strings"
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

func TestModeZeroAndMethods(t *testing.T) {
	var zero Mode
	if zero != ModeUnset {
		t.Fatalf("zero Mode = %v, want ModeUnset", zero)
	}
	cases := []struct {
		mode    Mode
		wantStr string
		valid   bool
		isZero  bool
	}{
		{mode: ModeUnset, wantStr: "unset", valid: false, isZero: true},
		{mode: ModeAuto, wantStr: "auto", valid: true, isZero: false},
		{mode: ModeAlways, wantStr: "always", valid: true, isZero: false},
		{mode: ModeNever, wantStr: "never", valid: true, isZero: false},
		{mode: Mode(99), wantStr: "invalid", valid: false, isZero: false},
		{mode: Mode(255), wantStr: "invalid", valid: false, isZero: false},
	}
	for _, tc := range cases {
		if got := tc.mode.IsValid(); got != tc.valid {
			t.Errorf("Mode(%d).IsValid() = %v, want %v", tc.mode, got, tc.valid)
		}
		if got := tc.mode.IsZero(); got != tc.isZero {
			t.Errorf("Mode(%d).IsZero() = %v, want %v", tc.mode, got, tc.isZero)
		}
		if got := tc.mode.String(); got != tc.wantStr {
			t.Errorf("Mode(%d).String() = %q, want %q", tc.mode, got, tc.wantStr)
		}
	}
}

func TestParseModeValid(t *testing.T) {
	cases := []struct {
		raw  string
		want Mode
	}{
		{raw: "auto", want: ModeAuto},
		{raw: "AUTO", want: ModeAuto},
		{raw: "  Auto \t\n", want: ModeAuto},
		{raw: "always", want: ModeAlways},
		{raw: "ALWAYS", want: ModeAlways},
		{raw: "\tAlways\r\n", want: ModeAlways},
		{raw: "never", want: ModeNever},
		{raw: "NEVER", want: ModeNever},
		{raw: " Never ", want: ModeNever},
	}
	for _, tc := range cases {
		got, err := ParseMode(tc.raw)
		if err != nil {
			t.Fatalf("ParseMode(%q) unexpected error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Errorf("ParseMode(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestParseModeInvalid(t *testing.T) {
	inputs := []string{
		"",
		"   ",
		"\t\r\n",
		"yes",
		"no",
		"true",
		"false",
		"1",
		"0",
		"rainbow",
		"auto\x1b[31m",
		"always never",
		string([]byte{0xff, 0xfe}),
	}
	for _, raw := range inputs {
		got, err := ParseMode(raw)
		if got != ModeUnset {
			t.Errorf("ParseMode(%q) mode = %v, want ModeUnset", raw, got)
		}
		if err == nil {
			t.Fatalf("ParseMode(%q) expected error, got nil", raw)
		}
		if !errors.Is(err, ErrInvalidMode) {
			t.Errorf("ParseMode(%q) err %v does not wrap ErrInvalidMode", raw, err)
		}
		node, ok := domi18n.InspectNode(err)
		if !ok || node.Message.ID() != domi18n.KeyCommonFieldInvalid {
			t.Errorf("ParseMode(%q) InspectNode = (%v, %v), want KeyCommonFieldInvalid", raw, node.Message.ID(), ok)
		}
		if !strings.Contains(err.Error(), "color_mode") {
			t.Errorf("ParseMode(%q) err.Error() = %q, want field name color_mode", raw, err.Error())
		}
	}
}

func TestProfileZeroAndMethods(t *testing.T) {
	var zero Profile
	if zero != ProfileNone {
		t.Fatalf("zero Profile = %v, want ProfileNone", zero)
	}
	cases := []struct {
		profile Profile
		wantStr string
		valid   bool
		enabled bool
	}{
		{profile: ProfileNone, wantStr: "none", valid: true, enabled: false},
		{profile: ProfileANSI16, wantStr: "ansi16", valid: true, enabled: true},
		{profile: ProfileANSI256, wantStr: "ansi256", valid: true, enabled: true},
		{profile: ProfileTrueColor, wantStr: "truecolor", valid: true, enabled: true},
		{profile: Profile(4), wantStr: "invalid", valid: false, enabled: false},
		{profile: Profile(255), wantStr: "invalid", valid: false, enabled: false},
	}
	for _, tc := range cases {
		if got := tc.profile.IsValid(); got != tc.valid {
			t.Errorf("Profile(%d).IsValid() = %v, want %v", tc.profile, got, tc.valid)
		}
		if got := tc.profile.Enabled(); got != tc.enabled {
			t.Errorf("Profile(%d).Enabled() = %v, want %v", tc.profile, got, tc.enabled)
		}
		if got := tc.profile.String(); got != tc.wantStr {
			t.Errorf("Profile(%d).String() = %q, want %q", tc.profile, got, tc.wantStr)
		}
	}
}

func TestRoleZeroAndMethods(t *testing.T) {
	var zero Role
	if zero != RoleNone {
		t.Fatalf("zero Role = %v, want RoleNone", zero)
	}
	cases := []struct {
		role    Role
		wantStr string
		valid   bool
	}{
		{role: RoleNone, wantStr: "none", valid: true},
		{role: RoleError, wantStr: "error", valid: true},
		{role: RoleErrorStrong, wantStr: "error_strong", valid: true},
		{role: RoleWarn, wantStr: "warn", valid: true},
		{role: RoleSuccess, wantStr: "success", valid: true},
		{role: RoleInfo, wantStr: "info", valid: true},
		{role: RoleChanged, wantStr: "changed", valid: true},
		{role: RoleDebug, wantStr: "debug", valid: true},
		{role: RoleHeading, wantStr: "heading", valid: true},
		{role: RoleTableHeader, wantStr: "table_header", valid: true},
		{role: RoleLabel, wantStr: "label", valid: true},
		{role: RoleMuted, wantStr: "muted", valid: true},
		{role: RoleAccent, wantStr: "accent", valid: true},
		{role: RoleHint, wantStr: "hint", valid: true},
		{role: RoleHighlight, wantStr: "highlight", valid: true},
		{role: RoleMatch, wantStr: "match", valid: true},
		{role: RoleMatchSel, wantStr: "match_sel", valid: true},
		{role: RoleDir, wantStr: "dir", valid: true},
		{role: RoleSymlink, wantStr: "symlink", valid: true},
		{role: RoleExecutable, wantStr: "executable", valid: true},
		{role: RoleSpecial, wantStr: "special", valid: true},
		{role: RoleSpecial + 1, wantStr: "invalid", valid: false},
		{role: Role(255), wantStr: "invalid", valid: false},
	}
	seen := make(map[string]bool, len(cases))
	for _, tc := range cases {
		if got := tc.role.IsValid(); got != tc.valid {
			t.Errorf("Role(%d).IsValid() = %v, want %v", tc.role, got, tc.valid)
		}
		gotStr := tc.role.String()
		if gotStr != tc.wantStr {
			t.Errorf("Role(%d).String() = %q, want %q", tc.role, gotStr, tc.wantStr)
		}
		if tc.valid && seen[gotStr] {
			t.Errorf("duplicate Role.String() value %q", gotStr)
		}
		seen[gotStr] = true
	}
}
