package updater

import (
	"errors"
	"testing"
)

func TestParseSemVerAndNormalizeTag(t *testing.T) {
	validCases := []struct {
		raw      string
		wantTag  string
		wantMaj  uint64
		wantMin  uint64
		wantPat  uint64
		wantPre  int
		wantMeta string
	}{
		{"v2.0.0", "v2.0.0", 2, 0, 0, 0, ""},
		{"2.1.3", "v2.1.3", 2, 1, 3, 0, ""},
		{"v2.1.0-rc.1", "v2.1.0-rc.1", 2, 1, 0, 2, ""},
		{"v0.0.1-alpha.1+build.42", "v0.0.1-alpha.1+build.42", 0, 0, 1, 2, "build.42"},
		{"1.2.3+20130313144700", "v1.2.3+20130313144700", 1, 2, 3, 0, "20130313144700"},
	}
	for _, tc := range validCases {
		sv, err := ParseSemVer(tc.raw)
		if err != nil {
			t.Fatalf("ParseSemVer(%q) unexpected error: %v", tc.raw, err)
		}
		if !sv.Valid || sv.Major != tc.wantMaj || sv.Minor != tc.wantMin || sv.Patch != tc.wantPat || len(sv.PreRelease) != tc.wantPre || sv.Build != tc.wantMeta {
			t.Fatalf("ParseSemVer(%q) = %+v", tc.raw, sv)
		}
		tag, err := NormalizeTag(tc.raw)
		if err != nil || tag != tc.wantTag {
			t.Fatalf("NormalizeTag(%q) = (%q, %v), want %q", tc.raw, tag, err, tc.wantTag)
		}
	}

	invalid := []string{
		"", "dev", "v", "v1", "v1.2", "v1.2.3.4",
		"v01.2.3", "v1.02.3", "v1.2.03",
		"v1.2.3-", "v1.2.3+", "v1.2.3-01", "v1.2.3-rc..1", "v1.2.3-rc!1", "v1.2.3+bad_meta",
	}
	for _, raw := range invalid {
		if _, err := ParseSemVer(raw); !errors.Is(err, ErrInvalidRelease) {
			t.Fatalf("ParseSemVer(%q) err=%v, want ErrInvalidRelease", raw, err)
		}
	}
}

func TestCompareSemVerPrecedence(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v1.0.0", "v1.0.0", 0},
		{"v1.0.0+build.1", "v1.0.0+build.2", 0},
		{"v2.0.0", "v1.9.9", 1},
		{"v1.2.0", "v1.10.0", -1},
		{"v1.0.0-alpha", "v1.0.0", -1},
		{"v1.0.0", "v1.0.0-rc.1", 1},
		{"v1.0.0-alpha", "v1.0.0-alpha.1", -1},
		{"v1.0.0-alpha.1", "v1.0.0-alpha.beta", -1},
		{"v1.0.0-rc.2", "v1.0.0-rc.10", -1},
		{"v1.0.0-beta.2", "v1.0.0-beta.11", -1},
	}
	for _, tc := range cases {
		got, err := CompareStrings(tc.a, tc.b)
		if err != nil {
			t.Fatalf("CompareStrings(%q, %q) err=%v", tc.a, tc.b, err)
		}
		if got != tc.want {
			t.Fatalf("CompareStrings(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		newer, err := IsNewer(tc.a, tc.b)
		if err != nil || newer != (tc.want > 0) {
			t.Fatalf("IsNewer(%q, %q) = (%v, %v), want %v", tc.a, tc.b, newer, err, tc.want > 0)
		}
	}
}

func TestIsDevVersion(t *testing.T) {
	devCases := []string{
		"", "  ", "dev", "DEV", "(devel)", "unknown",
		"v2.0.0-dirty", "v2.0.0+dirty", "v2.0.0-rc.1-dirty",
		"v0.17.0-4-g81f2dcb9", "v0.17.0-4-g81f2dcb9-dirty",
		"v0.17.0-0-g81f2dcb9", "v0.17.0-rc.1-4-g81f2dcb9",
		"v0.0.0-20261211075303-81f2dcb91234",
		"v0.17.1-0.20261211075303-81f2dcb91234",
		"v0.17.0-rc.1.0.20261211075303-81f2dcb91234",
		"81f2dcb9", "81f2dcb9-dirty", "not-a-semver",
	}
	for _, v := range devCases {
		if !IsDevVersion(v) {
			t.Fatalf("IsDevVersion(%q) = false, want true", v)
		}
	}
	releaseCases := []string{
		"v2.0.0", "2.0.0", "v2.1.0-rc.1", "v2.1.0+abc",
		"v2.1.0-alpha-1", "v2.1.0-1-g123", "v2.1.0-1-gzzzz",
	}
	for _, v := range releaseCases {
		if IsDevVersion(v) {
			t.Fatalf("IsDevVersion(%q) = true, want false", v)
		}
	}
}
