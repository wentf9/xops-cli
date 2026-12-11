package buildinfo_test

import (
	"bytes"
	"runtime/debug"
	"testing"

	"github.com/wentf9/xops-cli/internal/buildinfo"
)

func TestResolveBuildInfo_PrecedenceAndFallback(t *testing.T) {
	bi := &debug.BuildInfo{
		GoVersion: "go1.27.0",
		Main:      debug.Module{Version: "v2.5.1"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "abcdef123456"},
			{Key: "vcs.time", Value: "2026-11-25T01:02:03Z"},
			{Key: "vcs.modified", Value: "true"},
		},
	}

	explicit := buildinfo.ResolveBuildInfo("v2.5.0-dev", "deadbeef", "2026-11-25T00:00:00Z", bi, "go1.27.0", "linux/amd64")
	if explicit.Version != "v2.5.0-dev" || explicit.Commit != "deadbeef" || explicit.BuildTime != "2026-11-25T00:00:00Z" {
		t.Fatalf("explicit override failed: %+v", explicit)
	}

	fallback := buildinfo.ResolveBuildInfo("", "", "", bi, "go1.27.0", "darwin/arm64")
	if fallback.Version != "v2.5.1" || fallback.Commit != "abcdef123456-dirty" || fallback.BuildTime != "2026-11-25T01:02:03Z" || fallback.Platform != "darwin/arm64" {
		t.Fatalf("vcs fallback failed: %+v", fallback)
	}

	nilFallback := buildinfo.ResolveBuildInfo("", "", "", nil, "go1.27.0", "windows/amd64")
	if nilFallback.Version != "dev" || nilFallback.Commit != "unknown" || nilFallback.BuildTime != "unknown" || nilFallback.GoVersion != "go1.27.0" {
		t.Fatalf("nil fallback failed: %+v", nilFallback)
	}
}

func TestWriteCanonicalJSON_DeterministicWithNewline(t *testing.T) {
	var buf bytes.Buffer
	view := buildinfo.NewVersionView(buildinfo.BuildInfo{
		Version:   "v2.6.0",
		Commit:    "cafe",
		BuildTime: "2026-12-01T00:00:00Z",
		GoVersion: "go1.27.0",
		Platform:  "linux/amd64",
	})
	if err := buildinfo.WriteCanonicalJSON(&buf, view); err != nil {
		t.Fatalf("WriteCanonicalJSON failed: %v", err)
	}
	want := "{\"version\":\"v2.6.0\",\"commit\":\"cafe\",\"build_time\":\"2026-12-01T00:00:00Z\",\"go_version\":\"go1.27.0\",\"platform\":\"linux/amd64\"}\n"
	if buf.String() != want {
		t.Fatalf("WriteCanonicalJSON = %q, want %q", buf.String(), want)
	}
}

func TestClassifyVersion_DevGitDescribeDirtyAndPseudo(t *testing.T) {
	cases := []struct {
		raw      string
		wantBase string
		wantDev  bool
		wantOK   bool
	}{
		// Official releases and prereleases.
		{"v0.17.0", "v0.17.0", false, true},
		{"0.17.0", "0.17.0", false, true},
		{"v0.17.0-rc.1", "v0.17.0-rc.1", false, true},
		{"v0.17.0+build.1", "v0.17.0+build.1", false, true},
		{"v0.17.0-alpha-1", "v0.17.0-alpha-1", false, true},
		{"v0.17.0-1-g123", "v0.17.0-1-g123", false, true},
		{"v0.17.0-1-gzzzz", "v0.17.0-1-gzzzz", false, true},

		// git describe post-tag and dirty builds.
		{"v0.17.0-4-g81f2dcb9", "v0.17.0", true, true},
		{"0.17.0-4-g81f2dcb9", "0.17.0", true, true},
		{"v0.17.0-0-g81f2dcb9", "v0.17.0", true, true},
		{"v0.17.0-4-g81f2dcb9-dirty", "v0.17.0", true, true},
		{"v0.17.0-4-g81f2dcb9-DIRTY", "v0.17.0", true, true},
		{"v0.17.0-rc.1-4-g81f2dcb9", "v0.17.0-rc.1", true, true},
		{"v0.17.0-rc.1-4-g81f2dcb9-dirty", "v0.17.0-rc.1", true, true},
		{"v0.17.0-dirty", "v0.17.0", true, true},
		{"v0.17.0+dirty", "v0.17.0", true, true},
		{"v0.17.0-rc.1-dirty", "v0.17.0-rc.1", true, true},
		{"v0.17.0-dirty+build.1", "", true, false},

		// Go module pseudo-versions (all 3 forms + dirty).
		{"v0.0.0-20261211075303-81f2dcb91234", "v0.0.0-20261211075303-81f2dcb91234", true, true},
		{"v0.17.1-0.20261211075303-81f2dcb91234", "v0.17.1-0.20261211075303-81f2dcb91234", true, true},
		{"v0.17.1-0.20261211075303-81f2dcb91234+dirty", "v0.17.1-0.20261211075303-81f2dcb91234", true, true},
		{"v0.17.0-rc.1.0.20261211075303-81f2dcb91234", "v0.17.0-rc.1.0.20261211075303-81f2dcb91234", true, true},

		// Unversioned dev sentinels and non-SemVer strings.
		{"", "", true, false},
		{"  ", "", true, false},
		{"dev", "", true, false},
		{"DEV", "", true, false},
		{"(devel)", "", true, false},
		{"unknown", "", true, false},
		{"81f2dcb9", "", true, false},
		{"81f2dcb9-dirty", "", true, false},
		{"not-a-semver", "", true, false},
		{"v99999999999999999999999999.0.0", "", true, false},
	}

	for _, tc := range cases {
		base, isDev, ok := buildinfo.ClassifyVersion(tc.raw)
		if base != tc.wantBase || isDev != tc.wantDev || ok != tc.wantOK {
			t.Fatalf("ClassifyVersion(%q) = (%q, %v, %v), want (%q, %v, %v)",
				tc.raw, base, isDev, ok, tc.wantBase, tc.wantDev, tc.wantOK)
		}
		if gotDev := buildinfo.IsDevVersion(tc.raw); gotDev != tc.wantDev {
			t.Fatalf("IsDevVersion(%q) = %v, want %v", tc.raw, gotDev, tc.wantDev)
		}
	}
}
