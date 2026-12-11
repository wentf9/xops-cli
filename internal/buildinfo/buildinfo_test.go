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
