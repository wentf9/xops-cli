// Package buildinfo 提供只读构建元信息解析与规范 JSON/v2 输出。
package buildinfo

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"io"
	"runtime"
	"runtime/debug"
	"strings"
)

type BuildInfo struct {
	Version   string
	Commit    string
	BuildTime string
	GoVersion string
	Platform  string
}

type VersionView struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"build_time"`
	GoVersion string `json:"go_version"`
	Platform  string `json:"platform,omitzero"`
}

func (b BuildInfo) Normalized() BuildInfo {
	out := BuildInfo{
		Version:   strings.TrimSpace(b.Version),
		Commit:    strings.TrimSpace(b.Commit),
		BuildTime: strings.TrimSpace(b.BuildTime),
		GoVersion: strings.TrimSpace(b.GoVersion),
		Platform:  strings.TrimSpace(b.Platform),
	}
	if out.Version == "" {
		out.Version = "dev"
	}
	if out.Commit == "" {
		out.Commit = "unknown"
	}
	if out.BuildTime == "" {
		out.BuildTime = "unknown"
	}
	if out.GoVersion == "" {
		out.GoVersion = "unknown"
	}
	return out
}

func NewVersionView(info BuildInfo) VersionView {
	return VersionView(info.Normalized())
}

func Current(ver, commit, built string) BuildInfo {
	bi, _ := debug.ReadBuildInfo()
	return ResolveBuildInfo(
		ver,
		commit,
		built,
		bi,
		runtime.Version(),
		runtime.GOOS+"/"+runtime.GOARCH,
	)
}

func ResolveBuildInfo(ver, commit, built string, bi *debug.BuildInfo, runtimeVer, platform string) BuildInfo {
	out := BuildInfo{
		Version:   strings.TrimSpace(ver),
		Commit:    strings.TrimSpace(commit),
		BuildTime: strings.TrimSpace(built),
		GoVersion: strings.TrimSpace(runtimeVer),
		Platform:  strings.TrimSpace(platform),
	}
	if bi == nil {
		return out.Normalized()
	}
	if out.Version == "" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		out.Version = bi.Main.Version
	}
	if bi.GoVersion != "" {
		out.GoVersion = bi.GoVersion
	}
	vcsRev, vcsTime, vcsDirty := extractVCSSettings(bi.Settings)
	if out.Commit == "" && vcsRev != "" {
		out.Commit = vcsRev
		if vcsDirty {
			out.Commit += "-dirty"
		}
	}
	if out.BuildTime == "" && vcsTime != "" {
		out.BuildTime = vcsTime
	}
	return out.Normalized()
}

func extractVCSSettings(settings []debug.BuildSetting) (rev, built string, dirty bool) {
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			rev = strings.TrimSpace(s.Value)
		case "vcs.time":
			built = strings.TrimSpace(s.Value)
		case "vcs.modified":
			dirty = strings.EqualFold(strings.TrimSpace(s.Value), "true")
		}
	}
	return rev, built, dirty
}

func WriteCanonicalJSON(w io.Writer, v any) error {
	raw, err := jsonv2.Marshal(v, jsonv2.Deterministic(true))
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	buf.Grow(len(raw) + 1)
	_, _ = buf.Write(raw)
	_ = buf.WriteByte('\n')
	_, err = w.Write(buf.Bytes())
	return err
}
