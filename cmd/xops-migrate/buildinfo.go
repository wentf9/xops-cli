package main

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/wentf9/xops-cli/internal/i18n"
)

// buildVersion 接收 Makefile LDFLAGS `-X 'main.buildVersion=...'` 注入的只读发布版本号。
//
//xops:buildvar
var buildVersion string

// buildCommit 接收 Makefile LDFLAGS `-X 'main.buildCommit=...'` 注入的只读提交哈希。
//
//xops:buildvar
var buildCommit string

// buildTime 接收 Makefile LDFLAGS `-X 'main.buildTime=...'` 注入的只读构建时间戳。
//
//xops:buildvar
var buildTime string

// buildInfo 封装独立迁移二进制 cmd/xops-migrate 的只读构建元信息（零全局可变状态）。
type buildInfo struct {
	Version   string
	Commit    string
	BuildTime string
	GoVersion string
	Platform  string
}

// versionView 描述 `xops-migrate version --json` 的规范 JSON/v2 结构化版本视图。
type versionView struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"build_time"`
	GoVersion string `json:"go_version"`
	Platform  string `json:"platform,omitzero"`
}

// normalized 返回将空白字段规范回退为确定性默认值后的 buildInfo 副本。
func (b buildInfo) normalized() buildInfo {
	out := buildInfo{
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

// newVersionView 将 buildInfo 规范化为供 JSON/v2 编码输出的 versionView。
func newVersionView(info buildInfo) versionView {
	return versionView(info.normalized())
}

// formatVersionLocalized 使用指定 Localizer 将构建元信息渲染为双语多行版本输出。
func formatVersionLocalized(loc *i18n.Localizer, info buildInfo) string {
	norm := info.normalized()
	goLine := norm.GoVersion
	if norm.Platform != "" {
		goLine = fmt.Sprintf("%s (%s)", norm.GoVersion, norm.Platform)
	}
	return ensureLocalizer(loc).T(
		i18n.KeyMigrateCLIVersionOutput,
		i18n.BoundStr("version", norm.Version),
		i18n.BoundStr("commit", norm.Commit),
		i18n.BoundStr("built", norm.BuildTime),
		i18n.BoundStr("go", goLine),
	)
}

// currentBuildInfo 读取链接期注入的只读构建变量，并在未注入时回退至 runtime/debug.ReadBuildInfo()。
func currentBuildInfo() buildInfo {
	bi, _ := debug.ReadBuildInfo()
	return resolveBuildInfo(
		buildVersion,
		buildCommit,
		buildTime,
		bi,
		runtime.Version(),
		runtime.GOOS+"/"+runtime.GOARCH,
	)
}

func resolveBuildInfo(ver, commit, built string, bi *debug.BuildInfo, runtimeVer, platform string) buildInfo {
	out := buildInfo{
		Version:   strings.TrimSpace(ver),
		Commit:    strings.TrimSpace(commit),
		BuildTime: strings.TrimSpace(built),
		GoVersion: strings.TrimSpace(runtimeVer),
		Platform:  strings.TrimSpace(platform),
	}
	if bi == nil {
		return out.normalized()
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
	return out.normalized()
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
