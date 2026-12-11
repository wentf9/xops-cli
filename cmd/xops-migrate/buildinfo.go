package main

import (
	"fmt"

	"github.com/wentf9/xops-cli/internal/buildinfo"
	"github.com/wentf9/xops-cli/internal/i18n"
)

//xops:buildvar
var buildVersion string

//xops:buildvar
var buildCommit string

//xops:buildvar
var buildTime string

type buildInfo = buildinfo.BuildInfo

type versionView = buildinfo.VersionView

func newVersionView(info buildInfo) versionView {
	return buildinfo.NewVersionView(info)
}

func formatVersionLocalized(loc *i18n.Localizer, info buildInfo) string {
	norm := info.Normalized()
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

func currentBuildInfo() buildInfo {
	return buildinfo.Current(buildVersion, buildCommit, buildTime)
}
