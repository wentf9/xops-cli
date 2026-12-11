package cli

import (
	"fmt"

	"github.com/wentf9/xops-cli/internal/buildinfo"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type BuildInfo = buildinfo.BuildInfo

type VersionView = buildinfo.VersionView

func NewVersionView(info BuildInfo) VersionView {
	return buildinfo.NewVersionView(info)
}

func FormatVersion(info BuildInfo) string {
	return FormatVersionLocalized(nil, info)
}

func FormatVersionLocalized(loc *i18n.Localizer, info BuildInfo) string {
	norm := info.Normalized()
	goLine := norm.GoVersion
	if norm.Platform != "" {
		goLine = fmt.Sprintf("%s (%s)", norm.GoVersion, norm.Platform)
	}
	return clikit.EnsureLocalizer(loc).T(
		i18n.KeyCLIVersionOutput,
		i18n.BoundStr("version", norm.Version),
		i18n.BoundStr("commit", norm.Commit),
		i18n.BoundStr("built", norm.BuildTime),
		i18n.BoundStr("go", goLine),
	)
}
