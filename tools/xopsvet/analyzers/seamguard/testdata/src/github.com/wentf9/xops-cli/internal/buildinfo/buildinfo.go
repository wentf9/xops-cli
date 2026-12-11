package buildinfo

import "runtime/debug"

// ResolveBuildInfo 位于规范属主包 internal/buildinfo，允许调用 runtime/debug.ReadBuildInfo。
func ResolveBuildInfo() (*debug.BuildInfo, bool) {
	return debug.ReadBuildInfo()
}
