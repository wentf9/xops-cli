package osfs

import (
	"path/filepath"
	"runtime"

	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
)

// ResolvePhysicalPath 自根向叶逐分量无跟随展开已存在及悬空符号链接/重解析点（上限 40 跳），返回规范物理路径。
func ResolvePhysicalPath(raw string) (string, error) {
	return osfsutil.ResolveRawPhysicalPath(raw, makeAbsWithoutClean, osfsutil.PhysicalPathOps{IsWindows: runtime.GOOS == "windows", Probe: probePhysicalNodeOS})
}

// IsPathWithinRoot 先经 ResolvePhysicalPath 规范化双方路径，再按段边界判定目标是否位于根目录内（windows || darwin 折叠大小写）。
func IsPathWithinRoot(targetPath, rootPath string) (bool, error) {
	ops := osfsutil.PhysicalPathOps{IsWindows: runtime.GOOS == "windows", Probe: probePhysicalNodeOS}
	return osfsutil.IsRawPathWithinRoot(targetPath, rootPath, makeAbsWithoutClean, ops, runtime.GOOS == "windows" || runtime.GOOS == "darwin")
}

// makeAbsWithoutClean 在严禁预调 filepath.Clean（避免词法提前折叠 symlink/.. 绕过软链展开）的前提下将原始路径转为绝对路径。
func makeAbsWithoutClean(raw string) (string, error) {
	if filepath.IsAbs(raw) {
		return raw, nil
	}
	return osfsutil.JoinAbsPhysicalRaw(raw, func() (string, error) { return filepath.Abs(".") }, runtime.GOOS == "windows")
}
