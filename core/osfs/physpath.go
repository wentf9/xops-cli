package osfs

import (
	"path/filepath"
	"runtime"

	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
)

func ResolvePhysicalPath(raw string) (string, error) {
	return osfsutil.ResolveRawPhysicalPath(raw, makeAbsWithoutClean, osfsutil.PhysicalPathOps{IsWindows: runtime.GOOS == "windows", Probe: probePhysicalNodeOS})
}

func IsPathWithinRoot(targetPath, rootPath string) (bool, error) {
	ops := osfsutil.PhysicalPathOps{IsWindows: runtime.GOOS == "windows", Probe: probePhysicalNodeOS}
	return osfsutil.IsRawPathWithinRoot(targetPath, rootPath, makeAbsWithoutClean, ops, runtime.GOOS == "windows" || runtime.GOOS == "darwin")
}

func makeAbsWithoutClean(raw string) (string, error) {
	if filepath.IsAbs(raw) {
		return raw, nil
	}
	return osfsutil.JoinAbsPhysicalRaw(raw, func() (string, error) { return filepath.Abs(".") }, runtime.GOOS == "windows")
}
