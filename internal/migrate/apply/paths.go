package apply

import (
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/migrate/apply/internal/applypath"
)

// ResolvePathUnderBase 将本地文件或目录路径确定性规范化为严格绝对路径（委托 internal/applypath 单源实现）。
func ResolvePathUnderBase(raw string, baseDir, homeDir pathalg.LocalDir) (string, error) {
	return applypath.ResolvePathUnderBase(raw, baseDir, homeDir)
}

// SplitScopedFilePath 将本地文件路径确定性锚定并拆解为绝对父目录与单段沙箱文件名（委托 internal/applypath 单源实现）。
func SplitScopedFilePath(raw string, baseDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	return applypath.SplitScopedFilePath(raw, baseDir, homeDir)
}

func resolveDirUnderBase(raw, defaultRel string, baseDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, error) {
	return applypath.ResolveDirUnderBase(raw, defaultRel, baseDir, homeDir)
}

func isTildePath(trimmed string) bool { return applypath.IsTildePath(trimmed) }

func joinLocalDirDestString(dir pathalg.LocalDir, dest pathalg.LocalRootedDest) string {
	return applypath.JoinLocalDirDestString(dir, dest)
}

func resolveHomeDir(explicit pathalg.LocalDir, env ports.EnvPort) pathalg.LocalDir {
	return applypath.ResolveHomeDir(explicit, env)
}

func splitDirParent(dir pathalg.LocalDir) (pathalg.LocalDir, pathalg.LocalRootedDest, bool, error) {
	return applypath.SplitDirParent(dir)
}

func samePhysicalPath(a, b string) (bool, error) { return applypath.SamePhysicalPath(a, b) }

func pathsOverlap(a, b string) (bool, error) { return applypath.PathsOverlap(a, b) }

func zeroVal[T any]() (z T) { return z }
