package apply

import (
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/pathwire"
)

func ResolvePathUnderBase(raw string, baseDir, homeDir pathalg.LocalDir) (string, error) {
	return pathwire.ResolvePathUnderBase(raw, baseDir, homeDir)
}

func SplitScopedFilePath(raw string, baseDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	return pathwire.SplitScopedFilePath(raw, baseDir, homeDir)
}

func resolveDirUnderBase(raw, defaultRel string, baseDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, error) {
	return pathwire.ResolveDirUnderBase(raw, defaultRel, baseDir, homeDir)
}

func isTildePath(trimmed string) bool { return pathwire.IsTildePath(trimmed) }

func joinLocalDirDestString(dir pathalg.LocalDir, dest pathalg.LocalRootedDest) string {
	return pathwire.JoinLocalDirDestString(dir, dest)
}

func resolveHomeDir(explicit pathalg.LocalDir, env ports.EnvPort) pathalg.LocalDir {
	return pathwire.ResolveHomeDir(explicit, env)
}

func splitDirParent(dir pathalg.LocalDir) (pathalg.LocalDir, pathalg.LocalRootedDest, bool, error) {
	return pathwire.SplitDirParent(dir)
}

func samePhysicalPath(a, b string) (bool, error) { return pathwire.SamePhysicalPath(a, b) }

func pathsOverlap(a, b string) (bool, error) { return pathwire.PathsOverlap(a, b) }
