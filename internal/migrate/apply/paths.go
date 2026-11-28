package apply

import (
	"path"
	"runtime"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

// SplitScopedFilePath 将本地文件路径（支持 "~/" 展开、相对 baseDir 的路径或绝对路径）
// 拆解为 (parentDir pathalg.LocalDir, fileName pathalg.LocalRootedDest)，
// 确保文件名为单段相对路径且父目录已归一化，供 ScopedRootFS 零裸 OS I/O 读写使用。
func SplitScopedFilePath(raw string, baseDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), pathalg.ErrInvalidLocalSource
	}
	expanded := expandTildePrefix(trimmed, homeDir)
	if rel, err := pathalg.ParseLocalRootedDest(expanded); err == nil {
		return splitRelativeUnderBase(baseDir, rel)
	}
	return splitAbsoluteFilePath(expanded)
}

func splitRelativeUnderBase(baseDir pathalg.LocalDir, rel pathalg.LocalRootedDest) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	if !baseDir.IsValid() {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), pathalg.ErrInvalidLocalDir
	}
	segs := rel.Segments()
	parent := baseDir
	for i := range len(segs) - 1 {
		var err error
		parent, err = parent.JoinComponent(segs[i])
		if err != nil {
			return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
		}
	}
	leaf, err := pathalg.ParseLocalRootedDest(segs[len(segs)-1])
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	return parent, leaf, nil
}

func splitAbsoluteFilePath(raw string) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	norm := strings.ReplaceAll(raw, `\`, "/")
	dirPart := path.Dir(norm)
	basePart := path.Base(norm)
	if dirPart == "." || dirPart == "" || basePart == "." || basePart == "/" || basePart == "" {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), pathalg.ErrInvalidLocalSource
	}
	// Windows 盘符根目录（如 "C:"）补全斜杠以满足 pathalg.ParseLocalDir。
	if len(dirPart) == 2 && dirPart[1] == ':' {
		dirPart += "/"
	}
	rootDir, err := pathalg.ParseLocalDir(dirPart)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	fileDest, err := pathalg.ParseLocalRootedDest(basePart)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	return rootDir, fileDest, nil
}

func resolveDirUnderBase(raw, defaultRel string, baseDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = defaultRel
	}
	expanded := expandTildePrefix(trimmed, homeDir)
	if rel, err := pathalg.ParseLocalRootedDest(expanded); err == nil {
		return joinRootedDestDir(baseDir, rel)
	}
	return pathalg.ParseLocalDir(expanded)
}

func joinRootedDestDir(base pathalg.LocalDir, rel pathalg.LocalRootedDest) (pathalg.LocalDir, error) {
	cur := base
	for _, seg := range rel.Segments() {
		var err error
		cur, err = cur.JoinComponent(seg)
		if err != nil {
			return zeroVal[pathalg.LocalDir](), err
		}
	}
	return cur, nil
}

func expandTildePrefix(raw string, homeDir pathalg.LocalDir) string {
	if !homeDir.IsValid() {
		return raw
	}
	if strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		return strings.TrimRight(homeDir.String(), `/\`) + "/" + raw[2:]
	}
	return raw
}

func joinLocalDirDestString(dir pathalg.LocalDir, dest pathalg.LocalRootedDest) string {
	if joined, err := dir.JoinDest(dest); err == nil {
		return joined.String()
	}
	return strings.TrimRight(dir.String(), "/") + "/" + dest.String()
}

func resolveHomeDir(explicit pathalg.LocalDir, env ports.EnvPort) pathalg.LocalDir {
	if explicit.IsValid() {
		return explicit
	}
	if env == nil {
		return zeroVal[pathalg.LocalDir]()
	}
	id, err := env.LookupLocalIdentity()
	if err != nil || strings.TrimSpace(id.HomeDir()) == "" {
		return zeroVal[pathalg.LocalDir]()
	}
	parsed, err := pathalg.ParseLocalDir(id.HomeDir())
	if err != nil {
		return zeroVal[pathalg.LocalDir]()
	}
	return parsed
}

// splitDirParent 将非根目录拆分为 (parentDir, leafName, isSplittable, err)，
// 供上层经 ScopedRootFS 对目录本身执行 Lstat 防覆盖检查；对文件系统根目录返回 (zero, zero, false, nil)。
func splitDirParent(dir pathalg.LocalDir) (pathalg.LocalDir, pathalg.LocalRootedDest, bool, error) {
	if !dir.IsValid() {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), false, pathalg.ErrInvalidLocalDir
	}
	norm := strings.TrimRight(strings.ReplaceAll(dir.String(), `\`, "/"), "/")
	if norm == "" || (len(norm) == 2 && norm[1] == ':') {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), false, nil
	}
	parent, leaf, err := splitAbsoluteFilePath(norm)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), false, err
	}
	return parent, leaf, true, nil
}

// samePhysicalPath 使用 osfs.ResolvePhysicalPath（抗悬空软链）比较两个本地路径是否指向同一物理位置；
// 遇符号链接环、不透明重解析点或非法路径严格返回 error（失败关闭）。
func samePhysicalPath(a, b string) (bool, error) {
	if strings.TrimSpace(a) == "" || strings.TrimSpace(b) == "" {
		return false, nil
	}
	pa, err := osfs.ResolvePhysicalPath(a)
	if err != nil {
		return false, err
	}
	pb, err := osfs.ResolvePhysicalPath(b)
	if err != nil {
		return false, err
	}
	return equalNormPath(pa, pb), nil
}

// pathsOverlap 报告目录 a 与目录 b 是否相同或存在父子嵌套关系，
// 用于阻断目标离线库落入旧离线库目录内造成旧资产污染；遇路径解析失败严格失败关闭。
func pathsOverlap(a, b string) (bool, error) {
	same, err := samePhysicalPath(a, b)
	if err != nil || same {
		return same, err
	}
	insideAB, err := osfs.IsPathWithinRoot(a, b)
	if err != nil || insideAB {
		return insideAB, err
	}
	return osfs.IsPathWithinRoot(b, a)
}

func equalNormPath(a, b string) bool {
	na := strings.TrimRight(strings.ReplaceAll(a, `\`, "/"), "/")
	nb := strings.TrimRight(strings.ReplaceAll(b, `\`, "/"), "/")
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(na, nb)
	}
	return na == nb
}

func zeroVal[T any]() (z T) { return z }
