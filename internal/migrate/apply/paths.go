package apply

import (
	"path"
	"runtime"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

// ResolvePathUnderBase 将本地文件或目录路径按以下确定性优先级规范化为严格绝对路径（以 '/' 分隔）：
//  1. "~" / "~/" / "~\"：以绝对 homeDir 为锚点展开并折叠 "." / ".."；
//  2. 绝对路径（POSIX "/"、Windows "X:/" / "X:\"）及禁止前缀（"\" / "\\" UNC / "//" / "X:rel"）：
//     绝不锚定至 baseDir，按绝对路径规范化并交由 pathalg.ParseLocalDir 强制校验（禁止前缀失败关闭）；
//  3. 所有其余非绝对相对路径（含 "./foo"、"../foo"、"./sub/foo"、"sub\foo"、"foo.yaml"、"."）：
//     一律以绝对 baseDir 为锚点执行确定性词法拼接与 "." / ".." 折叠，严禁静默退化为进程 CWD。
func ResolvePathUnderBase(raw string, baseDir, homeDir pathalg.LocalDir) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasPathControlChars(trimmed) {
		return "", pathalg.ErrInvalidLocalSource
	}
	candidate, err := resolveAbsCandidate(trimmed, baseDir, homeDir)
	if err != nil {
		return "", err
	}
	dir, err := pathalg.ParseLocalDir(candidate)
	if err != nil {
		return "", err
	}
	if !dir.IsAbs() {
		return "", pathalg.ErrInvalidLocalDir
	}
	return dir.String(), nil
}

// SplitScopedFilePath 将本地文件路径（支持 "~/"/"~\" 展开、相对 baseDir 路径或绝对路径）
// 确定性锚定并拆解为严格绝对的 parentDir（rootDir.IsAbs() == true）与单段相对文件名 fileDest，
// 供 ScopedRootFS 零裸 OS I/O 读写使用，绝不静默回退为 LocalPathRelative / 进程 CWD。
func SplitScopedFilePath(raw string, baseDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasPathControlChars(trimmed) || hasTrailingDirToken(trimmed) {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), pathalg.ErrInvalidLocalSource
	}
	absPath, err := ResolvePathUnderBase(trimmed, baseDir, homeDir)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	return splitAbsoluteFilePath(absPath)
}

func resolveAbsCandidate(trimmed string, baseDir, homeDir pathalg.LocalDir) (string, error) {
	if isTildePath(trimmed) {
		return resolveTildeCandidate(trimmed, homeDir)
	}
	if isDisallowedOrDirectAbsPrefix(trimmed) {
		return normalizeDirectAbsPath(trimmed)
	}
	if !baseDir.IsValid() || !baseDir.IsAbs() {
		return "", pathalg.ErrInvalidLocalDir
	}
	return joinAndCleanUnderAbsDir(baseDir, trimmed), nil
}

func resolveTildeCandidate(trimmed string, homeDir pathalg.LocalDir) (string, error) {
	if !homeDir.IsValid() || !homeDir.IsAbs() {
		return "", pathalg.ErrInvalidLocalDir
	}
	if trimmed == "~" {
		return homeDir.String(), nil
	}
	return joinAndCleanUnderAbsDir(homeDir, trimmed[2:]), nil
}

func isTildePath(trimmed string) bool {
	return trimmed == "~" || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`)
}

// isDisallowedOrDirectAbsPrefix 判断输入是否为绝对路径（POSIX "/"、Windows "X:/" / "X:\"）
// 或绝不可拼接至 baseDir 的特殊前缀（UNC "\\server\share"、前导 "\"、"//"、"/??"、盘符相对 "C:foo"）。
func isDisallowedOrDirectAbsPrefix(trimmed string) bool {
	return strings.HasPrefix(trimmed, "/") ||
		strings.HasPrefix(trimmed, `\`) ||
		hasWindowsDrivePrefix(trimmed)
}

func normalizeDirectAbsPath(trimmed string) (string, error) {
	if strings.HasPrefix(trimmed, `\`) || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/??/") || trimmed == "/??" {
		return trimmed, nil
	}
	if hasWindowsDrivePrefix(trimmed) {
		if len(trimmed) < 3 || (trimmed[2] != '/' && trimmed[2] != '\\') {
			return trimmed, nil
		}
		drive := toUpperASCII(trimmed[0])
		rest := strings.ReplaceAll(trimmed[3:], `\`, "/")
		return string([]byte{drive, ':'}) + path.Clean("/"+rest), nil
	}
	if strings.ContainsRune(trimmed, '\\') {
		return trimmed, nil
	}
	return path.Clean(trimmed), nil
}

// joinAndCleanUnderAbsDir 将任意相对路径（自动兼容 POSIX "/" 与 Windows "\" 分隔符）
// 确定性词法拼接至绝对锚点目录并折叠 "." / ".." 段，始终产出严格绝对路径文本。
func joinAndCleanUnderAbsDir(anchor pathalg.LocalDir, rel string) string {
	relSlash := strings.ReplaceAll(rel, `\`, "/")
	if anchor.Kind() == pathalg.LocalPathWindowsDrive {
		rawAnchor := anchor.String()
		return rawAnchor[:2] + path.Clean(rawAnchor[2:]+"/"+relSlash)
	}
	return path.Clean(anchor.String() + "/" + relSlash)
}

func splitAbsoluteFilePath(raw string) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	norm := strings.ReplaceAll(raw, `\`, "/")
	if strings.HasSuffix(norm, "/") {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), pathalg.ErrInvalidLocalSource
	}
	dirPart := path.Dir(norm)
	basePart := path.Base(norm)
	if dirPart == "." || dirPart == "" || basePart == "." || basePart == ".." || basePart == "/" || basePart == "" {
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
	// 硬断言父目录严格为绝对路径，彻底杜绝静默退化为 LocalPathRelative / 进程 CWD。
	if !rootDir.IsAbs() {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), pathalg.ErrInvalidLocalDir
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
		trimmed = strings.TrimSpace(defaultRel)
	}
	if trimmed == "" {
		return zeroVal[pathalg.LocalDir](), pathalg.ErrInvalidLocalDir
	}
	absPath, err := ResolvePathUnderBase(trimmed, baseDir, homeDir)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), err
	}
	dir, err := pathalg.ParseLocalDir(absPath)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), err
	}
	if !dir.IsAbs() {
		return zeroVal[pathalg.LocalDir](), pathalg.ErrInvalidLocalDir
	}
	return dir, nil
}

func hasTrailingDirToken(raw string) bool {
	norm := strings.ReplaceAll(raw, `\`, "/")
	return norm == "~" || norm == "." || norm == ".." ||
		strings.HasSuffix(norm, "/") ||
		strings.HasSuffix(norm, "/.") ||
		strings.HasSuffix(norm, "/..")
}

func hasPathControlChars(raw string) bool {
	for i := range len(raw) {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return true
		}
	}
	return false
}

func hasWindowsDrivePrefix(raw string) bool {
	return len(raw) >= 2 && isASCIIAlpha(raw[0]) && raw[1] == ':'
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func toUpperASCII(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - ('a' - 'A')
	}
	return b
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
