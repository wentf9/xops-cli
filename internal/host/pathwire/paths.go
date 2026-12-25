package pathwire

import (
	"path"
	"runtime"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

func IsTildePath(trimmed string) bool {
	return trimmed == "~" || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`)
}

func ExpandTildePrefix(raw string, homeDir pathalg.LocalDir) string {
	if raw == "~" && homeDir.IsValid() {
		return homeDir.String()
	}
	if strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		return strings.TrimRight(homeDir.String(), `/\`) + "/" + raw[2:]
	}
	return raw
}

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

func ResolveDirUnderBase(raw, defaultRel string, baseDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = strings.TrimSpace(defaultRel)
	}
	if trimmed == "" {
		return algebraic.Zero[pathalg.LocalDir](), pathalg.ErrInvalidLocalDir
	}
	absPath, err := ResolvePathUnderBase(trimmed, baseDir, homeDir)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), err
	}
	dir, err := pathalg.ParseLocalDir(absPath)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), err
	}
	if !dir.IsAbs() {
		return algebraic.Zero[pathalg.LocalDir](), pathalg.ErrInvalidLocalDir
	}
	return dir, nil
}

func SplitScopedFilePath(raw string, baseDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	return SplitScopedFilePathFor(raw, baseDir, homeDir, pathalg.LocalPathFlavorWindows)
}

func SplitScopedFilePathFor(raw string, baseDir, homeDir pathalg.LocalDir, flavor pathalg.LocalPathFlavor) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasPathControlChars(trimmed) || hasTrailingDirToken(trimmed) {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), pathalg.ErrInvalidLocalSource
	}
	absPath, err := ResolvePathUnderBase(trimmed, baseDir, homeDir)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	return SplitAbsoluteFilePathFor(absPath, flavor)
}

func SplitAbsoluteFilePath(raw string) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	return SplitAbsoluteFilePathFor(raw, pathalg.LocalPathFlavorWindows)
}

func SplitAbsoluteFilePathFor(raw string, flavor pathalg.LocalPathFlavor) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	norm := strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/")
	if norm == "" || strings.HasSuffix(norm, "/") {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), pathalg.ErrInvalidLocalSource
	}
	dirPart := path.Dir(norm)
	basePart := path.Base(norm)
	if dirPart == "." || dirPart == "" || basePart == "." || basePart == ".." || basePart == "/" || basePart == "" {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), pathalg.ErrInvalidLocalSource
	}
	if pathalg.HasWindowsDrivePrefix(dirPart) && len(dirPart) == 2 {
		dirPart += "/"
	}
	rootDir, err := pathalg.ParseLocalDirFor(dirPart, flavor)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	if !rootDir.IsAbs() {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), pathalg.ErrInvalidLocalDir
	}
	effFlavor := flavor
	if rootDir.Kind() == pathalg.LocalPathWindowsDrive {
		effFlavor = pathalg.LocalPathFlavorWindows
	}
	fileDest, err := pathalg.ParseLocalRootedDestFor(basePart, effFlavor)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	return rootDir, fileDest, nil
}

func SplitDirParent(dir pathalg.LocalDir) (pathalg.LocalDir, pathalg.LocalRootedDest, bool, error) {
	if !dir.IsValid() {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), false, pathalg.ErrInvalidLocalDir
	}
	parent, leaf, ok := dir.SplitParent()
	if !ok {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), false, nil
	}
	return parent, leaf, true, nil
}

func JoinRootedDestDir(base pathalg.LocalDir, rel pathalg.LocalRootedDest) (pathalg.LocalDir, error) {
	cur := base
	for comp := range strings.SplitSeq(rel.String(), "/") {
		if comp == "" {
			continue
		}
		var err error
		cur, err = cur.JoinComponent(comp)
		if err != nil {
			return algebraic.Zero[pathalg.LocalDir](), err
		}
	}
	return cur, nil
}

func JoinLocalDirDestString(dir pathalg.LocalDir, dest pathalg.LocalRootedDest) string {
	if joined, err := dir.JoinDest(dest); err == nil {
		return joined.String()
	}
	return strings.TrimRight(dir.String(), "/") + "/" + dest.String()
}

func ResolveHomeDir(explicit pathalg.LocalDir, env ports.EnvPort) pathalg.LocalDir {
	if explicit.IsValid() {
		return explicit
	}
	if env == nil {
		return algebraic.Zero[pathalg.LocalDir]()
	}
	id, err := env.LookupLocalIdentity()
	if err != nil || strings.TrimSpace(id.HomeDir()) == "" {
		return algebraic.Zero[pathalg.LocalDir]()
	}
	parsed, err := pathalg.ParseLocalDir(id.HomeDir())
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir]()
	}
	return parsed
}

func SamePhysicalPath(a, b string) (bool, error) {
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

func PathsOverlap(a, b string) (bool, error) {
	same, err := SamePhysicalPath(a, b)
	if err != nil || same {
		return same, err
	}
	insideAB, err := osfs.IsPathWithinRoot(a, b)
	if err != nil || insideAB {
		return insideAB, err
	}
	return osfs.IsPathWithinRoot(b, a)
}

func resolveAbsCandidate(trimmed string, baseDir, homeDir pathalg.LocalDir) (string, error) {
	if IsTildePath(trimmed) {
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

func isDisallowedOrDirectAbsPrefix(trimmed string) bool {
	return strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, `\`) || pathalg.HasWindowsDrivePrefix(trimmed)
}

func normalizeDirectAbsPath(trimmed string) (string, error) {
	if strings.HasPrefix(trimmed, `\`) || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/??/") || trimmed == "/??" {
		return trimmed, nil
	}
	if pathalg.HasWindowsDrivePrefix(trimmed) {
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

func joinAndCleanUnderAbsDir(anchor pathalg.LocalDir, rel string) string {
	relSlash := strings.ReplaceAll(rel, `\`, "/")
	if anchor.Kind() == pathalg.LocalPathWindowsDrive {
		rawAnchor := anchor.String()
		return rawAnchor[:2] + path.Clean(rawAnchor[2:]+"/"+relSlash)
	}
	return path.Clean(anchor.String() + "/" + relSlash)
}

func hasTrailingDirToken(raw string) bool {
	norm := strings.ReplaceAll(raw, `\`, "/")
	return norm == "~" || norm == "." || norm == ".." ||
		strings.HasSuffix(norm, "/") || strings.HasSuffix(norm, "/.") || strings.HasSuffix(norm, "/..")
}

func hasPathControlChars(raw string) bool {
	for i := range len(raw) {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return true
		}
	}
	return false
}

func toUpperASCII(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - ('a' - 'A')
	}
	return b
}

func equalNormPath(a, b string) bool {
	return equalNormPathFor(a, b, runtime.GOOS == "windows" || runtime.GOOS == "darwin")
}

func equalNormPathFor(a, b string, caseInsensitive bool) bool {
	na := strings.TrimRight(strings.ReplaceAll(a, `\`, "/"), "/")
	nb := strings.TrimRight(strings.ReplaceAll(b, `\`, "/"), "/")
	if caseInsensitive {
		return pathalg.EqualFoldASCII(na, nb)
	}
	return na == nb
}
