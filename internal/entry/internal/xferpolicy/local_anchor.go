package xferpolicy

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func RejectDisallowedLocalInput(raw string, errSentinel error) error {
	if strings.HasPrefix(raw, `\`) || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "/??/") || raw == "/??" {
		return i18n.EF(errSentinel, i18n.KeySFTPDisallowedLocalPrefix, i18n.BoundStr("path", raw))
	}
	if pathalg.HasWindowsDrivePrefix(raw) {
		if len(raw) < 3 || (raw[2] != '/' && raw[2] != '\\') {
			return i18n.EF(errSentinel, i18n.KeySFTPDisallowedDriveRel, i18n.BoundStr("path", raw))
		}
	}
	if strings.HasPrefix(raw, "/") && strings.ContainsRune(raw, '\\') {
		return i18n.EF(errSentinel, i18n.KeySFTPDisallowedPOSIXBackslash, i18n.BoundStr("path", raw))
	}
	return nil
}

func IsAbsLocalInput(raw string) bool {
	if strings.HasPrefix(raw, "/") {
		return true
	}
	return pathalg.HasWindowsDrivePrefix(raw) && len(raw) >= 3 && (raw[2] == '/' || raw[2] == '\\')
}

func IsDirInputHint(raw string) bool {
	return raw == "." || raw == "./" || raw == `.\` || strings.HasSuffix(raw, "/") || strings.HasSuffix(raw, `\`)
}

func LocalDirSegments(d pathalg.LocalDir) []string {
	s := d.String()
	switch d.Kind() {
	case pathalg.LocalPathPOSIXAbs:
		s = strings.TrimPrefix(s, "/")
	case pathalg.LocalPathWindowsDrive:
		if len(s) >= 3 {
			s = s[3:]
		}
	case pathalg.LocalPathRelative:
		if s == "." {
			return []string{}
		}
		s = strings.TrimPrefix(s, "./")
	}
	if s == "" {
		return []string{}
	}
	return strings.Split(s, "/")
}

// RebuildLocalDirFor 在相对路径首段形如单字母加冒号（如 "a:b"）时补 "./" 前缀，避免被误判为 Windows 盘符相对路径。
func RebuildLocalDirFor(base pathalg.LocalDir, segs []string, flavor pathalg.LocalPathFlavor) (pathalg.LocalDir, error) {
	switch base.Kind() {
	case pathalg.LocalPathPOSIXAbs:
		if len(segs) == 0 {
			return pathalg.ParseLocalDirFor("/", flavor)
		}
		return pathalg.ParseLocalDirFor("/"+strings.Join(segs, "/"), flavor)
	case pathalg.LocalPathWindowsDrive:
		drive, _ := base.Drive()
		prefix := string([]byte{drive, ':', '/'})
		if len(segs) == 0 {
			return pathalg.ParseLocalDirFor(prefix, flavor)
		}
		return pathalg.ParseLocalDirFor(prefix+strings.Join(segs, "/"), flavor)
	default:
		if len(segs) == 0 {
			return pathalg.ParseLocalDirFor(".", flavor)
		}
		joined := strings.Join(segs, "/")
		if pathalg.HasWindowsDrivePrefix(segs[0]) {
			joined = "./" + joined
		}
		return pathalg.ParseLocalDirFor(joined, flavor)
	}
}

func WalkContainedRelSegmentsFor(baseSub []string, norm string, flavor pathalg.LocalPathFlavor, errSentinel error) ([]string, error) {
	segs := slices.Clone(baseSub)
	for part := range strings.SplitSeq(norm, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			if len(segs) == 0 {
				return nil, i18n.EF(errSentinel, i18n.KeySFTPScopedEscape)
			}
			segs = segs[:len(segs)-1]
		default:
			if err := pathalg.ValidateLocalComponentFor(part, flavor); err != nil {
				return nil, i18n.WrapS(errSentinel, err, i18n.KeySFTPInvalidLocalComponent, i18n.BoundStr("component", part))
			}
			segs = append(segs, part)
		}
	}
	return segs, nil
}

func ResolveLocalDirFor(cwd pathalg.LocalDir, raw string, flavor pathalg.LocalPathFlavor, errSentinel error) (pathalg.LocalDir, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return algebraic.Zero[pathalg.LocalDir](), i18n.EF(errSentinel, i18n.KeySFTPEmptyLocalPath)
	}
	if err := RejectDisallowedLocalInput(trimmed, errSentinel); err != nil {
		return algebraic.Zero[pathalg.LocalDir](), err
	}
	if IsAbsLocalInput(trimmed) {
		return pathalg.ParseLocalDirFor(trimmed, flavor)
	}
	norm := strings.ReplaceAll(trimmed, `\`, "/")
	segs, err := splitCleanLocalRel(cwd, norm, flavor, errSentinel)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), err
	}
	return RebuildLocalDirFor(cwd, segs, flavor)
}

func ResolveLocalUploadPathFor(cwd pathalg.LocalDir, raw string, flavor pathalg.LocalPathFlavor, errSentinel error) (pathalg.LocalSourcePath, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return algebraic.Zero[pathalg.LocalSourcePath](), i18n.EF(errSentinel, i18n.KeySFTPEmptyLocalPath)
	}
	if err := RejectDisallowedLocalInput(trimmed, errSentinel); err != nil {
		return algebraic.Zero[pathalg.LocalSourcePath](), err
	}
	if IsAbsLocalInput(trimmed) {
		return pathalg.ParseLocalSourcePathFor(trimmed, flavor)
	}
	dir, err := ResolveLocalDirFor(cwd, trimmed, flavor, errSentinel)
	if err != nil {
		return algebraic.Zero[pathalg.LocalSourcePath](), err
	}
	return pathalg.ParseLocalSourcePathFor(dir.String(), flavor)
}

func AnchorLocalPathFor(
	cwd pathalg.LocalDir,
	raw string,
	flavor pathalg.LocalPathFlavor,
	errSentinel error,
) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), i18n.EF(errSentinel, i18n.KeySFTPEmptyLocalPath)
	}
	if err := RejectDisallowedLocalInput(trimmed, errSentinel); err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	if IsAbsLocalInput(trimmed) {
		return splitAbsLocalFileTargetFor(trimmed, flavor)
	}
	norm := strings.ReplaceAll(trimmed, `\`, "/")
	segs, walkErr := WalkContainedRelSegmentsFor(nil, norm, flavor, errSentinel)
	if walkErr != nil {
		if !domi18n.HasErrorID(walkErr, i18n.KeySFTPScopedEscape) {
			return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), walkErr
		}
	} else if len(segs) > 0 {
		dest, dErr := pathalg.LocalRootedDestFromComponentsFor(flavor, segs...)
		if dErr != nil {
			return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), dErr
		}
		return cwd, dest, nil
	}
	src, err := ResolveLocalUploadPathFor(cwd, trimmed, flavor, errSentinel)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	dest, err := pathalg.ParseLocalRootedDestFor(src.Base(), flavor)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	return src.Dir(), dest, nil
}

func AnchorRecursiveSourceFor(
	cwd pathalg.LocalDir,
	raw string,
	flavor pathalg.LocalPathFlavor,
	errSentinel error,
) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "." || trimmed == "./" || trimmed == `.\` {
		parent, child, ok := cwd.SplitParent()
		if !cwd.IsAbs() || !ok {
			return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), i18n.EF(errSentinel, i18n.KeyCLISCPRecursiveDotAbs)
		}
		return parent, child, nil
	}
	return AnchorLocalPathFor(cwd, trimmed, flavor, errSentinel)
}

func AnchorOperatorDownloadFor(
	cwd pathalg.LocalDir,
	remote pathalg.RemotePath,
	localRaw string,
	flavor pathalg.LocalPathFlavor,
	errSentinel error,
) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	trimmed := strings.TrimSpace(localRaw)
	if trimmed == "" {
		return downloadIntoDirFor(cwd, remote, flavor, errSentinel)
	}
	if err := RejectDisallowedLocalInput(trimmed, errSentinel); err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	if IsDirInputHint(trimmed) {
		dir, err := ResolveLocalDirFor(cwd, trimmed, flavor, errSentinel)
		if err != nil {
			return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
		}
		return downloadIntoDirFor(dir, remote, flavor, errSentinel)
	}
	return AnchorLocalPathFor(cwd, trimmed, flavor, errSentinel)
}

func downloadIntoDirFor(
	dir pathalg.LocalDir,
	remote pathalg.RemotePath,
	flavor pathalg.LocalPathFlavor,
	errSentinel error,
) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	base, ok := remote.Base()
	if !ok {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), i18n.EF(errSentinel, i18n.KeySFTPCannotInferLocalName, i18n.BoundStr("path", remote.String()))
	}
	dest, err := pathalg.ParseLocalRootedDestFor(base.String(), flavor)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	return dir, dest, nil
}

func splitAbsLocalFileTargetFor(trimmed string, flavor pathalg.LocalPathFlavor) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	src, err := pathalg.ParseLocalSourcePathFor(trimmed, flavor)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	dest, err := pathalg.ParseLocalRootedDestFor(src.Base(), flavor)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	return src.Dir(), dest, nil
}

// splitCleanLocalRel 在任意 ".." 弹栈前即按目标规则集校验入栈分量，阻断 Windows 下 CON/../ok 等保留设备名绕过。
func splitCleanLocalRel(cwd pathalg.LocalDir, norm string, flavor pathalg.LocalPathFlavor, errSentinel error) ([]string, error) {
	effFlavor := flavor
	if cwd.Kind() == pathalg.LocalPathWindowsDrive {
		effFlavor = pathalg.LocalPathFlavorWindows
	}
	segs := LocalDirSegments(cwd)
	for part := range strings.SplitSeq(norm, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			if len(segs) == 0 {
				if cwd.IsAbs() {
					continue
				}
				return nil, i18n.EF(errSentinel, i18n.KeySFTPLocalRelEscape, i18n.BoundStr("dir", cwd.String()))
			}
			segs = segs[:len(segs)-1]
		default:
			if err := pathalg.ValidateLocalComponentFor(part, effFlavor); err != nil {
				return nil, i18n.WrapS(errSentinel, err, i18n.KeySFTPInvalidLocalComponent, i18n.BoundStr("component", part))
			}
			segs = append(segs, part)
		}
	}
	return segs, nil
}
