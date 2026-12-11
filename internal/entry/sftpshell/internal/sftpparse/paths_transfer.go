package sftpparse

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/xferpolicy"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func ResolveLocalUploadPath(cwd pathalg.LocalDir, raw string, errSyntax error) (pathalg.LocalSourcePath, error) {
	return resolveLocalUploadPathFor(cwd, raw, engine.HostLocalPathFlavor(), errSyntax)
}

func resolveLocalUploadPathFor(cwd pathalg.LocalDir, raw string, flavor pathalg.LocalPathFlavor, errSyntax error) (pathalg.LocalSourcePath, error) {
	return xferpolicy.ResolveLocalUploadPathFor(cwd, raw, flavor, errSyntax)
}

func ResolveScopedUploadTarget(sandboxSub []string, raw string, errSyntax error) (pathalg.LocalRootedDest, error) {
	segs, err := ResolveScopedLocalSegments(sandboxSub, raw, errSyntax)
	if err != nil {
		return algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	if len(segs) == 0 {
		return algebraic.Zero[pathalg.LocalRootedDest](), i18n.EF(errSyntax, i18n.KeySFTPScopedUploadRoot)
	}
	return pathalg.LocalRootedDestFromComponentsFor(engine.HostLocalPathFlavor(), segs...)
}

func ResolveLocalDownloadTarget(
	cwd, sandboxRoot pathalg.LocalDir,
	sandboxSub []string,
	scopedOnly bool,
	remote pathalg.RemotePath,
	localArg string,
	errSyntax error,
) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	trimmed := strings.TrimSpace(localArg)
	if scopedOnly {
		return resolveScopedDownloadTarget(sandboxRoot, sandboxSub, remote, trimmed, errSyntax)
	}
	return resolveOperatorDownloadTarget(cwd, remote, trimmed, errSyntax)
}

func resolveScopedDownloadTarget(
	sandboxRoot pathalg.LocalDir,
	sandboxSub []string,
	remote pathalg.RemotePath,
	trimmed string,
	errSyntax error,
) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	var segs []string
	appendRemoteBase := trimmed == "" || IsDirInputHint(trimmed)
	if trimmed == "" {
		segs = slices.Clone(sandboxSub)
	} else {
		var err error
		if segs, err = ResolveScopedLocalSegments(sandboxSub, trimmed, errSyntax); err != nil {
			return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
		}
	}
	if appendRemoteBase {
		base, err := RemoteBaseComponent(remote, errSyntax)
		if err != nil {
			return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
		}
		segs = append(segs, base)
	}
	if len(segs) == 0 {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), i18n.EF(errSyntax, i18n.KeySFTPInvalidDownloadDest)
	}
	dest, err := pathalg.LocalRootedDestFromComponentsFor(engine.HostLocalPathFlavor(), segs...)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	return sandboxRoot, dest, nil
}

func resolveOperatorDownloadTarget(
	cwd pathalg.LocalDir,
	remote pathalg.RemotePath,
	trimmed string,
	errSyntax error,
) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	return resolveOperatorDownloadTargetFor(cwd, remote, trimmed, engine.HostLocalPathFlavor(), errSyntax)
}

func resolveOperatorDownloadTargetFor(
	cwd pathalg.LocalDir,
	remote pathalg.RemotePath,
	trimmed string,
	flavor pathalg.LocalPathFlavor,
	errSyntax error,
) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	return xferpolicy.AnchorOperatorDownloadFor(cwd, remote, trimmed, flavor, errSyntax)
}

func RemoteBaseComponent(remote pathalg.RemotePath, errSyntax error) (string, error) {
	base, ok := remote.Base()
	if !ok {
		return "", i18n.EF(errSyntax, i18n.KeySFTPCannotInferLocalName, i18n.BoundStr("path", remote.String()))
	}
	return base.String(), nil
}

func ResolveCommonLocalAnchor(
	cwd, sandboxRoot pathalg.LocalDir,
	sandboxSub []string,
	scopedOnly bool,
	rawA, rawB string,
	errSyntax error,
) (pathalg.LocalDir, pathalg.LocalRootedDest, pathalg.LocalRootedDest, error) {
	if scopedOnly {
		aDest, err := ResolveScopedUploadTarget(sandboxSub, rawA, errSyntax)
		if err != nil {
			return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), algebraic.Zero[pathalg.LocalRootedDest](), err
		}
		bDest, err := ResolveScopedUploadTarget(sandboxSub, rawB, errSyntax)
		if err != nil {
			return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), algebraic.Zero[pathalg.LocalRootedDest](), err
		}
		return sandboxRoot, aDest, bDest, nil
	}
	srcA, err := ResolveLocalUploadPath(cwd, rawA, errSyntax)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	srcB, err := ResolveLocalUploadPath(cwd, rawB, errSyntax)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	return anchorTwoLocalSources(srcA, srcB, errSyntax)
}

func anchorTwoLocalSources(a, b pathalg.LocalSourcePath, errSyntax error) (pathalg.LocalDir, pathalg.LocalRootedDest, pathalg.LocalRootedDest, error) {
	return anchorTwoLocalSourcesFor(a, b, engine.HostLocalPathFlavor(), errSyntax)
}

// anchorTwoLocalSourcesFor 对 Windows 路径按 ASCII 大小写折叠匹配共享父目录，避免仅因盘符内目录大小写差异将锚定根过度回退至盘符根。
func anchorTwoLocalSourcesFor(a, b pathalg.LocalSourcePath, flavor pathalg.LocalPathFlavor, errSyntax error) (pathalg.LocalDir, pathalg.LocalRootedDest, pathalg.LocalRootedDest, error) {
	if a.Dir().Kind() != b.Dir().Kind() {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), algebraic.Zero[pathalg.LocalRootedDest](), i18n.EF(errSyntax, i18n.KeySFTPInvalidDownloadDest)
	}
	isWinDrive := a.Dir().Kind() == pathalg.LocalPathWindowsDrive
	if isWinDrive {
		da, _ := a.Dir().Drive()
		db, _ := b.Dir().Drive()
		if da != db {
			return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), algebraic.Zero[pathalg.LocalRootedDest](), i18n.EF(errSyntax, i18n.KeySFTPInvalidDownloadDest)
		}
	}
	foldASCII := isWinDrive || flavor == pathalg.LocalPathFlavorWindows
	effFlavor := flavor
	if isWinDrive {
		effFlavor = pathalg.LocalPathFlavorWindows
	}
	segsA := append(LocalDirSegments(a.Dir()), a.Base())
	segsB := append(LocalDirSegments(b.Dir()), b.Base())
	commonLen := 0
	maxCommon := min(len(segsA)-1, len(segsB)-1)
	for commonLen < maxCommon && sameLocalSeg(segsA[commonLen], segsB[commonLen], foldASCII) {
		commonLen++
	}
	anchor, err := rebuildLocalDirFor(a.Dir(), segsA[:commonLen], effFlavor)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	destA, err := pathalg.LocalRootedDestFromComponentsFor(effFlavor, segsA[commonLen:]...)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	destB, err := pathalg.LocalRootedDestFromComponentsFor(effFlavor, segsB[commonLen:]...)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	return anchor, destA, destB, nil
}

func sameLocalSeg(a, b string, foldASCII bool) bool {
	if !foldASCII {
		return a == b
	}
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		ca, cb := a[i], b[i]
		if ca == cb {
			continue
		}
		if toUpperASCIIByte(ca) != toUpperASCIIByte(cb) {
			return false
		}
	}
	return true
}

func toUpperASCIIByte(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - ('a' - 'A')
	}
	return b
}
