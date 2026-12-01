package sftpparse

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ResolveLocalUploadPath 解析操作员模式下 put 的本机源文件路径。
func ResolveLocalUploadPath(cwd pathalg.LocalDir, raw string, errSyntax error) (pathalg.LocalSourcePath, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return zeroVal[pathalg.LocalSourcePath](), i18n.EF(errSyntax, i18n.KeySFTPEmptyLocalPath)
	}
	if err := RejectDisallowedLocalInput(trimmed, errSyntax); err != nil {
		return zeroVal[pathalg.LocalSourcePath](), err
	}
	if IsAbsLocalInput(trimmed) {
		return pathalg.ParseLocalSourcePath(trimmed)
	}
	dir, err := ResolveLocalDir(cwd, trimmed, errSyntax)
	if err != nil {
		return zeroVal[pathalg.LocalSourcePath](), err
	}
	return pathalg.ParseLocalSourcePath(dir.String())
}

// ResolveScopedUploadTarget 解析 ScopedLocalOnly 模式下相对 sandboxRoot 的上传源路径。
func ResolveScopedUploadTarget(sandboxSub []string, raw string, errSyntax error) (pathalg.LocalRootedDest, error) {
	segs, err := ResolveScopedLocalSegments(sandboxSub, raw, errSyntax)
	if err != nil {
		return zeroVal[pathalg.LocalRootedDest](), err
	}
	if len(segs) == 0 {
		return zeroVal[pathalg.LocalRootedDest](), i18n.EF(errSyntax, i18n.KeySFTPScopedUploadRoot)
	}
	return pathalg.LocalRootedDestFromComponents(segs...)
}

// ResolveLocalDownloadTarget 解析 get 命令的本地沙箱根与相对落盘目标。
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
			return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
		}
	}
	if appendRemoteBase {
		base, err := RemoteBaseComponent(remote, errSyntax)
		if err != nil {
			return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
		}
		segs = append(segs, base)
	}
	if len(segs) == 0 {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), i18n.EF(errSyntax, i18n.KeySFTPInvalidDownloadDest)
	}
	dest, err := pathalg.LocalRootedDestFromComponents(segs...)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	return sandboxRoot, dest, nil
}

func resolveOperatorDownloadTarget(
	cwd pathalg.LocalDir,
	remote pathalg.RemotePath,
	trimmed string,
	errSyntax error,
) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	if trimmed == "" {
		return downloadIntoDir(cwd, remote, errSyntax)
	}
	if err := RejectDisallowedLocalInput(trimmed, errSyntax); err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	if IsDirInputHint(trimmed) {
		dir, err := ResolveLocalDir(cwd, trimmed, errSyntax)
		if err != nil {
			return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
		}
		return downloadIntoDir(dir, remote, errSyntax)
	}
	if IsAbsLocalInput(trimmed) {
		return splitAbsLocalFileTarget(trimmed)
	}
	norm := strings.ReplaceAll(trimmed, `\`, "/")
	if segs, err := WalkContainedRelSegments(nil, norm, errSyntax); err == nil && len(segs) > 0 {
		dest, dErr := pathalg.LocalRootedDestFromComponents(segs...)
		if dErr != nil {
			return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), dErr
		}
		return cwd, dest, nil
	}
	src, err := ResolveLocalUploadPath(cwd, trimmed, errSyntax)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	dest, err := pathalg.ParseLocalRootedDest(src.Base())
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	return src.Dir(), dest, nil
}

func downloadIntoDir(dir pathalg.LocalDir, remote pathalg.RemotePath, errSyntax error) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	base, err := RemoteBaseComponent(remote, errSyntax)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	dest, err := pathalg.ParseLocalRootedDest(base)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	return dir, dest, nil
}

func splitAbsLocalFileTarget(trimmed string) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	src, err := pathalg.ParseLocalSourcePath(trimmed)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	dest, err := pathalg.ParseLocalRootedDest(src.Base())
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	return src.Dir(), dest, nil
}

// RemoteBaseComponent 提取远端路径末段文件名，对根目录失败关闭。
func RemoteBaseComponent(remote pathalg.RemotePath, errSyntax error) (string, error) {
	base, ok := remote.Base()
	if !ok {
		return "", i18n.EF(errSyntax, i18n.KeySFTPCannotInferLocalName, i18n.BoundStr("path", remote.String()))
	}
	return base.String(), nil
}

// ResolveCommonLocalAnchor 为双路径本机操作（lcp/lmv）求解共享锚定根目录与两个相对 LocalRootedDest。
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
			return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), zeroVal[pathalg.LocalRootedDest](), err
		}
		bDest, err := ResolveScopedUploadTarget(sandboxSub, rawB, errSyntax)
		if err != nil {
			return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), zeroVal[pathalg.LocalRootedDest](), err
		}
		return sandboxRoot, aDest, bDest, nil
	}
	srcA, err := ResolveLocalUploadPath(cwd, rawA, errSyntax)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), zeroVal[pathalg.LocalRootedDest](), err
	}
	srcB, err := ResolveLocalUploadPath(cwd, rawB, errSyntax)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), zeroVal[pathalg.LocalRootedDest](), err
	}
	return anchorTwoLocalSources(srcA, srcB, errSyntax)
}

func anchorTwoLocalSources(a, b pathalg.LocalSourcePath, errSyntax error) (pathalg.LocalDir, pathalg.LocalRootedDest, pathalg.LocalRootedDest, error) {
	if a.Dir().Kind() != b.Dir().Kind() {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), zeroVal[pathalg.LocalRootedDest](), i18n.EF(errSyntax, i18n.KeySFTPInvalidDownloadDest)
	}
	if a.Dir().Kind() == pathalg.LocalPathWindowsDrive {
		da, _ := a.Dir().Drive()
		db, _ := b.Dir().Drive()
		if da != db {
			return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), zeroVal[pathalg.LocalRootedDest](), i18n.EF(errSyntax, i18n.KeySFTPInvalidDownloadDest)
		}
	}
	segsA := append(LocalDirSegments(a.Dir()), a.Base())
	segsB := append(LocalDirSegments(b.Dir()), b.Base())
	commonLen := 0
	maxCommon := min(len(segsA)-1, len(segsB)-1)
	for commonLen < maxCommon && segsA[commonLen] == segsB[commonLen] {
		commonLen++
	}
	anchor, err := RebuildLocalDir(a.Dir(), segsA[:commonLen])
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), zeroVal[pathalg.LocalRootedDest](), err
	}
	destA, err := pathalg.LocalRootedDestFromComponents(segsA[commonLen:]...)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), zeroVal[pathalg.LocalRootedDest](), err
	}
	destB, err := pathalg.LocalRootedDestFromComponents(segsB[commonLen:]...)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), zeroVal[pathalg.LocalRootedDest](), err
	}
	return anchor, destA, destB, nil
}
