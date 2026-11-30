package sftpshell

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// resolveLocalUploadPath 解析操作员模式下 put 命令的本机源文件路径，支持相对当前 localDir 或显式绝对本地路径。
func resolveLocalUploadPath(cwd pathalg.LocalDir, raw string) (pathalg.LocalSourcePath, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return zeroVal[pathalg.LocalSourcePath](), i18n.EF(ErrSyntax, i18n.KeySFTPEmptyLocalPath)
	}
	if err := rejectDisallowedLocalInput(trimmed); err != nil {
		return zeroVal[pathalg.LocalSourcePath](), err
	}
	if isAbsLocalInput(trimmed) {
		return pathalg.ParseLocalSourcePath(trimmed)
	}
	dir, err := resolveLocalDir(cwd, trimmed)
	if err != nil {
		return zeroVal[pathalg.LocalSourcePath](), err
	}
	return pathalg.ParseLocalSourcePath(dir.String())
}

// resolveScopedUploadTarget 解析 ScopedLocalOnly 模式下相对 sandboxRoot 的上传源路径，严禁逃逸或指向空根 "."。
func resolveScopedUploadTarget(sandboxSub []string, raw string) (pathalg.LocalRootedDest, error) {
	segs, err := resolveScopedLocalSegments(sandboxSub, raw)
	if err != nil {
		return zeroVal[pathalg.LocalRootedDest](), err
	}
	if len(segs) == 0 {
		return zeroVal[pathalg.LocalRootedDest](), i18n.EF(ErrSyntax, i18n.KeySFTPScopedUploadRoot)
	}
	return pathalg.LocalRootedDestFromComponents(segs...)
}

// resolveLocalDownloadTarget 解析 get 命令的本地沙箱根与相对落盘目标，支持 "." 与尾斜杠目录写法；
// 当 scopedOnly 为 true 时强制锚定于不可变 sandboxRoot 并禁止任何绝对路径或越界穿越。
func resolveLocalDownloadTarget(
	cwd, sandboxRoot pathalg.LocalDir,
	sandboxSub []string,
	scopedOnly bool,
	remote pathalg.RemotePath,
	localArg string,
) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	trimmed := strings.TrimSpace(localArg)
	if scopedOnly {
		return resolveScopedDownloadTarget(sandboxRoot, sandboxSub, remote, trimmed)
	}
	return resolveOperatorDownloadTarget(cwd, remote, trimmed)
}

func resolveScopedDownloadTarget(
	sandboxRoot pathalg.LocalDir,
	sandboxSub []string,
	remote pathalg.RemotePath,
	trimmed string,
) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	var segs []string
	appendRemoteBase := trimmed == "" || isDirInputHint(trimmed)
	if trimmed == "" {
		segs = slices.Clone(sandboxSub)
	} else {
		var err error
		if segs, err = resolveScopedLocalSegments(sandboxSub, trimmed); err != nil {
			return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
		}
	}
	if appendRemoteBase {
		base, err := remoteBaseComponent(remote)
		if err != nil {
			return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
		}
		segs = append(segs, base)
	}
	if len(segs) == 0 {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), i18n.EF(ErrSyntax, i18n.KeySFTPInvalidDownloadDest)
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
) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	if trimmed == "" {
		return downloadIntoDir(cwd, remote)
	}
	if err := rejectDisallowedLocalInput(trimmed); err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	if isDirInputHint(trimmed) {
		dir, err := resolveLocalDir(cwd, trimmed)
		if err != nil {
			return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
		}
		return downloadIntoDir(dir, remote)
	}
	if isAbsLocalInput(trimmed) {
		return splitAbsLocalFileTarget(trimmed)
	}
	norm := strings.ReplaceAll(trimmed, `\`, "/")
	if segs, err := walkContainedRelSegments(nil, norm); err == nil && len(segs) > 0 {
		dest, dErr := pathalg.LocalRootedDestFromComponents(segs...)
		if dErr != nil {
			return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), dErr
		}
		return cwd, dest, nil
	}
	src, err := resolveLocalUploadPath(cwd, trimmed)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	dest, err := pathalg.ParseLocalRootedDest(src.Base())
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	return src.Dir(), dest, nil
}

func downloadIntoDir(dir pathalg.LocalDir, remote pathalg.RemotePath) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	base, err := remoteBaseComponent(remote)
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

func remoteBaseComponent(remote pathalg.RemotePath) (string, error) {
	base, ok := remote.Base()
	if !ok {
		return "", i18n.EF(ErrSyntax, i18n.KeySFTPCannotInferLocalName, i18n.BoundStr("path", remote.String()))
	}
	return base.String(), nil
}
