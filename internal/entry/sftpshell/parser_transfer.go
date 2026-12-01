package sftpshell

import (
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
)

func resolveLocalUploadPath(cwd pathalg.LocalDir, raw string) (pathalg.LocalSourcePath, error) {
	return sftpparse.ResolveLocalUploadPath(cwd, raw, ErrSyntax)
}

func resolveScopedUploadTarget(sandboxSub []string, raw string) (pathalg.LocalRootedDest, error) {
	return sftpparse.ResolveScopedUploadTarget(sandboxSub, raw, ErrSyntax)
}

func resolveLocalDownloadTarget(
	cwd, sandboxRoot pathalg.LocalDir,
	sandboxSub []string,
	scopedOnly bool,
	remote pathalg.RemotePath,
	localArg string,
) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	return sftpparse.ResolveLocalDownloadTarget(cwd, sandboxRoot, sandboxSub, scopedOnly, remote, localArg, ErrSyntax)
}
