package sftpshell

import (
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
)

func resolveRemotePath(cwd pathalg.RemotePath, raw string) (pathalg.RemotePath, error) {
	return sftpparse.ResolveRemotePath(cwd, raw, ErrSyntax)
}

func resolveLocalDir(cwd pathalg.LocalDir, raw string) (pathalg.LocalDir, error) {
	return sftpparse.ResolveLocalDir(cwd, raw, ErrSyntax)
}

func resolveScopedLocalSegments(curSub []string, raw string) ([]string, error) {
	return sftpparse.ResolveScopedLocalSegments(curSub, raw, ErrSyntax)
}

func joinLocalDirSegments(base pathalg.LocalDir, extra []string) (pathalg.LocalDir, error) {
	return sftpparse.JoinLocalDirSegments(base, extra)
}
