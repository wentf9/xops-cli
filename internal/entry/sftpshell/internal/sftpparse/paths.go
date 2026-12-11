package sftpparse

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/xferpolicy"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func ResolveRemotePath(cwd pathalg.RemotePath, raw string, errSyntax error) (pathalg.RemotePath, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return algebraic.Zero[pathalg.RemotePath](), i18n.EF(errSyntax, i18n.KeySFTPEmptyRemotePath)
	}
	target, err := pathalg.ParseRemotePath(trimmed)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	if target.IsAbs() {
		return target, nil
	}
	return cwd.Resolve(target)
}

func RejectDisallowedLocalInput(raw string, errSyntax error) error {
	return xferpolicy.RejectDisallowedLocalInput(raw, errSyntax)
}

func ResolveLocalDir(cwd pathalg.LocalDir, raw string, errSyntax error) (pathalg.LocalDir, error) {
	return resolveLocalDirFor(cwd, raw, engine.HostLocalPathFlavor(), errSyntax)
}

func resolveLocalDirFor(cwd pathalg.LocalDir, raw string, flavor pathalg.LocalPathFlavor, errSyntax error) (pathalg.LocalDir, error) {
	return xferpolicy.ResolveLocalDirFor(cwd, raw, flavor, errSyntax)
}

func ResolveScopedLocalSegments(curSub []string, raw string, errSyntax error) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, i18n.EF(errSyntax, i18n.KeySFTPEmptyLocalPath)
	}
	if err := RejectDisallowedLocalInput(trimmed, errSyntax); err != nil {
		return nil, err
	}
	if IsAbsLocalInput(trimmed) {
		return nil, i18n.EF(errSyntax, i18n.KeySFTPScopedAbsForbidden, i18n.BoundStr("path", raw))
	}
	return WalkContainedRelSegments(curSub, strings.ReplaceAll(trimmed, `\`, "/"), errSyntax)
}

func WalkContainedRelSegments(baseSub []string, norm string, errSyntax error) ([]string, error) {
	return walkContainedRelSegmentsFor(baseSub, norm, engine.HostLocalPathFlavor(), errSyntax)
}

func walkContainedRelSegmentsFor(baseSub []string, norm string, flavor pathalg.LocalPathFlavor, errSyntax error) ([]string, error) {
	return xferpolicy.WalkContainedRelSegmentsFor(baseSub, norm, flavor, errSyntax)
}

func JoinLocalDirSegments(base pathalg.LocalDir, extra []string) (pathalg.LocalDir, error) {
	segs := append(LocalDirSegments(base), extra...)
	return RebuildLocalDir(base, segs)
}

func IsAbsLocalInput(raw string) bool { return xferpolicy.IsAbsLocalInput(raw) }

func IsDirInputHint(raw string) bool { return xferpolicy.IsDirInputHint(raw) }

func LocalDirSegments(d pathalg.LocalDir) []string { return xferpolicy.LocalDirSegments(d) }

func RebuildLocalDir(base pathalg.LocalDir, segs []string) (pathalg.LocalDir, error) {
	return rebuildLocalDirFor(base, segs, engine.HostLocalPathFlavor())
}

func rebuildLocalDirFor(base pathalg.LocalDir, segs []string, flavor pathalg.LocalPathFlavor) (pathalg.LocalDir, error) {
	return xferpolicy.RebuildLocalDirFor(base, segs, flavor)
}
