package sftpshell

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// resolveRemotePath 基于当前远端工作目录按 POSIX 语义解析绝对或相对远端路径（全程使用 pathalg.RemotePath）。
func resolveRemotePath(cwd pathalg.RemotePath, raw string) (pathalg.RemotePath, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return zeroVal[pathalg.RemotePath](), i18n.EF(ErrSyntax, i18n.KeySFTPEmptyRemotePath)
	}
	target, err := pathalg.ParseRemotePath(trimmed)
	if err != nil {
		return zeroVal[pathalg.RemotePath](), err
	}
	if target.IsAbs() {
		return target, nil
	}
	return cwd.Resolve(target)
}

// rejectDisallowedLocalInput 在任何路径规范化之前严格拦截禁止的 UNC、设备命名空间、根相对反斜杠、
// 盘符相对路径（如 C:foo）以及混用反斜杠的 POSIX 绝对路径，保持与 core/domain/pathalg 失败关闭语义一致。
func rejectDisallowedLocalInput(raw string) error {
	if strings.HasPrefix(raw, `\`) || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "/??/") || raw == "/??" {
		return i18n.EF(ErrSyntax, i18n.KeySFTPDisallowedLocalPrefix, i18n.BoundStr("path", raw))
	}
	if len(raw) >= 2 && isASCIIAlpha(raw[0]) && raw[1] == ':' {
		if len(raw) < 3 || (raw[2] != '/' && raw[2] != '\\') {
			return i18n.EF(ErrSyntax, i18n.KeySFTPDisallowedDriveRel, i18n.BoundStr("path", raw))
		}
	}
	if strings.HasPrefix(raw, "/") && strings.ContainsRune(raw, '\\') {
		return i18n.EF(ErrSyntax, i18n.KeySFTPDisallowedPOSIXBackslash, i18n.BoundStr("path", raw))
	}
	return nil
}

// resolveLocalDir 基于纯 pathalg.LocalDir 代数解析操作员模式下的本机目录切换（支持绝对路径、"."、".." 与多段相对路径），
// 绝不依赖 path/filepath 或 os.Getwd/os.Chdir。
func resolveLocalDir(cwd pathalg.LocalDir, raw string) (pathalg.LocalDir, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return zeroVal[pathalg.LocalDir](), i18n.EF(ErrSyntax, i18n.KeySFTPEmptyLocalPath)
	}
	if err := rejectDisallowedLocalInput(trimmed); err != nil {
		return zeroVal[pathalg.LocalDir](), err
	}
	if isAbsLocalInput(trimmed) {
		return pathalg.ParseLocalDir(trimmed)
	}
	norm := strings.ReplaceAll(trimmed, `\`, "/")
	segs := splitCleanLocalRel(cwd, norm)
	if segs == nil {
		return zeroVal[pathalg.LocalDir](), i18n.EF(ErrSyntax, i18n.KeySFTPLocalRelEscape, i18n.BoundStr("dir", cwd.String()))
	}
	return rebuildLocalDir(cwd, segs)
}

// resolveScopedLocalSegments 在 ScopedLocalOnly 模式下严格将输入解析为位于 sandboxRoot 之内的相对分量切片：
// 拒绝一切绝对路径、非法前缀、非法本地分量及向上穿越 sandboxRoot 的 ".."。
func resolveScopedLocalSegments(curSub []string, raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, i18n.EF(ErrSyntax, i18n.KeySFTPEmptyLocalPath)
	}
	if err := rejectDisallowedLocalInput(trimmed); err != nil {
		return nil, err
	}
	if isAbsLocalInput(trimmed) {
		return nil, i18n.EF(ErrSyntax, i18n.KeySFTPScopedAbsForbidden, i18n.BoundStr("path", raw))
	}
	return walkContainedRelSegments(curSub, strings.ReplaceAll(trimmed, `\`, "/"))
}

func walkContainedRelSegments(baseSub []string, norm string) ([]string, error) {
	segs := slices.Clone(baseSub)
	for part := range strings.SplitSeq(norm, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			if len(segs) == 0 {
				return nil, i18n.EF(ErrSyntax, i18n.KeySFTPScopedEscape)
			}
			segs = segs[:len(segs)-1]
		default:
			if err := pathalg.ValidateLocalComponent(part); err != nil {
				return nil, i18n.WrapS(ErrSyntax, err, i18n.KeySFTPInvalidLocalComponent, i18n.BoundStr("component", part))
			}
			segs = append(segs, part)
		}
	}
	return segs, nil
}

func joinLocalDirSegments(base pathalg.LocalDir, extra []string) (pathalg.LocalDir, error) {
	segs := append(localDirSegments(base), extra...)
	return rebuildLocalDir(base, segs)
}

func isAbsLocalInput(raw string) bool {
	if strings.HasPrefix(raw, "/") {
		return true
	}
	return len(raw) >= 3 && isASCIIAlpha(raw[0]) && raw[1] == ':' && (raw[2] == '/' || raw[2] == '\\')
}

func isDirInputHint(raw string) bool {
	return raw == "." || raw == "./" || raw == `.\` || strings.HasSuffix(raw, "/") || strings.HasSuffix(raw, `\`)
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func splitCleanLocalRel(cwd pathalg.LocalDir, norm string) []string {
	segs := localDirSegments(cwd)
	for part := range strings.SplitSeq(norm, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			if len(segs) == 0 {
				if cwd.IsAbs() {
					continue
				}
				return nil
			}
			segs = segs[:len(segs)-1]
		default:
			segs = append(segs, part)
		}
	}
	return segs
}

func localDirSegments(d pathalg.LocalDir) []string {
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
	}
	if s == "" {
		return []string{}
	}
	return strings.Split(s, "/")
}

func rebuildLocalDir(base pathalg.LocalDir, segs []string) (pathalg.LocalDir, error) {
	switch base.Kind() {
	case pathalg.LocalPathPOSIXAbs:
		if len(segs) == 0 {
			return pathalg.ParseLocalDir("/")
		}
		return pathalg.ParseLocalDir("/" + strings.Join(segs, "/"))
	case pathalg.LocalPathWindowsDrive:
		drive, _ := base.Drive()
		prefix := string([]byte{drive, ':', '/'})
		if len(segs) == 0 {
			return pathalg.ParseLocalDir(prefix)
		}
		return pathalg.ParseLocalDir(prefix + strings.Join(segs, "/"))
	default:
		if len(segs) == 0 {
			return pathalg.ParseLocalDir(".")
		}
		return pathalg.ParseLocalDir(strings.Join(segs, "/"))
	}
}
