package sftpparse

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func zeroVal[T any]() (z T) { return z }

// ResolveRemotePath 基于当前远端工作目录按 POSIX 语义解析绝对或相对远端路径。
func ResolveRemotePath(cwd pathalg.RemotePath, raw string, errSyntax error) (pathalg.RemotePath, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return zeroVal[pathalg.RemotePath](), i18n.EF(errSyntax, i18n.KeySFTPEmptyRemotePath)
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

// RejectDisallowedLocalInput 拦截禁止的 UNC、设备命名空间、根相对反斜杠、盘符相对路径及混用反斜杠的 POSIX 绝对路径。
func RejectDisallowedLocalInput(raw string, errSyntax error) error {
	if strings.HasPrefix(raw, `\`) || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "/??/") || raw == "/??" {
		return i18n.EF(errSyntax, i18n.KeySFTPDisallowedLocalPrefix, i18n.BoundStr("path", raw))
	}
	if len(raw) >= 2 && isASCIIAlpha(raw[0]) && raw[1] == ':' {
		if len(raw) < 3 || (raw[2] != '/' && raw[2] != '\\') {
			return i18n.EF(errSyntax, i18n.KeySFTPDisallowedDriveRel, i18n.BoundStr("path", raw))
		}
	}
	if strings.HasPrefix(raw, "/") && strings.ContainsRune(raw, '\\') {
		return i18n.EF(errSyntax, i18n.KeySFTPDisallowedPOSIXBackslash, i18n.BoundStr("path", raw))
	}
	return nil
}

// ResolveLocalDir 基于纯 pathalg.LocalDir 代数解析操作员模式下的本机目录路径。
func ResolveLocalDir(cwd pathalg.LocalDir, raw string, errSyntax error) (pathalg.LocalDir, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return zeroVal[pathalg.LocalDir](), i18n.EF(errSyntax, i18n.KeySFTPEmptyLocalPath)
	}
	if err := RejectDisallowedLocalInput(trimmed, errSyntax); err != nil {
		return zeroVal[pathalg.LocalDir](), err
	}
	if IsAbsLocalInput(trimmed) {
		return pathalg.ParseLocalDir(trimmed)
	}
	norm := strings.ReplaceAll(trimmed, `\`, "/")
	segs := splitCleanLocalRel(cwd, norm)
	if segs == nil {
		return zeroVal[pathalg.LocalDir](), i18n.EF(errSyntax, i18n.KeySFTPLocalRelEscape, i18n.BoundStr("dir", cwd.String()))
	}
	return RebuildLocalDir(cwd, segs)
}

// ResolveScopedLocalSegments 在 ScopedLocalOnly 模式下严格将输入解析为位于 sandboxRoot 之内的相对分量切片。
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

// WalkContainedRelSegments 在不越出基础相对路径前缀的前提下解析斜杠分段并逐段校验本地分量合法性。
func WalkContainedRelSegments(baseSub []string, norm string, errSyntax error) ([]string, error) {
	segs := slices.Clone(baseSub)
	for part := range strings.SplitSeq(norm, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			if len(segs) == 0 {
				return nil, i18n.EF(errSyntax, i18n.KeySFTPScopedEscape)
			}
			segs = segs[:len(segs)-1]
		default:
			if err := pathalg.ValidateLocalComponent(part); err != nil {
				return nil, i18n.WrapS(errSyntax, err, i18n.KeySFTPInvalidLocalComponent, i18n.BoundStr("component", part))
			}
			segs = append(segs, part)
		}
	}
	return segs, nil
}

// JoinLocalDirSegments 将附加相对分量拼接至基础 LocalDir 后重构为规范 LocalDir。
func JoinLocalDirSegments(base pathalg.LocalDir, extra []string) (pathalg.LocalDir, error) {
	segs := append(LocalDirSegments(base), extra...)
	return RebuildLocalDir(base, segs)
}

// IsAbsLocalInput 判定原始本地路径输入是否以 POSIX 根或 Windows 盘符根开头。
func IsAbsLocalInput(raw string) bool {
	if strings.HasPrefix(raw, "/") {
		return true
	}
	return len(raw) >= 3 && isASCIIAlpha(raw[0]) && raw[1] == ':' && (raw[2] == '/' || raw[2] == '\\')
}

// IsDirInputHint 判定输入是否显式带有目录后缀语义（如 "." 或以 "/" / "\" 结尾）。
func IsDirInputHint(raw string) bool {
	return raw == "." || raw == "./" || raw == `.\` || strings.HasSuffix(raw, "/") || strings.HasSuffix(raw, `\`)
}

// LocalDirSegments 拆解 LocalDir 为干净的路径分量切片。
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
	}
	if s == "" {
		return []string{}
	}
	return strings.Split(s, "/")
}

// RebuildLocalDir 按 base 的路径形态将分量切片重建为规范 LocalDir。
func RebuildLocalDir(base pathalg.LocalDir, segs []string) (pathalg.LocalDir, error) {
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

func splitCleanLocalRel(cwd pathalg.LocalDir, norm string) []string {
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
				return nil
			}
			segs = segs[:len(segs)-1]
		default:
			segs = append(segs, part)
		}
	}
	return segs
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
