package osfsutil

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

const Win32LongPathThreshold = 248

const (
	WinAttrDirectory, WinAttrDevice, WinAttrReparsePoint                         uint32 = 0x10, 0x40, 0x400
	WinACEFlagInheritOnly, WinACETypeAllow, WinACETypeDeny                       uint8  = 0x08, 0x00, 0x01
	WinAccessWriteData, WinAccessAppendData, WinAccessWriteEA                    uint32 = 0x02, 0x04, 0x10
	WinAccessCreatePipeInstance                                                  uint32 = 0x04
	WinAccessDeleteChild                                                         uint32 = 0x40
	WinAccessWriteAttrs, WinAccessDelete, WinAccessWriteDAC, WinAccessWriteOwner uint32 = 0x100, 0x10000, 0x40000, 0x80000
	WinAccessGenericAll, WinAccessGenericWrite                                   uint32 = 0x10000000, 0x40000000

	winMutatingMask uint32 = WinAccessWriteData | WinAccessAppendData | WinAccessWriteEA | WinAccessDeleteChild |
		WinAccessWriteAttrs | WinAccessDelete | WinAccessWriteDAC | WinAccessWriteOwner | WinAccessGenericAll | WinAccessGenericWrite
	winPipeUnsafeMask uint32 = WinAccessCreatePipeInstance | WinAccessWriteDAC | WinAccessWriteOwner | WinAccessGenericAll | WinAccessGenericWrite
)

const (
	ACLModeInvalid uint8 = iota
	ACLModeOwnerOnly
	ACLModeWriteRestricted
	ACLModePipeServerSafe

	ACLModeMinValid = ACLModeOwnerOnly
	ACLModeMaxValid = ACLModePipeServerSafe
)

func IsSafeWin32ObjectAttrs(attrs uint32, expectDir, allowReparse bool) bool {
	return attrs&WinAttrDevice == 0 && (allowReparse || attrs&WinAttrReparsePoint == 0) && (attrs&WinAttrDirectory != 0) == expectDir
}

func IsValidWindowsACLHeader(mode uint8, attrs uint32, expectDir, allowReparse, ownerTrusted, hasDACL bool) bool {
	return mode >= ACLModeMinValid && mode <= ACLModeMaxValid &&
		ownerTrusted && hasDACL && IsSafeWin32ObjectAttrs(attrs, expectDir, allowReparse)
}

func EvaluateSingleWindowsACE(mode uint8, expectDir bool, aceType, aceFlags uint8, mask uint32, sidValid, sidTrusted bool) security.Verdict {
	// INHERIT_ONLY_ACE is inert on files, but propagates to new children on directories—never skip when expectDir is true.
	if (!expectDir && aceFlags&WinACEFlagInheritOnly != 0) || aceType == WinACETypeDeny {
		return security.VerdictAllow
	}
	deniedMask := ^uint32(0)
	switch mode {
	case ACLModePipeServerSafe:
		deniedMask = winPipeUnsafeMask
	case ACLModeWriteRestricted:
		deniedMask = winMutatingMask
	}
	if aceType != WinACETypeAllow || !sidValid || (!sidTrusted && mask&deniedMask != 0) {
		return security.VerdictDeny
	}
	return security.VerdictAllow
}

func UTF16CodeUnitLen(s string) (n int) {
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

func IsExtendedOrDeviceWindowsPath(path string) bool {
	return len(path) >= 4 && ((path[0] == '\\' && path[1] == '?' && path[2] == '?' && IsWin32Sep(path[3])) ||
		(IsWin32Sep(path[0]) && IsWin32Sep(path[1]) && (path[2] == '?' || path[2] == '.') && IsWin32Sep(path[3])))
}

func StripWin32LongPathPrefix(p string) string {
	if rest, ok := strings.CutPrefix(p, `\\?\UNC\`); ok {
		return `\\` + rest
	}
	return strings.TrimPrefix(p, `\\?\`)
}

func NormalizeWin32LongPathWithResolver(path string, fullPath func(string) (string, error), getwd func() (string, error)) string {
	if path == "" || IsExtendedOrDeviceWindowsPath(path) {
		return path
	}
	pre, n, err := measureEffectiveWin32PathLen(path, fullPath, getwd)
	if err != nil || n < Win32LongPathThreshold {
		return path
	}
	if full := resolveWin32LongFullPath(path, pre, fullPath); full != "" {
		return applyWin32LongPathPrefix(full)
	}
	return path
}

func resolveWin32LongFullPath(path, pre string, fullPath func(string) (string, error)) string {
	if pre != "" || fullPath == nil {
		return cmp.Or(pre, path)
	}
	resolved, err := fullPath(path)
	if err != nil || resolved == "" {
		return ""
	}
	// Non-Windows filepath.Abs prepends POSIX CWD; preserve Windows absolute path.
	if isAbsWinPath(resolved) || IsExtendedOrDeviceWindowsPath(resolved) {
		return resolved
	}
	if isAbsWinPath(path) {
		return path
	}
	return ""
}

func measureEffectiveWin32PathLen(path string, fullPath func(string) (string, error), getwd func() (string, error)) (string, int, error) {
	if isDriveRelativeWinPath(path) {
		if fullPath != nil {
			if full, err := fullPath(path); err == nil && full != "" {
				return full, UTF16CodeUnitLen(full), nil
			}
		}
		return "", 0, fs.ErrInvalid
	}
	n := UTF16CodeUnitLen(path)
	if !isAbsWinPath(path) && getwd != nil {
		if wd, err := getwd(); err == nil && wd != "" {
			n += UTF16CodeUnitLen(wd) + 1
		}
	}
	return "", n, nil
}

func applyWin32LongPathPrefix(full string) string {
	if IsExtendedOrDeviceWindowsPath(full) {
		return full
	}
	norm := strings.ReplaceAll(full, "/", `\`)
	if strings.HasPrefix(norm, `\\`) {
		return `\\?\UNC\` + norm[2:]
	}
	if len(norm) >= 3 && IsASCIIAlphaByte(norm[0]) && norm[1] == ':' && norm[2] == '\\' {
		return `\\?\` + norm
	}
	return norm
}

func IsASCIIAlphaByte(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }

func IsWin32Sep(b byte) bool { return b == '\\' || b == '/' }

func CheckWin32HandleAttrs(path string, attrs uint32, expectDir, rejectReparse bool) error {
	if rejectReparse && attrs&WinAttrReparsePoint != 0 {
		return fmt.Errorf("%w: %s is a symbolic link or reparse point", ports.ErrSymlinkRejected, path)
	}
	if attrs&WinAttrDevice != 0 || (attrs&WinAttrDirectory != 0) != expectDir {
		return ErrWrongKind(path, expectDir)
	}
	return nil
}

func WrapWinACLError(sentinel, cause, errInsecure error, path string) error {
	if cause == nil {
		if errors.Is(sentinel, errInsecure) {
			return fmt.Errorf("%w: %s failed owner-only DACL verification", errInsecure, path)
		}
		return fmt.Errorf("%w: %s failed owner-only DACL verification: %w", sentinel, path, errInsecure)
	}
	if errors.Is(sentinel, errInsecure) {
		return cause
	}
	return fmt.Errorf("%w: %s failed owner-only DACL verification: %w", sentinel, path, cause)
}

func isDriveRelativeWinPath(p string) bool {
	return len(p) >= 2 && IsASCIIAlphaByte(p[0]) && p[1] == ':' && (len(p) == 2 || !IsWin32Sep(p[2]))
}

func isAbsWinPath(p string) bool {
	return (len(p) >= 3 && IsASCIIAlphaByte(p[0]) && p[1] == ':' && IsWin32Sep(p[2])) || (len(p) >= 2 && IsWin32Sep(p[0]) && IsWin32Sep(p[1]))
}
