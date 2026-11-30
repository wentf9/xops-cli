package osfsutil

import (
	"errors"
	"io/fs"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

// Win32LongPathThreshold 是触发 Win32 扩展长路径前缀（\\?\ 与 \\?\UNC\）的 UTF-16 码元阈值（INV-A4）。
const Win32LongPathThreshold = 248

// Win32 DACL 与文件属性位常量（跨平台纯数学副本）。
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

// WindowsACLMode 底层连续编码与有效边界常量，由 WindowsACLMode（winacl.go）单源派生。
const (
	ACLModeInvalid uint8 = iota
	ACLModeOwnerOnly
	ACLModeWriteRestricted
	ACLModePipeServerSafe

	ACLModeMinValid = ACLModeOwnerOnly
	ACLModeMaxValid = ACLModePipeServerSafe
)

// IsSafeWin32ObjectAttrs 校验 Windows 对象属性非设备、符合期望目录/文件类型及重解析点策略。
func IsSafeWin32ObjectAttrs(attrs uint32, expectDir, allowReparse bool) bool {
	return attrs&WinAttrDevice == 0 && (allowReparse || attrs&WinAttrReparsePoint == 0) && (attrs&WinAttrDirectory != 0) == expectDir
}

// IsValidWindowsACLHeader 校验 Windows 对象 ACL 评估前置头条件（模式、属主、DACL 存在性与对象属性）。
func IsValidWindowsACLHeader(mode uint8, attrs uint32, expectDir, allowReparse, ownerTrusted, hasDACL bool) bool {
	return mode >= ACLModeMinValid && mode <= ACLModeMaxValid &&
		ownerTrusted && hasDACL && IsSafeWin32ObjectAttrs(attrs, expectDir, allowReparse)
}

// EvaluateSingleWindowsACE 以失败关闭交半格语义评估单条 Windows DACL ACE 安全性。
func EvaluateSingleWindowsACE(mode uint8, expectDir bool, aceType, aceFlags uint8, mask uint32, sidValid, sidTrusted bool) security.Verdict {
	// 非目录对象上 INHERIT_ONLY_ACE 不生效；目录对象上的可继承 ACE 会传染给新建子对象，严禁跳过。
	if (!expectDir && aceFlags&WinACEFlagInheritOnly != 0) || aceType == WinACETypeDeny {
		return security.VerdictAllow
	}
	deniedMask := PickIf(mode == ACLModePipeServerSafe, winPipeUnsafeMask, PickIf(mode == ACLModeWriteRestricted, winMutatingMask, ^uint32(0)))
	if aceType != WinACETypeAllow || !sidValid || (!sidTrusted && mask&deniedMask != 0) {
		return security.VerdictDeny
	}
	return security.VerdictAllow
}

// UTF16CodeUnitLen 计算字符串在 UTF-16 编码下的精确码元数量（辅助平面码点计 2 码元）。
func UTF16CodeUnitLen(s string) (n int) {
	for _, r := range s {
		n += PickIf(r >= 0x10000, 2, 1)
	}
	return n
}

// IsExtendedOrDeviceWindowsPath 报告路径是否已携带 \\?\、\\.\ 或 \??\ Win32 设备/扩展前缀。
func IsExtendedOrDeviceWindowsPath(path string) bool {
	return len(path) >= 4 && ((path[0] == '\\' && path[1] == '?' && path[2] == '?' && IsWin32Sep(path[3])) ||
		(IsWin32Sep(path[0]) && IsWin32Sep(path[1]) && (path[2] == '?' || path[2] == '.') && IsWin32Sep(path[3])))
}

// StripWin32LongPathPrefix 剥离 Win32 \\?\ 与 \\?\UNC\ 扩展前缀。
func StripWin32LongPathPrefix(p string) string {
	if rest, ok := strings.CutPrefix(p, `\\?\UNC\`); ok {
		return `\\` + rest
	}
	return strings.TrimPrefix(p, `\\?\`)
}

// NormalizeWin32LongPathWithResolver 在有效路径长度 >= 248 UTF-16 码元时补齐 \\?\ 或 \\?\UNC\ 前缀（INV-A4）。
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
		return PickIf(pre != "", pre, path)
	}
	resolved, err := fullPath(path)
	if err != nil || resolved == "" {
		return ""
	}
	// 非 Windows 宿主上 filepath.Abs 会拼 POSIX cwd，保留原 Windows 绝对路径。
	return PickIf(isAbsWinPath(resolved) || IsExtendedOrDeviceWindowsPath(resolved), resolved, PickIf(isAbsWinPath(path), path, ""))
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

// IsASCIIAlphaByte 判断字节是否为 ASCII 字母。
func IsASCIIAlphaByte(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }

// IsWin32Sep 判断字节是否为 Win32 路径分隔符 '\' 或 '/'。
func IsWin32Sep(b byte) bool { return b == '\\' || b == '/' }

// CheckWin32HandleAttrs 校验 Windows 句柄文件属性是否满足重解析点、非设备及目录/文件类型约束。
func CheckWin32HandleAttrs(path string, attrs uint32, expectDir, rejectReparse bool) error {
	if rejectReparse && attrs&WinAttrReparsePoint != 0 {
		return domi18n.EF(ports.ErrSymlinkRejected, domi18n.KeyOSFSSymlinkDetected, domi18n.BoundStr("path", path))
	}
	if attrs&WinAttrDevice != 0 || (attrs&WinAttrDirectory != 0) != expectDir {
		return ErrWrongKind(path, expectDir)
	}
	return nil
}

// WrapWinACLError 按调用方指定哨兵与默认权限哨兵包装 Windows DACL 解析或评估失败错误。
func WrapWinACLError(sentinel, cause, errInsecure error, path string) error {
	if cause == nil {
		if errors.Is(sentinel, errInsecure) {
			return domi18n.EF(errInsecure, domi18n.KeyOSFSDACLCheckFailed, domi18n.BoundStr("path", path))
		}
		return domi18n.WrapS(sentinel, errInsecure, domi18n.KeyOSFSDACLCheckFailed, domi18n.BoundStr("path", path))
	}
	if errors.Is(sentinel, errInsecure) {
		return cause
	}
	return domi18n.WrapS(sentinel, cause, domi18n.KeyOSFSDACLCheckFailed, domi18n.BoundStr("path", path))
}

func isDriveRelativeWinPath(p string) bool {
	return len(p) >= 2 && IsASCIIAlphaByte(p[0]) && p[1] == ':' && (len(p) == 2 || !IsWin32Sep(p[2]))
}

func isAbsWinPath(p string) bool {
	return (len(p) >= 3 && IsASCIIAlphaByte(p[0]) && p[1] == ':' && IsWin32Sep(p[2])) || (len(p) >= 2 && IsWin32Sep(p[0]) && IsWin32Sep(p[1]))
}
