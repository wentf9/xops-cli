package osfs

import (
	"os"
	"path/filepath"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
)

// Win32LongPathThreshold 是触发 Win32 扩展长路径前缀（\\?\ 与 \\?\UNC\）的 UTF-16 码元阈值（INV-A4）。
const Win32LongPathThreshold = osfsutil.Win32LongPathThreshold

// Win32 DACL 与文件属性位常量（跨平台纯数学副本）。
const (
	WinAttrDirectory, WinAttrDevice, WinAttrReparsePoint                         uint32 = osfsutil.WinAttrDirectory, osfsutil.WinAttrDevice, osfsutil.WinAttrReparsePoint
	WinACEFlagInheritOnly, WinACETypeAllow, WinACETypeDeny                       uint8  = osfsutil.WinACEFlagInheritOnly, osfsutil.WinACETypeAllow, osfsutil.WinACETypeDeny
	WinAccessWriteData, WinAccessAppendData, WinAccessWriteEA                    uint32 = osfsutil.WinAccessWriteData, osfsutil.WinAccessAppendData, osfsutil.WinAccessWriteEA
	WinAccessCreatePipeInstance                                                  uint32 = osfsutil.WinAccessCreatePipeInstance // WinSDK FILE_CREATE_PIPE_INSTANCE（命名管道抢注权限）
	WinAccessDeleteChild                                                         uint32 = osfsutil.WinAccessDeleteChild        // WinSDK winnt.h FILE_DELETE_CHILD（目录删除子项权限）
	WinAccessWriteAttrs, WinAccessDelete, WinAccessWriteDAC, WinAccessWriteOwner uint32 = osfsutil.WinAccessWriteAttrs, osfsutil.WinAccessDelete, osfsutil.WinAccessWriteDAC, osfsutil.WinAccessWriteOwner
	WinAccessGenericAll, WinAccessGenericWrite                                   uint32 = osfsutil.WinAccessGenericAll, osfsutil.WinAccessGenericWrite
)

// WindowsACLMode 区分 Windows DACL 安全评估策略；零值 WindowsACLInvalid 严格失败关闭。
//
//xops:opaque
//xops:failclosed
type WindowsACLMode uint8

const (
	WindowsACLInvalid         WindowsACLMode = WindowsACLMode(osfsutil.ACLModeInvalid)         // 无效评估模式（零值失败关闭）
	WindowsACLOwnerOnly       WindowsACLMode = WindowsACLMode(osfsutil.ACLModeOwnerOnly)       // 仅受信任所有者/系统主体可访问
	WindowsACLWriteRestricted WindowsACLMode = WindowsACLMode(osfsutil.ACLModeWriteRestricted) // 严禁非受信任主体具备写/删/改权位
	WindowsACLPipeServerSafe  WindowsACLMode = WindowsACLMode(osfsutil.ACLModePipeServerSafe)  // 命名管道服务端：阻断非受信任主体抢注实例/改权限，放行合法双工 FILE_WRITE_DATA
)

// ParsedWindowsACE 表示从 Windows DACL 解码出的单条 ACE 纯数学视图。
type ParsedWindowsACE struct {
	ACEType, ACEFlags    uint8
	Mask                 uint32
	SIDValid, SIDTrusted bool
}

// WindowsACLInput 封装待评估 Windows 对象的属性与解析后 DACL 信息。
type WindowsACLInput struct {
	Mode                                           WindowsACLMode
	Attrs                                          uint32
	ExpectDir, AllowReparse, OwnerTrusted, HasDACL bool
	ACEs                                           []ParsedWindowsACE
}

// EvaluateWindowsObjectACL 以失败关闭交半格语义评估 Windows 对象属性与 DACL 安全性（INV-A4 / INV-E1）。
func EvaluateWindowsObjectACL(in WindowsACLInput) security.Verdict {
	if !osfsutil.IsValidWindowsACLHeader(uint8(in.Mode), in.Attrs, in.ExpectDir, in.AllowReparse, in.OwnerTrusted, in.HasDACL) {
		return security.VerdictDeny
	}
	for _, ace := range in.ACEs {
		if osfsutil.EvaluateSingleWindowsACE(uint8(in.Mode), in.ExpectDir, ace.ACEType, ace.ACEFlags, ace.Mask, ace.SIDValid, ace.SIDTrusted) != security.VerdictAllow {
			return security.VerdictDeny
		}
	}
	return security.VerdictAllow
}

// UTF16CodeUnitLen 计算字符串在 UTF-16 编码下的精确码元数量（辅助平面码点计 2 码元）。
func UTF16CodeUnitLen(s string) int { return osfsutil.UTF16CodeUnitLen(s) }

// IsExtendedOrDeviceWindowsPath 报告路径是否已携带 \\?\、\\.\ 或 \??\ Win32 设备/扩展前缀。
func IsExtendedOrDeviceWindowsPath(path string) bool {
	return osfsutil.IsExtendedOrDeviceWindowsPath(path)
}

// NormalizeWin32LongPath 在有效路径长度 >= 248 UTF-16 码元时补齐 \\?\ 或 \\?\UNC\ 前缀（INV-A4）。
func NormalizeWin32LongPath(p string) string {
	return osfsutil.NormalizeWin32LongPathWithResolver(p, filepath.Abs, os.Getwd)
}

func normalizeWin32LongPathWithResolver(path string, fullPath func(string) (string, error), getwd func() (string, error)) string {
	return osfsutil.NormalizeWin32LongPathWithResolver(path, fullPath, getwd)
}
