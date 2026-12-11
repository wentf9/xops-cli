package osfs

import (
	"os"
	"path/filepath"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
)

const Win32LongPathThreshold = osfsutil.Win32LongPathThreshold

const (
	WinAttrDirectory            uint32 = osfsutil.WinAttrDirectory
	WinAttrDevice               uint32 = osfsutil.WinAttrDevice
	WinAttrReparsePoint         uint32 = osfsutil.WinAttrReparsePoint
	WinACEFlagInheritOnly       uint8  = osfsutil.WinACEFlagInheritOnly
	WinACETypeAllow             uint8  = osfsutil.WinACETypeAllow
	WinACETypeDeny              uint8  = osfsutil.WinACETypeDeny
	WinAccessWriteData          uint32 = osfsutil.WinAccessWriteData
	WinAccessAppendData         uint32 = osfsutil.WinAccessAppendData
	WinAccessWriteEA            uint32 = osfsutil.WinAccessWriteEA
	WinAccessCreatePipeInstance uint32 = osfsutil.WinAccessCreatePipeInstance
	WinAccessDeleteChild        uint32 = osfsutil.WinAccessDeleteChild
	WinAccessWriteAttrs         uint32 = osfsutil.WinAccessWriteAttrs
	WinAccessDelete             uint32 = osfsutil.WinAccessDelete
	WinAccessWriteDAC           uint32 = osfsutil.WinAccessWriteDAC
	WinAccessWriteOwner         uint32 = osfsutil.WinAccessWriteOwner
	WinAccessGenericAll         uint32 = osfsutil.WinAccessGenericAll
	WinAccessGenericWrite       uint32 = osfsutil.WinAccessGenericWrite
)

type WindowsACLMode = osfsutil.WindowsACLMode

const (
	WindowsACLInvalid         = osfsutil.WindowsACLInvalid
	WindowsACLOwnerOnly       = osfsutil.WindowsACLOwnerOnly
	WindowsACLWriteRestricted = osfsutil.WindowsACLWriteRestricted
	WindowsACLPipeServerSafe  = osfsutil.WindowsACLPipeServerSafe
)

type ParsedWindowsACE = osfsutil.ParsedWindowsACE

type WindowsACLInput = osfsutil.WindowsACLInput

func EvaluateWindowsObjectACL(in WindowsACLInput) security.Verdict {
	return osfsutil.EvaluateWindowsObjectACL(in)
}

func UTF16CodeUnitLen(s string) int { return osfsutil.UTF16CodeUnitLen(s) }

func IsExtendedOrDeviceWindowsPath(path string) bool {
	return osfsutil.IsExtendedOrDeviceWindowsPath(path)
}

func NormalizeWin32LongPath(p string) string {
	return osfsutil.NormalizeWin32LongPathWithResolver(p, filepath.Abs, os.Getwd)
}

func normalizeWin32LongPathWithResolver(path string, fullPath func(string) (string, error), getwd func() (string, error)) string {
	return osfsutil.NormalizeWin32LongPathWithResolver(path, fullPath, getwd)
}
