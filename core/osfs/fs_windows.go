//go:build windows

package osfs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/sys/windows"
)

const winAppendAccess uint32 = (windows.FILE_GENERIC_WRITE &^ windows.FILE_WRITE_DATA) |
	windows.STANDARD_RIGHTS_READ | windows.FILE_READ_ATTRIBUTES | windows.FILE_READ_EA

func localPathToNativeOS(kind pathalg.LocalPathKind, raw string) (string, error) {
	if kind == pathalg.LocalPathPOSIXAbs {
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyOSFSPathPlatformMismatch, domi18n.BoundStr("path", raw))
	}
	return NormalizeWin32LongPath(filepath.FromSlash(raw)), nil
}

// ntCreateAtHandle 相对已打开目录句柄原子打开/创建单个分量，主路径启用 OBJ_DONT_REPARSE，旧内核以 FILE_OPEN_REPARSE_POINT 回退。
func ntCreateAtHandle(dirHandle windows.Handle, leaf string, access, disposition, options, fileAttrs uint32, sd *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
	if dirHandle == 0 || dirHandle == windows.InvalidHandle || !osfsutil.IsValidWindowsLeaf(leaf) {
		return windows.InvalidHandle, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "leaf"), domi18n.BoundStr("value", leaf))
	}
	ntName, err := windows.NewNTUnicodeString(leaf)
	if err != nil {
		return windows.InvalidHandle, osfsutil.MapOSError(err)
	}
	sqos := windows.SECURITY_QUALITY_OF_SERVICE{Length: uint32(unsafe.Sizeof(windows.SECURITY_QUALITY_OF_SERVICE{})), ImpersonationLevel: windows.SecurityAnonymous, ContextTrackingMode: windows.SECURITY_STATIC_TRACKING}
	oa := windows.OBJECT_ATTRIBUTES{Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})), RootDirectory: dirHandle, ObjectName: ntName, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE, SecurityDescriptor: sd, SecurityQoS: &sqos}
	fullOpts := options | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_OPEN_FOR_BACKUP_INTENT
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, access, &oa, &iosb, nil, fileAttrs, winShareAll, disposition, fullOpts, 0, 0)
	if errors.Is(err, windows.STATUS_INVALID_PARAMETER) {
		oa.Attributes &^= windows.OBJ_DONT_REPARSE
		err = windows.NtCreateFile(&h, access, &oa, &iosb, nil, fileAttrs, winShareAll, disposition, fullOpts|windows.FILE_OPEN_REPARSE_POINT, 0, 0)
	}
	runtime.KeepAlive(ntName)
	runtime.KeepAlive(sd)
	runtime.KeepAlive(&sqos)
	runtime.KeepAlive(&oa)
	if err != nil {
		return windows.InvalidHandle, mapNTStatusError(leaf, err)
	}
	return h, nil
}

//xops:syncclosure
func withParentDirHandleWin(root *os.Root, parentSegs []string, fn func(parentH windows.Handle) error) error {
	rootF, err := root.Open(".")
	if err != nil {
		return mapWindowsOpenError(".", err)
	}
	defer func() { _ = rootF.Close() }()
	err = stepDirHandleChainWin(windows.Handle(rootF.Fd()), parentSegs, fn)
	runtime.KeepAlive(rootF)
	return err
}

//xops:syncclosure
func stepDirHandleChainWin(baseH windows.Handle, segs []string, fn func(parentH windows.Handle) error) error {
	curH, ownedH := baseH, windows.InvalidHandle
	defer func() {
		if ownedH != windows.InvalidHandle {
			_ = windows.CloseHandle(ownedH)
		}
	}()
	for _, seg := range segs {
		nextH, openErr := ntCreateAtHandle(curH, seg, windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE|windows.FILE_READ_ATTRIBUTES, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, windows.FILE_ATTRIBUTE_NORMAL, nil)
		if openErr != nil {
			return openErr
		}
		if _, vErr := validateWindowsHandle(nextH, seg, true, true); vErr != nil {
			_ = windows.CloseHandle(nextH)
			return vErr
		}
		if ownedH != windows.InvalidHandle {
			_ = windows.CloseHandle(ownedH)
		}
		curH, ownedH = nextH, nextH
	}
	return fn(curH)
}
func ntCreateInRootWin(root *os.Root, parentSegs []string, leaf string, access, disp, opts, attrs uint32, ownerOnly bool, inh uint32) (windows.Handle, error) {
	var sd *windows.SECURITY_DESCRIPTOR
	if ownerOnly {
		var err error
		if sd, _, err = currentOwnerOnlySD(inh); err != nil {
			return windows.InvalidHandle, err
		}
	}
	h := windows.InvalidHandle
	err := withParentDirHandleWin(root, parentSegs, func(parentH windows.Handle) (cErr error) {
		h, cErr = ntCreateAtHandle(parentH, leaf, access, disp, opts, attrs, sd)
		return cErr
	})
	return h, err
}
func openLeafInRootWin(root *os.Root, dest pathalg.LocalRootedDest, access, disposition uint32, ownerOnly bool) (*os.File, error) {
	segs := dest.Segments()
	h, err := ntCreateInRootWin(root, segs[:len(segs)-1], dest.Base(), access, disposition, windows.FILE_NON_DIRECTORY_FILE, windows.FILE_ATTRIBUTE_NORMAL, ownerOnly, windows.NO_INHERITANCE)
	if err != nil {
		return nil, err
	}
	f, _, err := wrapValidatedWindowsFile(h, dest.String(), true)
	if err != nil && disposition == windows.FILE_CREATE {
		_ = root.Remove(dest.String())
	}
	return f, err
}

// openVerifiedPrivateFileOS 在 *os.Root 沙箱内无重解析点跟进打开常规文件句柄，
// 并对同一已打开句柄执行 GetSecurityInfo Owner-Only DACL 强校验与体积上限核验（ADR-018，零 TOCTOU）。
func openVerifiedPrivateFileOS(root *os.Root, dest pathalg.LocalRootedDest, limits ports.ReadLimits) (*os.File, int64, error) {
	segs := dest.Segments()
	h, err := ntCreateInRootWin(root, segs[:len(segs)-1], dest.Base(), windows.FILE_GENERIC_READ|windows.READ_CONTROL, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE, windows.FILE_ATTRIBUTE_NORMAL, false, windows.NO_INHERITANCE)
	if err != nil {
		return nil, 0, err
	}
	info, err := validateWindowsHandle(h, dest.String(), false, true)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, 0, err
	}
	if err := verifyOwnerOnlyFileHandleWin(h, info.FileAttributes, dest.String()); err != nil {
		_ = windows.CloseHandle(h)
		return nil, 0, err
	}
	size := (int64(info.FileSizeHigh) << 32) | int64(info.FileSizeLow)
	if err := osfsutil.CheckReadSizeLimit(dest.String(), size, limits.MaxBytes()); err != nil {
		_ = windows.CloseHandle(h)
		return nil, 0, err
	}
	f := os.NewFile(uintptr(h), dest.String())
	if f == nil {
		_ = windows.CloseHandle(h)
		return nil, 0, osfsutil.ErrFieldNil(ports.ErrInvalidArgument, "os.NewFile")
	}
	return f, size, nil
}
func openLeafInRootOS(r *os.Root, d pathalg.LocalRootedDest, op rootLeafOp, perm fs.FileMode) (*os.File, error) {
	const ro, rw = windows.FILE_GENERIC_READ, windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE
	specs := [7]struct {
		acc, disp uint32
		mayCreate bool
	}{
		{ro, windows.FILE_OPEN, false}, {rw, windows.FILE_CREATE, true}, {winAppendAccess, windows.FILE_OPEN_IF, true},
		{rw, windows.FILE_OPEN_IF, true}, {ro, windows.FILE_OPEN, false}, {rw, windows.FILE_OPEN, false}, {rw, windows.FILE_OPEN_IF, true},
	}
	return openLeafInRootWin(r, d, specs[op].acc, specs[op].disp, specs[op].mayCreate && perm.Perm()&0o077 == 0)
}
func mkdirSegmentInRootOS(root *os.Root, parentSegs []string, leaf string, mode fs.FileMode) error {
	h, err := ntCreateInRootWin(root, parentSegs, leaf, windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE|windows.FILE_READ_ATTRIBUTES, windows.FILE_CREATE, windows.FILE_DIRECTORY_FILE, windows.FILE_ATTRIBUTE_DIRECTORY, mode.Perm()&0o077 == 0, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	if err != nil {
		return err
	}
	return osfsutil.MapOSError(windows.CloseHandle(h))
}
func ensureDirOS(nativeDir string, mode fs.FileMode) error {
	if mode.Perm()&0o077 == 0 {
		return EnsureOwnerOnlyDirectory(nativeDir)
	}
	_, toCreate, err := collectMissingDirs(nativeDir)
	if err != nil {
		return err
	}
	return createMissingDirsWin(toCreate, nil, nil, nil)
}
func openOperatorReadOS(nativePath string, policy pathalg.SymlinkPolicy) (*os.File, int64, error) {
	rejectReparse, err := osfsutil.ShouldRejectOperatorSymlink(policy)
	if err != nil {
		return nil, 0, err
	}
	flags := uint32(windows.FILE_FLAG_BACKUP_SEMANTICS|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS) | osfsutil.PickIf(rejectReparse, uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT), 0)
	pathPtr, err := windows.UTF16PtrFromString(nativePath)
	if err != nil {
		return nil, 0, osfsutil.MapOSError(err)
	}
	handle, err := windows.CreateFile(pathPtr, windows.GENERIC_READ, winShareAll, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return nil, 0, mapWindowsOpenError(nativePath, err)
	}
	return wrapValidatedWindowsFile(handle, nativePath, rejectReparse)
}
func wrapValidatedWindowsFile(handle windows.Handle, path string, rejectReparse bool) (*os.File, int64, error) {
	info, err := validateWindowsHandle(handle, path, false, rejectReparse)
	if err == nil {
		if f := os.NewFile(uintptr(handle), path); f != nil {
			return f, (int64(info.FileSizeHigh) << 32) | int64(info.FileSizeLow), nil
		}
		err = osfsutil.ErrFieldNil(ports.ErrInvalidArgument, "os.NewFile")
	}
	_ = windows.CloseHandle(handle)
	return nil, 0, err
}
func validateWindowsHandle(handle windows.Handle, path string, expectDir, rejectReparse bool) (windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	if ft, err := windows.GetFileType(handle); err != nil {
		return info, osfsutil.MapOSError(err)
	} else if ft != windows.FILE_TYPE_DISK {
		return info, domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyOSFSNotRegularFile, domi18n.BoundStr("path", path))
	}
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return info, osfsutil.MapOSError(err)
	}
	return info, osfsutil.CheckWin32HandleAttrs(path, info.FileAttributes, expectDir, rejectReparse)
}
func mapNTStatusError(path string, err error) error {
	if err == nil {
		return nil
	}
	if mapped := osfsutil.MapErrTable(path, err, []osfsutil.ErrMapPair{
		{Src: windows.STATUS_REPARSE_POINT_ENCOUNTERED, Out: ports.ErrSymlinkRejected}, {Src: windows.STATUS_STOPPED_ON_SYMLINK, Out: ports.ErrSymlinkRejected},
		{Src: windows.STATUS_OBJECT_NAME_COLLISION, Out: ports.ErrAlreadyExists}, {Src: windows.STATUS_OBJECT_NAME_NOT_FOUND, Out: ports.ErrNotFound},
		{Src: windows.STATUS_OBJECT_PATH_NOT_FOUND, Out: ports.ErrNotFound}, {Src: windows.STATUS_FILE_IS_A_DIRECTORY, Out: ports.ErrNotRegularFile},
		{Src: windows.STATUS_NOT_A_DIRECTORY, Out: ports.ErrNotRegularFile}, {Src: windows.STATUS_OBJECT_TYPE_MISMATCH, Out: ports.ErrNotRegularFile},
	}); mapped != nil {
		return mapped
	}
	if nt, ok := errors.AsType[windows.NTStatus](err); ok {
		return mapWindowsOpenError(path, nt.Errno())
	}
	return mapWindowsOpenError(path, err)
}
func mapWindowsOpenError(path string, err error) error {
	if err == nil {
		return nil
	}
	if mapped := osfsutil.MapErrTable(path, err, []osfsutil.ErrMapPair{
		{Src: windows.ERROR_FILE_NOT_FOUND, Out: ports.ErrNotFound}, {Src: windows.ERROR_PATH_NOT_FOUND, Out: ports.ErrNotFound},
		{Src: windows.ERROR_FILE_EXISTS, Out: ports.ErrAlreadyExists}, {Src: windows.ERROR_ALREADY_EXISTS, Out: ports.ErrAlreadyExists},
		{Src: windows.ERROR_ACCESS_DENIED, Out: ports.ErrPermissionDenied}, {Src: windows.ERROR_PIPE_BUSY, Out: ports.ErrNotRegularFile},
		{Src: windows.ERROR_CANT_ACCESS_FILE, Out: ports.ErrNotRegularFile},
	}); mapped != nil {
		return mapped
	}
	return osfsutil.MapOSError(err)
}
func tryLockFileOS(f *os.File, exclusive bool) error {
	flags := osfsutil.PickIf(exclusive, uint32(windows.LOCKFILE_FAIL_IMMEDIATELY|windows.LOCKFILE_EXCLUSIVE_LOCK), uint32(windows.LOCKFILE_FAIL_IMMEDIATELY))
	var ol windows.Overlapped
	err := windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, ^uint32(0), ^uint32(0), &ol)
	runtime.KeepAlive(f)
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		return osfsutil.WrapS(ports.ErrLockBusy, err)
	}
	return err
}
func unlockFileOS(f *os.File) error {
	var ol windows.Overlapped
	err := windows.UnlockFileEx(windows.Handle(f.Fd()), 0, ^uint32(0), ^uint32(0), &ol)
	runtime.KeepAlive(f)
	return err
}
func syncRootParentDirOS(_ *os.Root, _ pathalg.LocalRootedDest) error { return nil }
func probePhysicalNodeOS(candidate string) (osfsutil.PhysicalNodeProbe, error) {
	h, attrs, err := OpenObjectHandleNoFollow(candidate, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		notExist := errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
		return osfsutil.PhysicalNodeProbe{}, osfsutil.PickIf[error](notExist, nil, mapWindowsOpenError(candidate, err))
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return readWindowsReparseTarget(candidate)
	}
	canon, cErr := finalPathByHandleWin(h)
	_ = windows.CloseHandle(h)
	return osfsutil.PickIf(cErr == nil, osfsutil.PhysicalNodeProbe{Exists: true, Canonical: osfsutil.StripWin32ExtendedPrefix(canon)}, osfsutil.PhysicalNodeProbe{}), osfsutil.MapOSError(cErr)
}
func readWindowsReparseTarget(candidate string) (osfsutil.PhysicalNodeProbe, error) {
	target, err := os.Readlink(NormalizeWin32LongPath(candidate))
	if err != nil {
		return osfsutil.PhysicalNodeProbe{}, osfsutil.WrapS(ports.ErrSymlinkRejected, err)
	}
	if clean := osfsutil.StripWin32ExtendedPrefix(target); !osfsutil.IsUnmappableWin32LinkTarget(clean) {
		return osfsutil.PhysicalNodeProbe{Exists: true, IsLink: true, LinkTarget: clean}, nil
	}
	return osfsutil.PhysicalNodeProbe{}, domi18n.EF(ports.ErrSymlinkRejected, domi18n.KeyOSFSSymlinkDetected, domi18n.BoundStr("path", candidate))
}
func finalPathByHandleWin(h windows.Handle) (string, error) {
	for buf := make([]uint16, 260); len(buf) <= 32768; {
		// flags=0 等价于 Win32 FILE_NAME_NORMALIZED | VOLUME_NAME_DOS。
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil || n == 0 {
			return "", osfsutil.PickIf[error](err != nil, err, windows.ERROR_INVALID_DATA)
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n+1)
	}
	return "", windows.ERROR_INSUFFICIENT_BUFFER
}

// OpenNullDevice 以非继承句柄打开 \\.\NUL 并核验字符设备（FILE_TYPE_CHAR），
// 返回可同时用于 stdin/stdout/stderr 重定向且拥有所有权的 *os.File（SecurityAttributes 为 nil 即禁止子进程继承）。
func OpenNullDevice() (*os.File, error) {
	const devNull = `\\.\NUL`
	pathPtr, err := windows.UTF16PtrFromString(devNull)
	if err != nil {
		return nil, osfsutil.MapOSError(err)
	}
	h, err := windows.CreateFile(pathPtr, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, mapWindowsOpenError(devNull, err)
	}
	if ft, fErr := windows.GetFileType(h); fErr == nil && ft == windows.FILE_TYPE_CHAR {
		if f := os.NewFile(uintptr(h), devNull); f != nil {
			return f, nil
		}
		err = osfsutil.ErrFieldNil(ports.ErrInvalidArgument, "os.NewFile")
	} else {
		err = osfsutil.PickIf(fErr != nil, osfsutil.MapOSError(fErr), osfsutil.ErrNullDeviceTypeMismatch(ErrInsecurePermissions, "FILE_TYPE_CHAR", uint64(ft)))
	}
	_ = windows.CloseHandle(h)
	return nil, err
}

// tightenOwnerOnlyOS 在 Windows 上通过无重解析点跟进句柄校验属主与磁盘对象并施加受保护 Owner-Only DACL，
// 无论 dest 是否存在均先对 rootDir 无重解析点打开并校验目录属性，再经 ntCreateAtHandle（含 SYNCHRONIZE）相对步进。
func tightenOwnerOnlyOS(nativeDir string, dest algebraic.Option[pathalg.LocalRootedDest]) error {
	const access = windows.READ_CONTROL | windows.WRITE_DAC | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	d, hasDest := dest.Get()
	rootAccess := osfsutil.PickIf(hasDest, uint32(windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE), access)
	rootH, _, err := OpenObjectHandleNoFollow(nativeDir, rootAccess)
	if err != nil {
		return mapWindowsOpenError(nativeDir, err)
	}
	defer func() { _ = windows.CloseHandle(rootH) }()
	if !hasDest {
		return tightenHandleWin(rootH, nativeDir, true)
	}
	if _, err := validateWindowsHandle(rootH, nativeDir, true, true); err != nil {
		return err
	}
	segs, h := d.Segments(), windows.InvalidHandle
	if err := stepDirHandleChainWin(rootH, segs[:len(segs)-1], func(parentH windows.Handle) (oErr error) {
		h, oErr = ntCreateAtHandle(parentH, d.Base(), access, windows.FILE_OPEN, 0, windows.FILE_ATTRIBUTE_NORMAL, nil)
		return oErr
	}); err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	return tightenHandleWin(h, d.String(), false)
}

func tightenHandleWin(h windows.Handle, label string, dirOnly bool) error {
	var info windows.ByHandleFileInformation
	if ft, err := windows.GetFileType(h); err != nil {
		return osfsutil.MapOSError(err)
	} else if ft != windows.FILE_TYPE_DISK {
		return domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyOSFSTightenUnsupported, domi18n.BoundStr("path", label))
	}
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return osfsutil.MapOSError(err)
	}
	isDir := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if err := osfsutil.CheckWin32HandleAttrs(label, info.FileAttributes, dirOnly || isDir, true); err != nil {
		return err
	}
	return applyOwnerOnlyDACLWin(h, label, osfsutil.PickIf(isDir, uint32(windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT), uint32(windows.NO_INHERITANCE)), true)
}
