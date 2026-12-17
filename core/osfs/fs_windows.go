//go:build windows

package osfs

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/sys/windows"
)

const winAppendAccess uint32 = (windows.FILE_GENERIC_WRITE &^ windows.FILE_WRITE_DATA) |
	windows.STANDARD_RIGHTS_READ | windows.FILE_READ_ATTRIBUTES | windows.FILE_READ_EA

func HostLocalPathFlavor() pathalg.LocalPathFlavor { return pathalg.LocalPathFlavorWindows }

func localPathToNativeOS(kind pathalg.LocalPathKind, raw string) (string, error) {
	if kind == pathalg.LocalPathPOSIXAbs {
		return "", fmt.Errorf("%w: path %s is not supported on this platform", ports.ErrInvalidArgument, raw)
	}
	return NormalizeWin32LongPath(filepath.FromSlash(raw)), nil
}

// Uses OBJ_DONT_REPARSE with FILE_OPEN_REPARSE_POINT fallback for older Windows kernels.
func ntCreateAtHandle(dirHandle windows.Handle, leaf string, access, disposition, options, fileAttrs uint32, sd *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
	if dirHandle == 0 || dirHandle == windows.InvalidHandle || !osfsutil.IsValidWindowsLeaf(leaf) || pathalg.ValidateLocalComponentFor(leaf, pathalg.LocalPathFlavorWindows) != nil {
		return windows.InvalidHandle, fmt.Errorf("%w: invalid leaf: %s", ports.ErrInvalidArgument, leaf)
	}
	ntName, err := windows.NewNTUnicodeString(leaf)
	if err != nil {
		return windows.InvalidHandle, osfsutil.MapOSError(err)
	}
	sqos := windows.SECURITY_QUALITY_OF_SERVICE{
		Length:              uint32(unsafe.Sizeof(windows.SECURITY_QUALITY_OF_SERVICE{})),
		ImpersonationLevel:  windows.SecurityAnonymous,
		ContextTrackingMode: windows.SECURITY_STATIC_TRACKING,
	}
	oa := windows.OBJECT_ATTRIBUTES{
		Length:             uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory:      dirHandle,
		ObjectName:         ntName,
		Attributes:         windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
		SecurityDescriptor: sd,
		SecurityQoS:        &sqos,
	}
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
		nextH, openErr := ntCreateAtHandle(
			curH,
			seg,
			windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE|windows.FILE_READ_ATTRIBUTES,
			windows.FILE_OPEN,
			windows.FILE_DIRECTORY_FILE,
			windows.FILE_ATTRIBUTE_NORMAL,
			nil,
		)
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

func openVerifiedPrivateFileOS(root *os.Root, dest pathalg.LocalRootedDest, limits ports.ReadLimits) (*os.File, int64, error) {
	segs := dest.Segments()
	h, err := ntCreateInRootWin(
		root,
		segs[:len(segs)-1],
		dest.Base(),
		windows.FILE_GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_OPEN,
		windows.FILE_NON_DIRECTORY_FILE,
		windows.FILE_ATTRIBUTE_NORMAL,
		false,
		windows.NO_INHERITANCE,
	)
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
	specs := [8]struct {
		acc, disp uint32
		mayCreate bool
	}{
		leafOpRead:           {ro, windows.FILE_OPEN, false},
		leafOpCreateExcl:     {rw, windows.FILE_CREATE, true},
		leafOpAppend:         {winAppendAccess, windows.FILE_OPEN_IF, true},
		leafOpAppendExisting: {winAppendAccess, windows.FILE_OPEN, false},
		leafOpWriteChunk:     {rw, windows.FILE_OPEN_IF, true},
		leafOpLockRO:         {ro, windows.FILE_OPEN, false},
		leafOpLockRW:         {rw, windows.FILE_OPEN, false},
		leafOpLockCreate:     {rw, windows.FILE_OPEN_IF, true},
	}
	return openLeafInRootWin(r, d, specs[op].acc, specs[op].disp, specs[op].mayCreate && perm.Perm()&0o077 == 0)
}
func mkdirSegmentInRootOS(root *os.Root, parentSegs []string, leaf string, mode fs.FileMode) error {
	h, err := ntCreateInRootWin(
		root,
		parentSegs,
		leaf,
		windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_CREATE,
		windows.FILE_DIRECTORY_FILE,
		windows.FILE_ATTRIBUTE_DIRECTORY,
		mode.Perm()&0o077 == 0,
		windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
	)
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
	flags := uint32(windows.FILE_FLAG_BACKUP_SEMANTICS | windows.SECURITY_SQOS_PRESENT | windows.SECURITY_ANONYMOUS)
	if rejectReparse {
		flags |= windows.FILE_FLAG_OPEN_REPARSE_POINT
	}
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
		return info, fmt.Errorf("%w: %s is not a regular file", ports.ErrNotRegularFile, path)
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
		{Src: windows.STATUS_OBJECT_PATH_NOT_FOUND, Out: ports.ErrNotFound}, {Src: windows.STATUS_DELETE_PENDING, Out: ports.ErrNotFound},
		{Src: windows.STATUS_FILE_IS_A_DIRECTORY, Out: ports.ErrNotRegularFile},
		{Src: windows.STATUS_NOT_A_DIRECTORY, Out: ports.ErrNotRegularFile}, {Src: windows.STATUS_OBJECT_TYPE_MISMATCH, Out: ports.ErrNotRegularFile},
	}); mapped != nil {
		return mapped
	}
	if nt, ok := errors.AsType[windows.NTStatus](err); ok {
		return mapWindowsOpenError(path, nt.Errno())
	}
	return mapWindowsOpenError(path, err)
}
func mapRootOpenErrorOS(path string, err error) error { return mapWindowsOpenError(path, err) }

func mapWindowsOpenError(path string, err error) error {
	if err == nil {
		return nil
	}
	if mapped := osfsutil.MapErrTable(path, err, []osfsutil.ErrMapPair{
		{Src: windows.ERROR_FILE_NOT_FOUND, Out: ports.ErrNotFound}, {Src: windows.ERROR_PATH_NOT_FOUND, Out: ports.ErrNotFound},
		{Src: windows.ERROR_FILE_EXISTS, Out: ports.ErrAlreadyExists}, {Src: windows.ERROR_ALREADY_EXISTS, Out: ports.ErrAlreadyExists},
		{Src: windows.ERROR_ACCESS_DENIED, Out: ports.ErrPermissionDenied}, {Src: windows.ERROR_PIPE_BUSY, Out: ports.ErrNotRegularFile},
		{Src: windows.ERROR_CANT_ACCESS_FILE, Out: ports.ErrNotRegularFile}, {Src: windows.ERROR_DIRECTORY, Out: ports.ErrNotRegularFile},
	}); mapped != nil {
		return mapped
	}
	return osfsutil.MapOSError(err)
}
func tryLockFileOS(f *os.File, exclusive bool) error {
	flags := uint32(windows.LOCKFILE_FAIL_IMMEDIATELY)
	if exclusive {
		flags |= windows.LOCKFILE_EXCLUSIVE_LOCK
	}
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
		if notExist {
			return osfsutil.PhysicalNodeProbe{}, nil
		}
		return osfsutil.PhysicalNodeProbe{}, mapWindowsOpenError(candidate, err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return readWindowsReparseTarget(candidate)
	}
	canon, cErr := finalPathByHandleWin(h)
	_ = windows.CloseHandle(h)
	if cErr != nil {
		return osfsutil.PhysicalNodeProbe{}, osfsutil.MapOSError(cErr)
	}
	return osfsutil.PhysicalNodeProbe{Exists: true, Canonical: osfsutil.StripWin32ExtendedPrefix(canon)}, nil
}
func readWindowsReparseTarget(candidate string) (osfsutil.PhysicalNodeProbe, error) {
	target, err := os.Readlink(NormalizeWin32LongPath(candidate))
	if err != nil {
		return osfsutil.PhysicalNodeProbe{}, osfsutil.WrapS(ports.ErrSymlinkRejected, err)
	}
	if clean := osfsutil.StripWin32ExtendedPrefix(target); !osfsutil.IsUnmappableWin32LinkTarget(clean) {
		return osfsutil.PhysicalNodeProbe{Exists: true, IsLink: true, LinkTarget: clean}, nil
	}
	return osfsutil.PhysicalNodeProbe{}, fmt.Errorf("%w: %s is a symbolic link or reparse point", ports.ErrSymlinkRejected, candidate)
}
func finalPathByHandleWin(h windows.Handle) (string, error) {
	const win32FileNameNormalizedVolumeDOS uint32 = 0
	for buf := make([]uint16, 260); len(buf) <= 32768; {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), win32FileNameNormalizedVolumeDOS)
		if err != nil || n == 0 {
			return "", cmp.Or[error](err, windows.ERROR_INVALID_DATA)
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n+1)
	}
	return "", windows.ERROR_INSUFFICIENT_BUFFER
}

// Opens \\.\NUL non-inheritably (nil SecurityAttributes) and verifies FILE_TYPE_CHAR.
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
	} else if fErr != nil {
		err = osfsutil.MapOSError(fErr)
	} else {
		err = osfsutil.ErrNullDeviceTypeMismatch(ErrInsecurePermissions, "FILE_TYPE_CHAR", uint64(ft))
	}
	_ = windows.CloseHandle(h)
	return nil, err
}

// Opens rootDir without following reparse points (including SYNCHRONIZE for relative ntCreateAtHandle stepping).
func tightenOwnerOnlyOS(nativeDir string, dest algebraic.Option[pathalg.LocalRootedDest]) error {
	const access = windows.READ_CONTROL | windows.WRITE_DAC | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	d, hasDest := dest.Get()
	rootAccess := uint32(access)
	if hasDest {
		rootAccess = windows.FILE_LIST_DIRECTORY | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	}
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
		return fmt.Errorf("%w: refusing to tighten permissions on %s: target is neither regular file nor directory", ports.ErrNotRegularFile, label)
	}
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return osfsutil.MapOSError(err)
	}
	isDir := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if err := osfsutil.CheckWin32HandleAttrs(label, info.FileAttributes, dirOnly || isDir, true); err != nil {
		return err
	}
	inherit := uint32(windows.NO_INHERITANCE)
	if isDir {
		inherit = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}
	return applyOwnerOnlyDACLWin(h, label, inherit, true)
}
