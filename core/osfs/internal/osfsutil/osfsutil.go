// Package osfsutil 提供 osfs 使用的平台无关错误归一化、路径与目录项校验纯辅助。
package osfsutil

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	DefaultFilePerm fs.FileMode = 0o600
	DefaultDirPerm  fs.FileMode = 0o700
)

// ErrPostRenameSync indicates that a rename succeeded on disk, but syncing the
// parent directory afterward failed. Underlying OS errors are intentionally not
// unwrapped so callers cannot misclassify an applied rename as NotApplied.
var ErrPostRenameSync = errors.New("osfs: post-rename parent directory sync failed")

type postRenameSyncError struct {
	detail string
}

func (e *postRenameSyncError) Error() string {
	if e == nil || e.detail == "" {
		return ErrPostRenameSync.Error()
	}
	return ErrPostRenameSync.Error() + ": " + e.detail
}

func (e *postRenameSyncError) Unwrap() error { return ErrPostRenameSync }

func WrapPostRenameSyncError(err error) error {
	if err == nil {
		return nil
	}
	return &postRenameSyncError{detail: err.Error()}
}

type ErrMapPair struct {
	Src error
	Out error
}

func WrapS(s, c error) error {
	if c == nil {
		return s
	}
	if s == nil {
		return c
	}
	return fmt.Errorf("%w: %w", s, c)
}

func ErrField(s error, f string) error {
	return fmt.Errorf("%w: %s is invalid", s, f)
}

func ErrFieldNil(s error, f string) error {
	return fmt.Errorf("%w: %s must not be nil", s, f)
}

func WrapOp(s, c error, op string) error {
	if c == nil {
		return fmt.Errorf("%w: OS call %s failed", s, op)
	}
	return fmt.Errorf("%w: OS call %s failed: %w", s, op, c)
}

func ErrWrongKind(p string, wantDir bool) error {
	if wantDir {
		return fmt.Errorf("%w: %s is not a directory", ports.ErrNotRegularFile, p)
	}
	return fmt.Errorf("%w: %s is not a regular file", ports.ErrNotRegularFile, p)
}

func ErrNullDeviceTypeMismatch(sentinel error, expected string, actual uint64) error {
	return fmt.Errorf("%w: null_device_type mismatch: expected %s, got %d", sentinel, expected, actual)
}

func WrapSyscallErr(err error, call string) error {
	if err == nil {
		return fmt.Errorf("OS call %s failed", call)
	}
	return MapOSError(fmt.Errorf("OS call %s failed: %w", call, err))
}

func MapOSError(err error) error {
	if err == nil || IsAlreadyNormalizedError(err) {
		return err
	}
	for _, m := range [4]struct{ osErr, portErr error }{
		{fs.ErrNotExist, ports.ErrNotFound}, {fs.ErrExist, ports.ErrAlreadyExists},
		{fs.ErrPermission, ports.ErrPermissionDenied}, {fs.ErrClosed, ports.ErrClosed},
	} {
		if errors.Is(err, m.osErr) {
			return WrapS(m.portErr, err)
		}
	}
	return err
}

func IsAlreadyNormalizedError(err error) bool {
	return slices.ContainsFunc([]error{
		ports.ErrNotFound, ports.ErrAlreadyExists, ports.ErrPermissionDenied, ports.ErrNotRegularFile,
		ports.ErrSymlinkRejected, ports.ErrLimitExceeded, ports.ErrLockBusy, ports.ErrHandleExpired,
		ports.ErrInvalidArgument, ports.ErrUnsupported, ErrPostRenameSync, context.Canceled, context.DeadlineExceeded,
	}, func(t error) bool { return errors.Is(err, t) })
}

func WrapOpenTarget(s, c error, tgt string) error {
	if c == nil {
		return fmt.Errorf("%w: failed to open %s", s, tgt)
	}
	return fmt.Errorf("%w: failed to open %s: %w", s, tgt, c)
}

func MapErrTable(path string, err error, tbl []ErrMapPair) error {
	for _, m := range tbl {
		if errors.Is(err, m.Src) {
			return WrapOpenTarget(m.Out, err, path)
		}
	}
	return nil
}

func SanitizeFilePerm(p, fb fs.FileMode) fs.FileMode {
	if p.Perm() != 0 {
		return p.Perm()
	}
	return fb
}

func FileInfoToLocalFileInfo(name string, fi fs.FileInfo) (ports.LocalFileInfo, error) {
	return FileInfoToLocalFileInfoFor(name, fi, pathalg.LocalPathFlavorWindows)
}

func FileInfoToLocalFileInfoFor(name string, fi fs.FileInfo, flavor pathalg.LocalPathFlavor) (ports.LocalFileInfo, error) {
	if fi == nil {
		return algebraic.Zero[ports.LocalFileInfo](), ErrFieldNil(ports.ErrInvalidArgument, "file_info")
	}
	return ports.NewLocalFileInfoWithFlavor(ports.LocalFileInfoSpec{Name: name, Size: fi.Size(), Mode: fi.Mode(), ModTime: fi.ModTime()}, flavor)
}

func SiblingDest(dest pathalg.LocalRootedDest, name string) (pathalg.LocalRootedDest, error) {
	return SiblingDestFor(dest, name, pathalg.LocalPathFlavorWindows)
}

func SiblingDestFor(dest pathalg.LocalRootedDest, name string, flavor pathalg.LocalPathFlavor) (pathalg.LocalRootedDest, error) {
	if parent, ok := dest.Parent(); ok {
		return parent.JoinComponentFor(name, flavor)
	}
	return pathalg.ParseLocalRootedDestFor(name, flavor)
}

func RandomHexToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("failed to generate random temporary filename token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func MakeTempDestInSameDir(dest pathalg.LocalRootedDest) (pathalg.LocalRootedDest, error) {
	tok, err := RandomHexToken(8)
	if err != nil {
		return algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	return SiblingDest(dest, ".xops-tmp-"+tok)
}

func IsValidRFC3339Time(t time.Time) bool { return security.IsValidRFC3339Time(t) }

func ValidateChtimesArgs(atime, mtime time.Time) error {
	if !IsValidRFC3339Time(atime) || !IsValidRFC3339Time(mtime) {
		return fmt.Errorf("%w: modification time is outside RFC 3339 year bounds", ports.ErrInvalidArgument)
	}
	return nil
}

func ValidateWriteChunkArgs(r io.Reader, offset, length int64, perm fs.FileMode) error {
	if r == nil || offset < 0 || length < 0 || offset > math.MaxInt64-length || perm == 0 || perm != perm.Perm() {
		return ErrField(ports.ErrInvalidArgument, "write_chunk")
	}
	return nil
}

func BuildAppendFrame(line []byte) ([]byte, error) {
	if bytes.ContainsAny(line, "\r\n") {
		return nil, fmt.Errorf("%w: AppendLine input must not contain embedded newlines", ports.ErrInvalidArgument)
	}
	return append(bytes.Clone(line), '\n'), nil
}

func CheckReadSizeLimit(dest string, size, maxBytes int64) error {
	if size > maxBytes {
		return fmt.Errorf("%w: %s size %d exceeds limit %d", ports.ErrLimitExceeded, dest, size, maxBytes)
	}
	return nil
}

func CheckLstatInfo(rel string, lst fs.FileInfo, wantDir bool) error {
	if lst.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symbolic link or reparse point", ports.ErrSymlinkRejected, rel)
	}
	if wantDir != lst.IsDir() || (!wantDir && !lst.Mode().IsRegular()) {
		return ErrWrongKind(rel, wantDir)
	}
	return nil
}

func CheckChtimesLstatInfo(rel string, lst fs.FileInfo) error {
	if lst.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symbolic link or reparse point", ports.ErrSymlinkRejected, rel)
	}
	if !lst.Mode().IsRegular() && !lst.IsDir() {
		return fmt.Errorf("%w: %s is not a regular file", ports.ErrNotRegularFile, rel)
	}
	return nil
}

func ValidateCreateSymlinkTarget(link pathalg.LocalRootedDest, target string) error {
	if err := pathalg.ValidateContainedSymlink(target, link.Depth()-1); err != nil {
		return WrapS(ports.ErrInvalidArgument, err)
	}
	return nil
}

func NeedsDualParentSync(oldDest, newDest pathalg.LocalRootedDest) bool {
	oldP, hasOld := oldDest.Parent()
	newP, hasNew := newDest.Parent()
	return hasOld != hasNew || (hasOld && !oldP.Equal(newP))
}

func CollectDirEntries(raw []fs.DirEntry) ([]ports.LocalDirEntry, error) {
	return CollectDirEntriesFor(raw, pathalg.LocalPathFlavorWindows)
}

func CollectDirEntriesFor(raw []fs.DirEntry, flavor pathalg.LocalPathFlavor) ([]ports.LocalDirEntry, error) {
	if !flavor.IsValid() {
		return nil, ErrField(ports.ErrInvalidArgument, "local_path_flavor")
	}
	out := make([]ports.LocalDirEntry, 0, len(raw))
	for _, de := range raw {
		info, iErr := de.Info()
		if errors.Is(iErr, fs.ErrNotExist) {
			continue
		}
		if iErr != nil {
			return nil, MapOSError(iErr)
		}
		entry, eErr := ports.NewLocalDirEntryWithFlavor(de.Name(), info.Mode(), info.Size(), info.ModTime(), flavor)
		if eErr != nil {
			// Skip single invalid entries (e.g. non-UTF-8/control names in /tmp) instead of failing the whole listing.
			if errors.Is(eErr, pathalg.ErrInvalidComponent) {
				continue
			}
			return nil, eErr
		}
		out = append(out, entry)
	}
	slices.SortFunc(out, func(a, b ports.LocalDirEntry) int { return cmp.Compare(a.Name(), b.Name()) })
	return out, nil
}

func IsValidWindowsLeaf(leaf string) bool {
	return leaf != "" && leaf != ".." && !strings.ContainsAny(leaf, `\/:`)
}
