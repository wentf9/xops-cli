package osfs

import (
	"errors"
	"fmt"
	"runtime"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
)

var _ ports.PrivateFileReader = (*rootHandle)(nil)

func ValidatePrivateKeyFileInfo(info ports.LocalFileInfo) error {
	err := ports.ValidatePrivateKeyFileInfo(info, runtime.GOOS != "windows")
	if errors.Is(err, ports.ErrPermissionDenied) {
		return fmt.Errorf("%w: %w", ports.ErrPermissionDenied, ErrInsecurePermissions)
	}
	return err
}

//xops:syncclosure
//xops:borrowed
func (h *rootHandle) ReadVerifiedPrivateFile(dest pathalg.LocalRootedDest, limits ports.ReadLimits, fn func(box *secret.SecretBox) error) error {
	if err := h.checkDestCB(dest, fn == nil); err != nil {
		return err
	}
	if !limits.IsValid() {
		return ports.ErrInvalidReadLimits
	}
	f, size, err := openVerifiedPrivateFileOS(h.root, dest, limits)
	if err != nil {
		return err
	}
	return osfsutil.ReadAndBorrowPrivateFile(f, size, limits.MaxBytes(), dest.String(), func(box *secret.SecretBox) error { return fn(box) })
}

//xops:syncclosure
//xops:borrowed
func ReadVerifiedPrivateFileInRoot(
	//xops:borrowed
	root ports.RootHandle,
	dest pathalg.LocalRootedDest,
	limits ports.ReadLimits,
	fn func(box *secret.SecretBox) error,
) error {
	if fn == nil {
		return osfsutil.CheckRootCB(root, true)
	}
	return osfsutil.ReadVerifiedPrivateFileInRoot(root, dest, limits, func(box *secret.SecretBox) error { return fn(box) })
}

//xops:syncclosure
//xops:borrowed
func ReadVerifiedPrivateFile(fsPort ports.ScopedRootFS, rootDir pathalg.LocalDir, dest pathalg.LocalRootedDest, limits ports.ReadLimits, fn func(box *secret.SecretBox) error) error {
	if fn == nil {
		if fsPort == nil {
			return osfsutil.ErrFieldNil(ports.ErrInvalidArgument, "scoped_fs")
		}
		return ports.ErrNilCallback
	}
	return osfsutil.ReadVerifiedPrivateFile(fsPort, rootDir, dest, limits, func(box *secret.SecretBox) error { return fn(box) })
}
