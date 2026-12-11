package osfs

import (
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
)

type ControlSocketPath = osfsutil.ControlSocketPath

func MaxUnixSocketPathBytes() int { return maxUnixSocketPathBytesOS() }

func ValidateControlSocketPath(raw string) (ControlSocketPath, error) {
	return validateControlSocketPathOS(raw)
}

func nativeControlBase(kind pathalg.LocalPathKind, raw string) (string, error) {
	native, err := localPathToNativeOS(kind, raw)
	if err != nil {
		return "", osfsutil.WrapS(ErrInvalidControlPath, err)
	}
	return osfsutil.StripWin32LongPathPrefix(native), nil
}

func ControlSocketPathFromSource(src pathalg.LocalSourcePath) (ControlSocketPath, error) {
	return osfsutil.ControlSocketPathFromSource(src, nativeControlBase, ValidateControlSocketPath, ErrInvalidControlPath)
}

func BuildManagedMuxSocketPath(dir pathalg.LocalDir, percentC string) (ControlSocketPath, error) {
	return osfsutil.BuildManagedMuxSocketPath(dir, percentC, nativeControlBase, ValidateControlSocketPath, ErrInvalidControlPath)
}

func ValidateUnixControlSocketPath(raw string, maxBytes int) (ControlSocketPath, error) {
	return osfsutil.ValidateUnixControlSocketPath(raw, maxBytes, ErrInvalidControlPath, ErrControlPathTooLong)
}

func ValidateWindowsControlSocketPath(raw string, maxBytes int) (ControlSocketPath, error) {
	return osfsutil.ValidateWindowsControlSocketPath(raw, maxBytes, ErrInvalidControlPath, ErrControlPathTooLong)
}
