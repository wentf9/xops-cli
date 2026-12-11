package osfsutil

import (
	"context"
	"fmt"
	"io/fs"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

func CheckSocketSlotEntry(ctx context.Context, pathValid, fnNil bool, errInvalid error) error {
	if fnNil {
		return ports.ErrNilCallback
	}
	return ValidateSocketCtxPath(ctx, pathValid, errInvalid)
}

func ResolveSocketSlotConfig(
	filePerm fs.FileMode,
	peerPolicy uint8,
	confineOpt algebraic.Option[pathalg.LocalDir],
	toNative func(pathalg.LocalPathKind, string) (string, error),
	errInvalid, errInsecure error,
) (fs.FileMode, uint8, string, error) {
	perm, effPolicy, err := ResolveSocketSlotOptions(filePerm, peerPolicy, errInsecure)
	if err != nil {
		return 0, SocketPeerPolicyUnsetCode, "", err
	}
	dir, ok := confineOpt.Get()
	if !ok {
		return perm, effPolicy, "", nil
	}
	if err := ValidateConfineRootDir(dir, errInvalid); err != nil {
		return 0, SocketPeerPolicyUnsetCode, "", err
	}
	nativeRoot, err := toNative(dir.Kind(), dir.String())
	if err != nil {
		return 0, SocketPeerPolicyUnsetCode, "", err
	}
	return perm, effPolicy, nativeRoot, nil
}

func ErrSocketPathTooLong(errTooLong error, size, limit int) error {
	return fmt.Errorf("%w: socket_path size %d exceeds limit %d", errTooLong, size, limit)
}

func ErrStageDirAccessDenied(errInsecure error, stageDir string) error {
	return fmt.Errorf("%w: insecure permissions or access denied on root directory %s: %w", ports.ErrPermissionDenied, stageDir, errInsecure)
}

func MapSocketLinkErr(target string, err error, isExist bool, errSlotOccupied error) error {
	if isExist {
		return fmt.Errorf("%w: control socket slot %s is already occupied", errSlotOccupied, target)
	}
	return MapOSError(err)
}

func CheckSocketWithinRoot(within bool, err error, target string) error {
	if err != nil {
		return err
	}
	if !within {
		return fmt.Errorf("%w: %s is a symbolic link or reparse point: %w", ports.ErrPermissionDenied, target, ports.ErrSymlinkRejected)
	}
	return nil
}

func CheckSocketDialTarget(nativePath string, status uint8, inspectErr, errNotSocket error) error {
	switch {
	case inspectErr != nil:
		return inspectErr
	case status == SocketProbeMissingCode:
		return MapOSError(fs.ErrNotExist)
	case status == SocketProbeNotSocketCode:
		return fmt.Errorf("%w: %s is not a local AF_UNIX socket", errNotSocket, nativePath)
	default:
		return nil
	}
}

//xops:syncclosure
func PrepareSocketSlot[ID any](
	nativePath string,
	replaceStale bool,
	inspect func() (ID, uint8, error),
	probe func() (uint8, error),
	unlink func(ID) error,
	errNotSocket, errSlotOccupied error,
) error {
	origID, status, err := inspect()
	if err != nil || status == SocketProbeMissingCode {
		return err
	}
	if err := CheckPrepareSocketStatus(nativePath, status, replaceStale, errNotSocket, errSlotOccupied); err != nil {
		return err
	}
	probed, pErr := probe()
	if err := CheckStaleProbeOutcome(nativePath, probed, pErr, errSlotOccupied); err != nil {
		return err
	}
	return unlink(origID)
}
