package xfrcore

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

func HashLocalStagedFile(
	//xops:borrowed
	root ports.RootHandle,
	stageDest pathalg.LocalRootedDest,
	expectedSize int64,
) (security.Digest, error) {
	limits, err := ports.NewReadLimits(max(expectedSize, 1))
	h := sha256.New()
	if err == nil {
		err = root.WithReadRegular(stageDest, limits, func(r ports.BoundedReadHandle, size int64) error {
			if size != expectedSize {
				return domi18n.EF(io.ErrUnexpectedEOF, domi18n.KeyCommonMismatch, domi18n.Str("field", "local_stage_size"), domi18n.Int64("expected", expectedSize), domi18n.Int64("actual", size))
			}
			_, copyErr := io.Copy(h, r)
			return copyErr
		})
	}
	if err != nil {
		return algebraic.Zero[security.Digest](), err
	}
	return DigestFromHash(h), nil
}

func EnsureParentLocalDir(
	//xops:borrowed
	root ports.RootHandle,
	dest pathalg.LocalRootedDest,
) error {
	if parent, ok := dest.Parent(); ok {
		return root.MkdirAll(parent, DefaultDirPerm)
	}
	return nil
}

func CheckLocalNoClobber(
	//xops:borrowed
	root ports.RootHandle,
	dest pathalg.LocalRootedDest,
	noClobber bool,
) error {
	if !noClobber {
		return nil
	}
	_, err := root.Lstat(dest)
	if err == nil {
		return domi18n.EF(
			ports.ErrAlreadyExists,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", dest.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonAlreadyExist)),
		)
	}
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	return err
}

func CreateLocalSymlink(
	//xops:borrowed
	root ports.RootHandle,
	dest pathalg.LocalRootedDest,
	target string,
	noClobber bool,
) error {
	if st, err := root.Lstat(dest); err == nil {
		if noClobber || st.IsDir() {
			if noClobber {
				return domi18n.EF(
					ports.ErrAlreadyExists,
					domi18n.KeyCommonPathForbidden,
					domi18n.BoundStr("path", dest.String()),
					domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonAlreadyExist)),
				)
			}
			return domi18n.EF(
				ports.ErrRemoteIsDir,
				domi18n.KeyCommonPathForbidden,
				domi18n.BoundStr("path", dest.String()),
				domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonLinkOverDir)),
			)
		}
		if rmErr := root.Remove(dest); rmErr != nil {
			return rmErr
		}
	} else if !errors.Is(err, ports.ErrNotFound) {
		return err
	}
	return root.CreateSymlink(dest, target)
}

func SanitizeLocalDownloadPerm(remotePerm fs.FileMode) fs.FileMode {
	if remotePerm.Perm() != 0 {
		return remotePerm.Perm() | 0o600
	}
	return DefaultLocalStagePerm
}

func MakeLocalStageDest(finalDest pathalg.LocalRootedDest, token string) (pathalg.LocalRootedDest, error) {
	if parent, ok := finalDest.Parent(); ok {
		return parent.JoinComponent(".xops-stage-" + token + ".part")
	}
	return pathalg.ParseLocalRootedDest(".xops-stage-" + token + ".part")
}

func RemoveLocalIf(
	//xops:borrowed
	root ports.RootHandle,
	p pathalg.LocalRootedDest,
	cond bool,
) {
	if cond {
		_ = root.Remove(p)
	}
}

//xops:syncclosure
func CalcResumeOffset(totalSize, chunkSize int64, resume bool, statFn func() (int64, bool, error), rmFn func() error) (int64, error) {
	if totalSize < 0 || chunkSize <= 0 {
		return 0, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "chunk_size"))
	}
	if !resume || totalSize == 0 {
		return 0, nil
	}
	curSize, isReg, err := statFn()
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return 0, nil
		}
		return 0, err
	}
	if isReg && curSize >= 0 && curSize <= totalSize {
		return (curSize / chunkSize) * chunkSize, nil
	}
	if rmErr := rmFn(); rmErr != nil && !errors.Is(rmErr, ports.ErrNotFound) {
		return 0, rmErr
	}
	return 0, nil
}

// RemotePathDepth returns the component depth of a cleaned remote path ("/" and "." are 0, "/a" and "a" are 1).
func RemotePathDepth(p pathalg.RemotePath) int {
	trimmed := strings.Trim(p.String(), "/")
	if trimmed == "" || trimmed == "." {
		return 0
	}
	return strings.Count(trimmed, "/") + 1
}

// CompareRemotePathBottomUp orders deeper child paths before shallower parents with deterministic tie-breaking.
func CompareRemotePathBottomUp(a, b pathalg.RemotePath) int {
	return cmp.Or(cmp.Compare(RemotePathDepth(b), RemotePathDepth(a)), a.Compare(b))
}

// Apply directory mtimes bottom-up so child writes never clobber parent directory timestamps.
//
//xops:syncclosure
func ApplyDirTimesOrdered[T any](dirs []T, cmpFn func(a, b T) int, modTimeFn func(T) time.Time, setTime func(T, time.Time) error, preserved *bool) error {
	ordered := slices.Clone(dirs)
	slices.SortFunc(ordered, cmpFn)
	for _, d := range ordered {
		if mt := modTimeFn(d); ValidRFC3339(mt) {
			if err := setTime(d, mt); err != nil {
				return err
			}
			*preserved = true
		}
	}
	return nil
}
