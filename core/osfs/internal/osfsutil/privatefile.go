package osfsutil

import (
	"io"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:syncclosure
//xops:borrowed
func ReadAndBorrowPrivateFile(r io.ReadCloser, size, maxBytes int64, dest string, fn func(box *secret.SecretBox) error) error {
	defer func() { _ = r.Close() }()
	raw, err := ReadAllBoundedZeroing(r, size, maxBytes, dest)
	defer clear(raw)
	if err != nil {
		return err
	}
	return secret.WithBytes(raw, func(box *secret.SecretBox) error { return fn(box) })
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
	if err := CheckRootCB(root, fn == nil); err != nil {
		return err
	}
	reader, ok := root.(ports.PrivateFileReader)
	if !ok {
		return ports.ErrUnsupported
	}
	return reader.ReadVerifiedPrivateFile(dest, limits, func(box *secret.SecretBox) error { return fn(box) })
}

//xops:syncclosure
//xops:borrowed
func ReadVerifiedPrivateFile(fsPort ports.ScopedRootFS, rootDir pathalg.LocalDir, dest pathalg.LocalRootedDest, limits ports.ReadLimits, fn func(box *secret.SecretBox) error) error {
	if fsPort == nil {
		return ErrFieldNil(ports.ErrInvalidArgument, "scoped_fs")
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	return fsPort.WithRoot(rootDir, func(root ports.RootHandle) error {
		return ReadVerifiedPrivateFileInRoot(root, dest, limits, func(box *secret.SecretBox) error { return fn(box) })
	})
}
