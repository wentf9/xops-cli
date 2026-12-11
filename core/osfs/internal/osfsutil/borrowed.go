package osfsutil

import (
	"fmt"
	"io"
	"io/fs"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/ports"
)

type BorrowedReader struct {
	r                   ports.BoundedReadHandle
	remaining, maxBytes int64
	limited             bool
	active              *atomic.Bool
}

func NewBorrowedReader(r ports.BoundedReadHandle, maxBytes int64, limited bool, active *atomic.Bool) *BorrowedReader {
	return &BorrowedReader{r: r, remaining: maxBytes, maxBytes: maxBytes, limited: limited, active: active}
}

func (b *BorrowedReader) Read(p []byte) (int, error) {
	if b == nil {
		return 0, ports.ErrHandleExpired
	}
	return ReadBounded(b.r, p, &b.remaining, b.limited, b.active)
}

func (b *BorrowedReader) ReadAt(p []byte, off int64) (int, error) {
	if b == nil {
		return 0, ports.ErrHandleExpired
	}
	return ReadAtBounded(b.r, p, off, b.maxBytes, b.limited, b.active)
}

type BorrowedWriter struct {
	w      io.Writer
	active *atomic.Bool
}

func NewBorrowedWriter(w io.Writer, active *atomic.Bool) *BorrowedWriter {
	return &BorrowedWriter{w: w, active: active}
}

func (b *BorrowedWriter) Write(p []byte) (int, error) {
	if b == nil {
		return 0, ports.ErrHandleExpired
	}
	return WriteBorrowed(b.w, p, b.active)
}

func EffectiveSocketFilePerm(filePerm fs.FileMode) fs.FileMode {
	if filePerm == 0 {
		return DefaultFilePerm
	}
	if filePerm&^fs.ModePerm != 0 {
		return 0
	}
	return filePerm
}

func CheckUnixPrivateOwnerAndMode(uid uint32, euid int, mode fs.FileMode, errInsecure error) error {
	if euid < 0 || uint64(uid) != uint64(euid) {
		return fmt.Errorf("%w: uid mismatch: expected %d, got %d: %w", ports.ErrPermissionDenied, euid, uint64(uid), errInsecure)
	}
	if perm := mode & fs.ModePerm; perm&0o077 != 0 {
		return fmt.Errorf("%w: invalid file permission mode 0%03o: %w", ports.ErrPermissionDenied, perm, errInsecure)
	}
	return nil
}
