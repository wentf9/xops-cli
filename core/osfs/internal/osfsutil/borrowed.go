package osfsutil

import (
	"fmt"
	"io"
	"io/fs"
	"sync/atomic"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

// BorrowedReader 在同步作用域关闭后拒绝一切读取，并对顺序读与随机读施加溢出安全字节上限。
type BorrowedReader struct {
	r                   ports.BoundedReadHandle
	remaining, maxBytes int64
	limited             bool
	active              *atomic.Bool
}

// NewBorrowedReader 构造绑定活性哨兵与可选字节上限的借用只读句柄包装器。
func NewBorrowedReader(r ports.BoundedReadHandle, maxBytes int64, limited bool, active *atomic.Bool) *BorrowedReader {
	return &BorrowedReader{r: r, remaining: maxBytes, maxBytes: maxBytes, limited: limited, active: active}
}

// Read 执行有界顺序读；接收者为空或作用域失效时严格返回 ports.ErrHandleExpired。
func (b *BorrowedReader) Read(p []byte) (int, error) {
	if b == nil {
		return 0, ports.ErrHandleExpired
	}
	return ReadBounded(b.r, p, &b.remaining, b.limited, b.active)
}

// ReadAt 在不修改顺序读游标的前提下执行并发安全随机偏移读，并强制执行句柄失效哨兵与 ReadLimits 上限。
func (b *BorrowedReader) ReadAt(p []byte, off int64) (int, error) {
	if b == nil {
		return 0, ports.ErrHandleExpired
	}
	return ReadAtBounded(b.r, p, off, b.maxBytes, b.limited, b.active)
}

// BorrowedWriter 在同步作用域关闭后拒绝一切写入。
type BorrowedWriter struct {
	w      io.Writer
	active *atomic.Bool
}

// NewBorrowedWriter 构造绑定活性哨兵的借用写入句柄包装器。
func NewBorrowedWriter(w io.Writer, active *atomic.Bool) *BorrowedWriter {
	return &BorrowedWriter{w: w, active: active}
}

// Write 执行受控写入；接收者为空或作用域失效时严格返回 ports.ErrHandleExpired。
func (b *BorrowedWriter) Write(p []byte) (int, error) {
	if b == nil {
		return 0, ports.ErrHandleExpired
	}
	return WriteBorrowed(b.w, p, b.active)
}

// EffectiveSocketFilePerm 返回归一后的有效本地套接字权限位（零值回退 0o600，含非法特殊权限位返回 0）。
func EffectiveSocketFilePerm(filePerm fs.FileMode) fs.FileMode {
	if filePerm == 0 {
		return DefaultFilePerm
	}
	if filePerm&^fs.ModePerm != 0 {
		return 0
	}
	return filePerm
}

// CheckUnixPrivateOwnerAndMode 校验已打开 Unix 私密文件的属主 UID 与非属主权限位（mode & 0o077 == 0）。
func CheckUnixPrivateOwnerAndMode(uid uint32, euid int, mode fs.FileMode, errInsecure error) error {
	if euid < 0 || uint64(uid) != uint64(euid) {
		return domi18n.WrapS(ports.ErrPermissionDenied, errInsecure, domi18n.KeyCommonMismatch,
			domi18n.Str("field", "uid"), domi18n.Int("expected", euid), domi18n.Uint64("actual", uint64(uid)))
	}
	if perm := mode & fs.ModePerm; perm&0o077 != 0 {
		return domi18n.WrapS(ports.ErrPermissionDenied, errInsecure, domi18n.KeyCommonPermInvalid,
			domi18n.Str("perm", fmt.Sprintf("0%03o", perm)))
	}
	return nil
}
