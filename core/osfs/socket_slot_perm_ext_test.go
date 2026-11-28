package osfs_test

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"go.uber.org/goleak"
)

// TestSocketSlot_RejectsSpecialFilePermBits 跨平台验证 SocketSlotOptions.FilePerm 严格仅允许低 9 位（<= 0o777），
// 含 setuid/setgid/sticky/文件类型等特殊模式位时在绑定前即 fail-closed 返回 ErrInvalidArgument。
func TestSocketSlot_RejectsSpecialFilePermBits(t *testing.T) {
	defer goleak.VerifyNone(t)
	dir := shortSocketTempDir(t)
	sockPath, err := osfs.ValidateControlSocketPath(filepath.Join(dir, "perm-invalid.sock"))
	if err != nil {
		t.Fatalf("ValidateControlSocketPath: %v", err)
	}
	badPerms := []fs.FileMode{
		fs.ModeSetuid | 0o600,
		fs.ModeSetgid | 0o600,
		fs.ModeSticky | 0o600,
		fs.ModeDir | 0o600,
		0o1000,
		0o7777,
	}
	for _, perm := range badPerms {
		called := false
		err := osfs.WithSocketSlot(context.Background(), sockPath, osfs.SocketSlotOptions{FilePerm: perm}, func(*osfs.SocketSlot) error {
			called = true
			return nil
		})
		if !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("FilePerm=%#o 应返回 ErrInvalidArgument，实际 %v", perm, err)
		}
		if called {
			t.Fatalf("FilePerm=%#o 拒绝时严禁执行回调", perm)
		}
	}
}
