//go:build unix

package osfs_test

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/wentf9/xops-cli/core/osfs"
	"go.uber.org/goleak"
)

// TestUnixSocketSlot_AppliesControlledFilePerm 验证 Unix 下 WithSocketSlot 经 os.Chmod 精确施加
// SocketSlotOptions.FilePerm（零值默认 0o600，显式合法掩码按 0o777 &^ mask 生效且不触碰进程全局 umask）。
func TestUnixSocketSlot_AppliesControlledFilePerm(t *testing.T) {
	defer goleak.VerifyNone(t)
	dir := shortSocketTempDir(t)
	cases := []struct {
		name string
		opt  fs.FileMode
		want fs.FileMode
	}{
		{name: "default_zero_0600", opt: 0, want: 0o600},
		{name: "mask_0117_0660", opt: 0o777 &^ 0o117, want: 0o660},
		{name: "mask_0137_0640", opt: 0o777 &^ 0o137, want: 0o640},
		{name: "mask_0077_0700", opt: 0o777 &^ 0o077, want: 0o700},
		{name: "mask_0111_0666", opt: 0o777 &^ 0o111, want: 0o666},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sockPath, err := osfs.ValidateControlSocketPath(filepath.Join(dir, tc.name+".sock"))
			if err != nil {
				t.Fatalf("ValidateControlSocketPath(%s): %v", tc.name, err)
			}
			if err := osfs.WithSocketSlot(context.Background(), sockPath, osfs.SocketSlotOptions{FilePerm: tc.opt}, func(*osfs.SocketSlot) error {
				fi, sErr := os.Lstat(sockPath.NativePath())
				if sErr != nil {
					return sErr
				}
				if got := fi.Mode().Perm(); got != tc.want {
					t.Fatalf("套接字实际权限 = %04o，期望 %04o", got, tc.want)
				}
				return nil
			}); err != nil {
				t.Fatalf("WithSocketSlot(%s) 失败: %v", tc.name, err)
			}
		})
	}
}
