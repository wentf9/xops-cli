//go:build unix

package osfs_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/sys/unix"
)

// TestUnixReadVerifiedPrivateFilePermissionsAndSpecialFiles 验证 Unix 句柄级私密文件读取：
// 1. 0o600 / 0o400 常规属主文件放行；
// 2. 任意 group/other 权限位非零（0o644/0o640/0o604/0o660/0o601）同时命中 ErrPermissionDenied 与 ErrInsecurePermissions；
// 3. 叶子软链与父目录软链均返回 ErrSymlinkRejected；
// 4. FIFO 命名管道不阻塞且返回 ErrNotRegularFile。
func TestUnixReadVerifiedPrivateFilePermissionsAndSpecialFiles(t *testing.T) {
	dir := t.TempDir()
	rootDir := mustLocalDir(t, dir)
	fsPort := osfs.NewScopedRootFS()
	lim, err := ports.NewReadLimits(1024)
	if err != nil {
		t.Fatalf("NewReadLimits: %v", err)
	}
	verifyUnixPrivateFileAllowedModes(t, dir, rootDir, fsPort, lim)
	verifyUnixPrivateFileWideModes(t, dir, rootDir, fsPort, lim)
	verifyUnixPrivateFileSymlinkAndFIFO(t, dir, rootDir, fsPort, lim)
}

func verifyUnixPrivateFileAllowedModes(t *testing.T, dir string, rootDir pathalg.LocalDir, fsPort ports.ScopedRootFS, lim ports.ReadLimits) {
	t.Helper()
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{"mode600.key", 0o600},
		{"mode400.key", 0o400},
	} {
		full := filepath.Join(dir, tc.name)
		if err := os.WriteFile(full, []byte("secret-ok"), 0o600); err != nil {
			t.Fatalf("WriteFile(%s): %v", tc.name, err)
		}
		if err := os.Chmod(full, tc.mode); err != nil {
			t.Fatalf("Chmod(%s, %#o): %v", tc.name, tc.mode, err)
		}
		t.Cleanup(func() { _ = os.Chmod(full, 0o600) })
		if err := osfs.ReadVerifiedPrivateFile(fsPort, rootDir, mustLocalDest(t, tc.name), lim, func(box *secret.SecretBox) error {
			return secret.WithBytes([]byte("secret-ok"), func(want *secret.SecretBox) error {
				if !box.Equal(want) {
					t.Fatalf("%s 内容不匹配", tc.name)
				}
				return nil
			})
		}); err != nil {
			t.Fatalf("ReadVerifiedPrivateFile(%s, %#o) 失败: %v", tc.name, tc.mode, err)
		}
	}
}

func verifyUnixPrivateFileWideModes(t *testing.T, dir string, rootDir pathalg.LocalDir, fsPort ports.ScopedRootFS, lim ports.ReadLimits) {
	t.Helper()
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{"wide644.key", 0o644},
		{"wide640.key", 0o640},
		{"wide604.key", 0o604},
		{"wide660.key", 0o660},
		{"wide601.key", 0o601},
	} {
		full := filepath.Join(dir, tc.name)
		if err := os.WriteFile(full, []byte("secret-wide"), 0o600); err != nil {
			t.Fatalf("WriteFile(%s): %v", tc.name, err)
		}
		if err := os.Chmod(full, tc.mode); err != nil {
			t.Fatalf("Chmod(%s, %#o): %v", tc.name, tc.mode, err)
		}
		err := osfs.ReadVerifiedPrivateFile(fsPort, rootDir, mustLocalDest(t, tc.name), lim, func(*secret.SecretBox) error {
			t.Fatalf("宽权限文件 %s(%#o) 不得进入回调", tc.name, tc.mode)
			return nil
		})
		if !errors.Is(err, ports.ErrPermissionDenied) || !errors.Is(err, osfs.ErrInsecurePermissions) {
			t.Fatalf("宽权限文件 %s(%#o) 返回 %v，期望同时命中 ErrPermissionDenied 与 ErrInsecurePermissions", tc.name, tc.mode, err)
		}
	}
}

func verifyUnixPrivateFileSymlinkAndFIFO(t *testing.T, dir string, rootDir pathalg.LocalDir, fsPort ports.ScopedRootFS, lim ports.ReadLimits) {
	t.Helper()
	// 叶子软链与中间目录软链均须拒绝。
	if err := os.Symlink("mode600.key", filepath.Join(dir, "leaf.link")); err != nil {
		t.Fatalf("Symlink(leaf): %v", err)
	}
	if err := osfs.ReadVerifiedPrivateFile(fsPort, rootDir, mustLocalDest(t, "leaf.link"), lim, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("叶子软链 = %v, want ErrSymlinkRejected", err)
	}

	realSub := filepath.Join(dir, "real-sub")
	if err := os.Mkdir(realSub, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(realSub, "k.pem"), []byte("k"), 0o600); err != nil {
		t.Fatalf("WriteFile(real-sub/k.pem): %v", err)
	}
	if err := os.Symlink("real-sub", filepath.Join(dir, "dir-link")); err != nil {
		t.Fatalf("Symlink(dir): %v", err)
	}
	if err := osfs.ReadVerifiedPrivateFile(fsPort, rootDir, mustLocalDest(t, "dir-link/k.pem"), lim, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("父目录软链 = %v, want ErrSymlinkRejected", err)
	}

	// FIFO 命名管道：O_NONBLOCK 避免阻塞，fstat S_IFREG 拒绝并返回 ErrNotRegularFile。
	fifoPath := filepath.Join(dir, "secret.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	if err := osfs.ReadVerifiedPrivateFile(fsPort, rootDir, mustLocalDest(t, "secret.fifo"), lim, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrNotRegularFile) {
		t.Fatalf("FIFO 管道 = %v, want ErrNotRegularFile", err)
	}
}
