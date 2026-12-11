//go:build unix

package osfs_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

func shortConfineTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "xsc-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func mustSocketControlPath(t *testing.T, raw string) osfs.ControlSocketPath {
	t.Helper()
	p, err := osfs.ValidateControlSocketPath(raw)
	if err != nil {
		t.Fatalf("ValidateControlSocketPath(%q): %v", raw, err)
	}
	return p
}

func assertPathMissing(t *testing.T, path, msg string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s: statErr=%v", msg, err)
	}
}

func assertSocketSlotError(t *testing.T, ctx context.Context, sock osfs.ControlSocketPath, opts osfs.SocketSlotOptions, wantErr error, label string) {
	t.Helper()
	if err := osfs.WithSocketSlot(ctx, sock, opts, func(*osfs.SocketSlot) error { return nil }); !errors.Is(err, wantErr) {
		t.Fatalf("%s 期望 %v，实际 %v", label, wantErr, err)
	}
}

func TestWithSocketSlot_ConfineRoot_AdversarialSymlinkEscape(t *testing.T) {
	ctx := context.Background()
	base := shortConfineTempDir(t)
	rootPath := filepath.Join(base, "r")
	outsidePath := filepath.Join(base, "o")
	if err := errors.Join(os.MkdirAll(rootPath, 0o700), os.MkdirAll(outsidePath, 0o700)); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	rootDir, err := pathalg.ParseLocalDir(rootPath)
	if err != nil {
		t.Fatalf("ParseLocalDir(root): %v", err)
	}
	confineOpts := osfs.SocketSlotOptions{ConfineRoot: algebraic.Some(rootDir)}

	validSock := mustSocketControlPath(t, filepath.Join(rootPath, "sub", "ok.sock"))
	assertConfinedValidSocket(t, ctx, validSock, confineOpts)
	assertConfinedSymlinkEscapes(t, ctx, rootPath, outsidePath, confineOpts)
	assertConfinedLongPathAndBadRoots(t, ctx, rootPath, validSock, confineOpts)
}

func assertConfinedValidSocket(t *testing.T, ctx context.Context, validSock osfs.ControlSocketPath, opts osfs.SocketSlotOptions) {
	t.Helper()
	var dialOK bool
	if err := osfs.WithSocketSlot(ctx, validSock, opts, func(slot *osfs.SocketSlot) error {
		c, cred, dErr := osfs.DialUnixVerified(ctx, slot.Path())
		if dErr != nil {
			return dErr
		}
		dialOK = cred.IsValid()
		return c.Close()
	}); err != nil || !dialOK {
		t.Fatalf("合法受限套接字绑定失败: err=%v dialOK=%v", err, dialOK)
	}
	assertPathMissing(t, validSock.NativePath(), "退场后受限套接字应已清理")
}

func assertConfinedSymlinkEscapes(t *testing.T, ctx context.Context, rootPath, outsidePath string, opts osfs.SocketSlotOptions) {
	t.Helper()
	assertSocketSlotError(t, ctx, mustSocketControlPath(t, filepath.Join(outsidePath, "esc.sock")), opts, ports.ErrPermissionDenied, "越界路径")

	symDir := filepath.Join(rootPath, "lnk")
	if err := os.Symlink(outsidePath, symDir); err != nil {
		t.Fatalf("Symlink(dir): %v", err)
	}
	assertSocketSlotError(t, ctx, mustSocketControlPath(t, filepath.Join(symDir, "a.sock")), opts, ports.ErrSymlinkRejected, "单层软链逃逸")
	assertPathMissing(t, filepath.Join(outsidePath, "a.sock"), "外部目录不应创建任何逃逸套接字")
	assertSocketSlotError(t, ctx, mustSocketControlPath(t, filepath.Join(symDir, "nested", "a.sock")), opts, ports.ErrSymlinkRejected, "嵌套软链逃逸")
	assertPathMissing(t, filepath.Join(outsidePath, "nested"), "嵌套软链逃逸绝不可在外部目录创建 nested 目录")

	leafSym := filepath.Join(rootPath, "leaf.sock")
	if err := os.Symlink(filepath.Join(outsidePath, "victim"), leafSym); err != nil {
		t.Fatalf("Symlink(leaf): %v", err)
	}
	assertSocketSlotError(t, ctx, mustSocketControlPath(t, leafSym), opts, osfs.ErrNotSocket, "叶节点软链")
}

func assertConfinedLongPathAndBadRoots(t *testing.T, ctx context.Context, rootPath string, validSock osfs.ControlSocketPath, opts osfs.SocketSlotOptions) {
	t.Helper()
	needPad := osfs.MaxUnixSocketPathBytes() - len(rootPath) - len("/a.sock") - 2
	if needPad > 4 {
		longSock, vErr := osfs.ValidateControlSocketPath(filepath.Join(rootPath, strings.Repeat("d", needPad), "a.sock"))
		if vErr == nil {
			assertSocketSlotError(t, ctx, longSock, opts, osfs.ErrControlPathTooLong, "受限模式超长暂存路径")
		}
	}
	for _, bad := range []string{"/", "."} {
		badDir, _ := pathalg.ParseLocalDir(bad)
		assertSocketSlotError(t, ctx, validSock, osfs.SocketSlotOptions{ConfineRoot: algebraic.Some(badDir)}, osfs.ErrInvalidControlPath, "非法 ConfineRoot("+bad+")")
	}
}
