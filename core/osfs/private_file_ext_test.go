package osfs_test

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"go.uber.org/goleak"
)

// bareRootHandle 仅暴露 ports.RootHandle 基础方法集，不实现可选窄接口 ports.PrivateFileReader，用于验证 fail-closed 降级。
type bareRootHandle struct{ ports.RootHandle }

type bareScopedRootFS struct{}

func (bareScopedRootFS) EnsureRoot(pathalg.LocalDir, os.FileMode) error { return nil }

func (bareScopedRootFS) WithRoot(dir pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	if fn == nil {
		return ports.ErrNilCallback
	}
	if !dir.IsValid() {
		return ports.ErrInvalidArgument
	}
	return fn(bareRootHandle{})
}

func TestReadVerifiedPrivateFileCrossPlatformContract(t *testing.T) {
	defer goleak.VerifyNone(t)
	dir := t.TempDir()
	rootDir := mustLocalDir(t, dir)
	fsPort := osfs.NewScopedRootFS()

	keyDest := mustLocalDest(t, "vault/master.key")
	subDirDest := mustLocalDest(t, "vault")
	emptyDest := mustLocalDest(t, "vault/empty.key")
	missingDest := mustLocalDest(t, "vault/missing.key")
	payload := []byte("top-secret-master-key-material")

	if err := fsPort.WithRoot(rootDir, func(root ports.RootHandle) error {
		if err := root.MkdirAll(subDirDest, 0o700); err != nil {
			return err
		}
		if err := root.CreateExclusive(keyDest, 0o600, func(w io.Writer) error {
			_, err := w.Write(payload)
			return err
		}); err != nil {
			return err
		}
		return root.CreateExclusive(emptyDest, 0o600, func(io.Writer) error { return nil })
	}); err != nil {
		t.Fatalf("准备私密测试文件失败: %v", err)
	}

	lim, err := ports.NewReadLimits(1024)
	if err != nil {
		t.Fatalf("NewReadLimits: %v", err)
	}
	smallLim, err := ports.NewReadLimits(8)
	if err != nil {
		t.Fatalf("NewReadLimits(small): %v", err)
	}

	verifyPrivateFileSuccessAndGuards(t, fsPort, rootDir, keyDest, emptyDest, subDirDest, missingDest, payload, lim, smallLim)
	verifyPrivateFileUnsupportedRoot(t, fsPort, rootDir, keyDest, lim)
}

func verifyPrivateFileSuccessAndGuards(
	t *testing.T,
	fsPort ports.ScopedRootFS,
	rootDir pathalg.LocalDir,
	keyDest, emptyDest, subDirDest, missingDest pathalg.LocalRootedDest,
	payload []byte,
	lim, smallLim ports.ReadLimits,
) {
	t.Helper()
	// 校验 ReadVerifiedPrivateFile 成功路径与 SecretBox 内容恒等（0 box.Use）。
	if err := osfs.ReadVerifiedPrivateFile(fsPort, rootDir, keyDest, lim, func(got *secret.SecretBox) error {
		if !got.IsValid() || got.Len() != len(payload) {
			t.Fatalf("借出 SecretBox 状态异常: valid=%v len=%d", got.IsValid(), got.Len())
		}
		return secret.WithBytes(append([]byte(nil), payload...), func(want *secret.SecretBox) error {
			if !got.Equal(want) {
				t.Fatal("ReadVerifiedPrivateFile 读取内容与预期不匹配")
			}
			return nil
		})
	}); err != nil {
		t.Fatalf("ReadVerifiedPrivateFile(0600) 失败: %v", err)
	}

	// 空私密文件应合法借出长度为 0 的有效 SecretBox。
	if err := osfs.ReadVerifiedPrivateFile(fsPort, rootDir, emptyDest, lim, func(got *secret.SecretBox) error {
		if !got.IsValid() || got.Len() != 0 {
			t.Fatalf("空私密文件借出 SecretBox 异常: valid=%v len=%d", got.IsValid(), got.Len())
		}
		return nil
	}); err != nil {
		t.Fatalf("ReadVerifiedPrivateFile(empty) 失败: %v", err)
	}
	verifyPrivateFileErrorGuards(t, fsPort, rootDir, keyDest, subDirDest, missingDest, lim, smallLim)
}

func verifyPrivateFileErrorGuards(
	t *testing.T,
	fsPort ports.ScopedRootFS,
	rootDir pathalg.LocalDir,
	keyDest, subDirDest, missingDest pathalg.LocalRootedDest,
	lim, smallLim ports.ReadLimits,
) {
	t.Helper()
	var zeroDest pathalg.LocalRootedDest
	var zeroLim ports.ReadLimits
	noop := func(*secret.SecretBox) error { return nil }
	cases := []struct {
		name string
		err  error
		want error
	}{
		{"nil_fs", osfs.ReadVerifiedPrivateFile(nil, rootDir, keyDest, lim, noop), ports.ErrInvalidArgument},
		{"nil_cb", osfs.ReadVerifiedPrivateFile(fsPort, rootDir, keyDest, lim, nil), ports.ErrNilCallback},
		{"nil_root", osfs.ReadVerifiedPrivateFileInRoot(nil, keyDest, lim, noop), ports.ErrInvalidArgument},
		{"zero_dest", osfs.ReadVerifiedPrivateFile(fsPort, rootDir, zeroDest, lim, noop), ports.ErrInvalidArgument},
		{"zero_limits", osfs.ReadVerifiedPrivateFile(fsPort, rootDir, keyDest, zeroLim, noop), ports.ErrInvalidReadLimits},
		{"missing", osfs.ReadVerifiedPrivateFile(fsPort, rootDir, missingDest, lim, noop), ports.ErrNotFound},
		{"dir", osfs.ReadVerifiedPrivateFile(fsPort, rootDir, subDirDest, lim, noop), ports.ErrNotRegularFile},
		{"oversize", osfs.ReadVerifiedPrivateFile(fsPort, rootDir, keyDest, smallLim, noop), ports.ErrLimitExceeded},
	}
	for _, tc := range cases {
		if !errors.Is(tc.err, tc.want) {
			t.Fatalf("guard %s = %v, want %v", tc.name, tc.err, tc.want)
		}
	}
}

func verifyPrivateFileUnsupportedRoot(t *testing.T, _ ports.ScopedRootFS, rootDir pathalg.LocalDir, keyDest pathalg.LocalRootedDest, lim ports.ReadLimits) {
	t.Helper()
	var bareFS bareScopedRootFS
	if err := osfs.ReadVerifiedPrivateFile(bareFS, rootDir, keyDest, lim, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("未实现 PrivateFileReader 的 RootHandle = %v, want ErrUnsupported", err)
	}
	if err := osfs.ReadVerifiedPrivateFileInRoot(bareRootHandle{}, keyDest, lim, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("ReadVerifiedPrivateFileInRoot(bareRootHandle) = %v, want ErrUnsupported", err)
	}
	// 验证文件落盘路径未被 ReadVerifiedPrivateFile 修改。
	if _, err := os.Stat(filepath.Join(rootDir.String(), "vault", "master.key")); err != nil {
		t.Fatalf("校验测试文件存在失败: %v", err)
	}
}
