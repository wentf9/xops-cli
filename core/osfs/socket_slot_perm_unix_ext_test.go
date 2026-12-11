//go:build unix

package osfs_test

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/osfs"
	"go.uber.org/goleak"
)

func TestUnixSocketSlot_AppliesControlledFilePermAndPolicies(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	cases := []struct {
		name   string
		opts   osfs.SocketSlotOptions
		want   fs.FileMode
		policy osfs.SocketPeerPolicy
	}{
		{name: "default_zero_0600", opts: osfs.SocketSlotOptions{}, want: 0o600, policy: osfs.SocketPeerOwnerOnly},
		{name: "owner_0700", opts: osfs.SocketSlotOptions{FilePerm: 0o700, PeerPolicy: osfs.SocketPeerOwnerOnly}, want: 0o700, policy: osfs.SocketPeerOwnerOnly},
		{name: "fsperm_0660", opts: osfs.SocketSlotOptions{FilePerm: 0o777 &^ 0o117, PeerPolicy: osfs.SocketPeerFilesystemPerm}, want: 0o660, policy: osfs.SocketPeerFilesystemPerm},
		{name: "fsperm_0640", opts: osfs.SocketSlotOptions{FilePerm: 0o777 &^ 0o137, PeerPolicy: osfs.SocketPeerFilesystemPerm}, want: 0o640, policy: osfs.SocketPeerFilesystemPerm},
		{name: "fsperm_0666", opts: osfs.SocketSlotOptions{FilePerm: 0o777 &^ 0o111, PeerPolicy: osfs.SocketPeerFilesystemPerm}, want: 0o666, policy: osfs.SocketPeerFilesystemPerm},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verifyUnixSocketSlotCase(t, ctx, tc.name, tc.opts, tc.want)
		})
	}
}

func verifyUnixSocketSlotCase(t *testing.T, ctx context.Context, name string, opts osfs.SocketSlotOptions, want fs.FileMode) {
	t.Helper()
	dir := shortSocketTempDir(t)
	sockPath, err := osfs.ValidateControlSocketPath(filepath.Join(dir, name+".sock"))
	if err != nil {
		t.Fatalf("ValidateControlSocketPath(%s): %v", name, err)
	}
	err = osfs.WithSocketSlot(ctx, sockPath, opts, func(slot *osfs.SocketSlot) error {
		return verifyUnixSlotActive(t, ctx, dir, sockPath, slot, want)
	})
	if err != nil {
		t.Fatalf("WithSocketSlot(%s) 失败: %v", name, err)
	}
	assertNoStageDirLeftover(t, dir)
}

func verifyUnixSlotActive(t *testing.T, ctx context.Context, dir string, sockPath osfs.ControlSocketPath, slot *osfs.SocketSlot, want fs.FileMode) error {
	t.Helper()
	fi, err := os.Lstat(sockPath.NativePath())
	if err != nil {
		return err
	}
	if got := fi.Mode().Perm(); got != want {
		t.Fatalf("套接字实际权限 = %04o，期望 %04o", got, want)
	}
	if gotAddr := slot.Listener().Addr().String(); gotAddr != sockPath.NativePath() {
		t.Fatalf("Listener().Addr() = %q，期望目标路径 %q", gotAddr, sockPath.NativePath())
	}
	assertNoStageDirLeftover(t, dir)
	if err := verifySocketListenerAcceptOnce(ctx, sockPath, slot); err != nil {
		return err
	}
	return conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error { return dialAndAssertUnixUID(t, c, sockPath) }); gErr != nil {
			return gErr
		}
		return acceptAndAssertUnixUID(t, slot)
	})
}

func assertNoStageDirLeftover(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".xs") {
			t.Fatalf("父目录 %s 存在未清理暂存项: %s", dir, e.Name())
		}
	}
}

func verifySocketListenerAcceptOnce(ctx context.Context, sockPath osfs.ControlSocketPath, slot *osfs.SocketSlot) error {
	return conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(c context.Context) error {
			var d net.Dialer
			cli, err := d.DialUnix(c, "unix", nil, &net.UnixAddr{Net: "unix", Name: sockPath.NativePath()})
			if err != nil {
				return err
			}
			defer func() { _ = cli.Close() }()
			if _, err := cli.Write([]byte("ping")); err != nil {
				return err
			}
			var reply [4]byte
			_, err = cli.Read(reply[:])
			return err
		}); err != nil {
			return err
		}
		return acceptListenerAndEchoOnce(slot)
	})
}

func TestUnixSocketSlot_LongPathFallbackBoundary(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	longDir, sockPath := prepareLongSocketBoundaryDir(t)

	if err := osfs.WithSocketSlot(ctx, sockPath, osfs.DefaultSocketSlotOptions(), func(*osfs.SocketSlot) error {
		return nil
	}); !errors.Is(err, osfs.ErrControlPathTooLong) {
		t.Fatalf("共享父目录长路径回退应返回 ErrControlPathTooLong，实际 %v", err)
	}

	if err := os.Chmod(longDir, 0o700); err != nil {
		t.Fatalf("Chmod(0700): %v", err)
	}
	if err := osfs.WithSocketSlot(ctx, sockPath, osfs.DefaultSocketSlotOptions(), func(slot *osfs.SocketSlot) error {
		fi, sErr := os.Lstat(sockPath.NativePath())
		if sErr != nil {
			return sErr
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("长路径回退套接字权限 = %04o，期望 0600", fi.Mode().Perm())
		}
		if got := slot.Listener().Addr().String(); got != sockPath.NativePath() {
			t.Fatalf("长路径回退 Listener().Addr() = %q，期望 %q", got, sockPath.NativePath())
		}
		return nil
	}); err != nil {
		t.Fatalf("私有 0700 父目录长路径回退应成功，实际 %v", err)
	}
}

func prepareLongSocketBoundaryDir(t *testing.T) (string, osfs.ControlSocketPath) {
	t.Helper()
	base, err := os.MkdirTemp(shortSocketTempParent(), "xl-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })

	const (
		stageSockSuffixLen = 14
		directSockSuffix   = "/a.s"
	)
	maxBytes := osfs.MaxUnixSocketPathBytes()
	wantDirLen := maxBytes - len(directSockSuffix) - 2
	if wantDirLen+stageSockSuffixLen <= maxBytes || wantDirLen+len(directSockSuffix) > maxBytes {
		t.Fatalf("invalid boundary math: wantDirLen=%d maxBytes=%d", wantDirLen, maxBytes)
	}
	padLen := wantDirLen - len(base) - 1
	if padLen <= 0 {
		t.Skipf("宿主临时路径过长，跳过长路径边界构造: base=%q max=%d", base, maxBytes)
	}
	longDir := filepath.Join(base, strings.Repeat("d", padLen))
	if err := os.Mkdir(longDir, 0o755); err != nil {
		t.Fatalf("Mkdir(longDir): %v", err)
	}
	if err := os.Chmod(longDir, 0o755); err != nil {
		t.Fatalf("Chmod(0755): %v", err)
	}
	sockPath, err := osfs.ValidateControlSocketPath(filepath.Join(longDir, "a.s"))
	if err != nil {
		t.Fatalf("ValidateControlSocketPath(long): %v", err)
	}
	return longDir, sockPath
}
