//go:build windows

package osfs_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"go.uber.org/goleak"
)

// TestWindowsSocketSlot_RejectsNonOwnerMaskAndFilesystemPolicy 验证 Windows 诚实边界：
// 拒绝任何 SocketPeerFilesystemPerm 或非属主权限位（filePerm&0o077 != 0），严禁静默降级忽略。
func TestWindowsSocketSlot_RejectsNonOwnerMaskAndFilesystemPolicy(t *testing.T) {
	defer goleak.VerifyNone(t)
	dir := shortSocketTempDir(t)
	sockPath, err := osfs.ValidateControlSocketPath(filepath.Join(dir, "win-fsperm.sock"))
	if err != nil {
		t.Fatalf("ValidateControlSocketPath: %v", err)
	}
	cases := []osfs.SocketSlotOptions{
		{FilePerm: 0o660, PeerPolicy: osfs.SocketPeerFilesystemPerm},
		{FilePerm: 0o600, PeerPolicy: osfs.SocketPeerFilesystemPerm},
	}
	for i, opts := range cases {
		called := false
		wErr := osfs.WithSocketSlot(context.Background(), sockPath, opts, func(*osfs.SocketSlot) error {
			called = true
			return nil
		})
		if !errors.Is(wErr, ports.ErrUnsupported) || called {
			t.Fatalf("Windows 用例 #%d (%+v) 须返回 ports.ErrUnsupported 且禁执行回调: err=%v called=%v", i, opts, wErr, called)
		}
	}
}
