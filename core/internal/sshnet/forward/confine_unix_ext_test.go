//go:build unix

package forward_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/forward"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

func shortFwdConfineDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "xfc-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// TestForwarder_ConfineUnixRoot_SymlinkEscapeAndCeiling 验证 S3-Q4b Forwarder 将 ForwardBindOptions.ConfineUnixRoot
// 与 Config.ConfineUnixRoot 上限透传至 osfs.SocketSlotOptions.ConfineRoot 并阻断软链逃逸与上限绕过。
func TestForwarder_ConfineUnixRoot_SymlinkEscapeAndCeiling(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	base := shortFwdConfineDir(t)
	rootPath := filepath.Join(base, "r")
	outsidePath := filepath.Join(base, "o")
	if err := os.MkdirAll(rootPath, 0o700); err != nil {
		t.Fatalf("MkdirAll(root): %v", err)
	}
	if err := os.MkdirAll(outsidePath, 0o700); err != nil {
		t.Fatalf("MkdirAll(outside): %v", err)
	}
	if err := os.Symlink(outsidePath, filepath.Join(rootPath, "esc")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	rootDir, err := pathalg.ParseLocalDir(rootPath)
	if err != nil {
		t.Fatalf("ParseLocalDir(root): %v", err)
	}
	outsideDir, err := pathalg.ParseLocalDir(outsidePath)
	if err != nil {
		t.Fatalf("ParseLocalDir(outside): %v", err)
	}

	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	tr, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = tr.Close() }()

	// 1. 经 ForwardBindOptions.ConfineUnixRoot 约束：合法受限 -D Unix 成功，软链逃逸 -L/-D Unix 被内核级阻断。
	fwd := forward.NewForwarder(forward.Config{})
	confineOpts, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		ConfineUnixRoot: algebraic.Some(rootDir),
	})
	if err != nil {
		t.Fatalf("NewForwardBindOptions: %v", err)
	}
	okSpec, err := ports.NewTypedForwardSpec(ports.ForwardDynamic, ports.ForwardEndpointUnix, filepath.Join(rootPath, "sub", "socks.sock"), ports.ForwardEndpointInvalid, "")
	if err != nil {
		t.Fatalf("NewTypedForwardSpec(ok): %v", err)
	}
	h, err := fwd.StartForward(ctx, tr, okSpec, confineOpts)
	if err != nil {
		t.Fatalf("合法受限 -D Unix 转发应成功: %v", err)
	}
	_ = h.Close()

	escSpec, err := ports.NewTypedForwardSpec(ports.ForwardLocal, ports.ForwardEndpointUnix, filepath.Join(rootPath, "esc", "nested", "a.sock"), ports.ForwardEndpointTCP, "10.0.0.5:80")
	if err != nil {
		t.Fatalf("NewTypedForwardSpec(esc): %v", err)
	}
	if _, err := fwd.StartForward(ctx, tr, escSpec, confineOpts); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("受限 -L Unix 软链逃逸期望 ErrSymlinkRejected，实际 %v", err)
	}

	// 2. Config.ConfineUnixRoot 作为不可削弱上限：DefaultForwardBindOptions 仍受限，尝试指定外部 ConfineUnixRoot 返回 ErrPermissionDenied。
	ceilFwd := forward.NewForwarder(forward.Config{ConfineUnixRoot: algebraic.Some(rootDir)})
	outsideSpec, err := ports.NewTypedForwardSpec(ports.ForwardDynamic, ports.ForwardEndpointUnix, filepath.Join(outsidePath, "bypass.sock"), ports.ForwardEndpointInvalid, "")
	if err != nil {
		t.Fatalf("NewTypedForwardSpec(outside): %v", err)
	}
	if _, err := ceilFwd.StartForward(ctx, tr, outsideSpec, ports.DefaultForwardBindOptions()); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("Forwarder.Config.ConfineUnixRoot 上限下越界绑定期望 ErrPermissionDenied，实际 %v", err)
	}
	widerOpts, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{ConfineUnixRoot: algebraic.Some(outsideDir)})
	if err != nil {
		t.Fatalf("NewForwardBindOptions(wider): %v", err)
	}
	if _, err := ceilFwd.StartForward(ctx, tr, outsideSpec, widerOpts); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("尝试越过 Config.ConfineUnixRoot 上限期望 ErrPermissionDenied，实际 %v", err)
	}
}
