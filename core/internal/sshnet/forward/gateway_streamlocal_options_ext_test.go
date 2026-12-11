package forward_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/sshnet/forward"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestForwarder_GatewayPortsModesAndZeroOptionsFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	tr := newMemTunnelTransport()
	fwd := forward.NewForwarder(forward.Config{})

	var zeroOpts ports.ForwardBindOptions
	specLoop, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:0", "10.0.0.1:80")
	if _, err := fwd.StartForward(ctx, tr, specLoop, zeroOpts); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 ForwardBindOptions 须返回 ErrInvalidArgument，实际 %v", err)
	}

	optsNo := ports.DefaultForwardBindOptions()
	for _, addr := range []string{"0.0.0.0:0", "*:0", ":0"} {
		spec, _ := ports.NewForwardSpec(ports.ForwardLocal, addr, "10.0.0.1:80")
		if _, err := fwd.StartForward(ctx, tr, spec, optsNo); !errors.Is(err, ports.ErrPermissionDenied) {
			t.Fatalf("GatewayPorts=no 对 %q 须返回 ErrPermissionDenied，实际 %v", addr, err)
		}
	}

	optsYes, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{GatewayPorts: option.GatewayPortsYes})
	if err != nil {
		t.Fatalf("NewForwardBindOptions(yes): %v", err)
	}
	for _, addr := range []string{"0.0.0.0:0", "*:0", ":0"} {
		spec, _ := ports.NewForwardSpec(ports.ForwardLocal, addr, "10.0.0.1:80")
		h, sErr := fwd.StartForward(ctx, tr, spec, optsYes)
		if sErr != nil {
			t.Fatalf("GatewayPorts=yes 绑定 %q 失败: %v", addr, sErr)
		}
		_ = h.Close()
	}

	optsCS, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{GatewayPorts: option.GatewayPortsClientSpecified})
	if err != nil {
		t.Fatalf("NewForwardBindOptions(clientspecified): %v", err)
	}
	specOmitted, _ := ports.NewForwardSpec(ports.ForwardLocal, ":0", "10.0.0.1:80")
	hLoop, err := fwd.StartForward(ctx, tr, specOmitted, optsCS)
	if err != nil {
		t.Fatalf("clientspecified 省略主机 :0 绑定失败: %v", err)
	}
	host, _, err := net.SplitHostPort(hLoop.BoundAddr())
	if err != nil {
		_ = hLoop.Close()
		t.Fatalf("SplitHostPort(%q): %v", hLoop.BoundAddr(), err)
	}
	if ip, pErr := netip.ParseAddr(host); pErr != nil || !ip.IsLoopback() {
		_ = hLoop.Close()
		t.Fatalf("clientspecified 省略主机须绑定回环地址，实际 %q", hLoop.BoundAddr())
	}
	_ = hLoop.Close()

	specWild, _ := ports.NewForwardSpec(ports.ForwardDynamic, "*:0", "")
	hWild, err := fwd.StartForward(ctx, tr, specWild, optsCS)
	if err != nil {
		t.Fatalf("StartForward(clientspecified, *:0) 失败: %v", err)
	}
	_ = hWild.Close()
}

func TestForwarder_AllowGatewayPortsFallbackAndExplicitNoOverride(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	tr := newMemTunnelTransport()
	fwdAllow := forward.NewForwarder(forward.Config{AllowGatewayPorts: true})
	defOpts := ports.DefaultForwardBindOptions()

	for _, addr := range []string{"0.0.0.0:0", "*:0", ":0"} {
		spec, err := ports.NewForwardSpec(ports.ForwardLocal, addr, "10.0.0.1:80")
		if err != nil {
			t.Fatalf("NewForwardSpec(%q): %v", addr, err)
		}
		h, sErr := fwdAllow.StartForward(ctx, tr, spec, defOpts)
		if sErr != nil {
			t.Fatalf("AllowGatewayPorts=true + DefaultForwardBindOptions 绑定 %q 应回退放行，实际=%v", addr, sErr)
		}
		_ = h.Close()
	}

	explicitNo, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{GatewayPorts: option.GatewayPortsNo})
	if err != nil {
		t.Fatalf("NewForwardBindOptions(no): %v", err)
	}
	for _, addr := range []string{"0.0.0.0:0", "*:0", ":0"} {
		spec, _ := ports.NewForwardSpec(ports.ForwardLocal, addr, "10.0.0.1:80")
		if _, sErr := fwdAllow.StartForward(ctx, tr, spec, explicitNo); !errors.Is(sErr, ports.ErrPermissionDenied) {
			t.Fatalf("显式 GatewayPortsNo 覆写 AllowGatewayPorts=true 对 %q 须返回 ErrPermissionDenied，实际=%v", addr, sErr)
		}
	}
}

func TestForwarder_StreamLocalBindUnlinkAndMask(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	tr := newMemTunnelTransport()
	sockDir := shortForwardTempDir(t)
	sockPath := filepath.Join(sockDir, "streamlocal-opts.sock")
	spec, err := ports.NewTypedForwardSpec(ports.ForwardLocal, ports.ForwardEndpointUnix, sockPath, ports.ForwardEndpointUnix, "/run/remote.sock")
	if err != nil {
		t.Fatalf("NewTypedForwardSpec: %v", err)
	}

	var lc net.ListenConfig
	staleLn, err := lc.Listen(ctx, "unix", sockPath)
	if err != nil {
		t.Fatalf("创建过期套接字夹具失败: %v", err)
	}
	if uln, ok := staleLn.(*net.UnixListener); ok {
		uln.SetUnlinkOnClose(false)
	}
	_ = staleLn.Close()

	fwdDefault := forward.NewForwarder(forward.Config{})
	if _, err := fwdDefault.StartForward(ctx, tr, spec, ports.DefaultForwardBindOptions()); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("StreamLocalBindUnlink=false 须返回 ErrAlreadyExists，实际 %v", err)
	}

	optsUnlinkDefaultMask, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		StreamLocalBindUnlink: algebraic.Some(true),
	})
	if err != nil {
		t.Fatalf("NewForwardBindOptions(unlink): %v", err)
	}
	hOwner, err := fwdDefault.StartForward(ctx, tr, spec, optsUnlinkDefaultMask)
	if err != nil {
		t.Fatalf("默认 0177 掩码接管失败: %v", err)
	}
	if runtime.GOOS != "windows" {
		assertSocketPerm(t, sockPath, 0o600)
	}
	if err := roundTripUnixForward(ctx, hOwner.BoundAddr(), "owner-only-ok"); err != nil {
		_ = hOwner.Close()
		t.Fatalf("默认 0600 OwnerOnly 往返失败: %v", err)
	}
	_ = hOwner.Close()

	verifyStreamLocalMask0117(t, ctx, fwdDefault, tr, spec, sockPath)

	verifyStreamLocalBadMaskRejected(t, ctx, tr, spec)
}

func verifyStreamLocalMask0117(t *testing.T, ctx context.Context, fwd *forward.Forwarder, tr ports.TunnelTransport, spec ports.ForwardSpec, sockPath string) {
	t.Helper()
	mask0117, err := option.NewStreamLocalBindMask(0o117)
	if err != nil {
		t.Fatalf("NewStreamLocalBindMask(0117): %v", err)
	}
	opts0117, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		StreamLocalBindUnlink: algebraic.Some(true),
		StreamLocalBindMask:   algebraic.Some(mask0117),
	})
	if err != nil {
		t.Fatalf("NewForwardBindOptions(0117): %v", err)
	}
	hPerm, err := fwd.StartForward(ctx, tr, spec, opts0117)
	if runtime.GOOS == "windows" {
		if !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("Windows 非属主掩码 0117 须返回 ErrUnsupported，实际 %v", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("Unix StreamLocalBindMask=0117 绑定失败: %v", err)
	}
	defer func() { _ = hPerm.Close() }()
	assertSocketPerm(t, sockPath, 0o660)
	if err := roundTripUnixForward(ctx, hPerm.BoundAddr(), "fs-perm-ok"); err != nil {
		t.Fatalf("0660 FilesystemPerm 往返失败: %v", err)
	}
}

func verifyStreamLocalBadMaskRejected(t *testing.T, ctx context.Context, tr ports.TunnelTransport, spec ports.ForwardSpec) {
	t.Helper()
	mask0777, _ := option.NewStreamLocalBindMask(0o777)
	if _, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		StreamLocalBindMask: algebraic.Some(mask0777),
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("NewForwardBindOptions(0777) 须返回 ErrInvalidArgument，实际 %v", err)
	}
	fwdBadMask := forward.NewForwarder(forward.Config{StreamLocalBindMask: algebraic.Some(mask0777)})
	if _, err := fwdBadMask.StartForward(ctx, tr, spec, ports.DefaultForwardBindOptions()); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("Config.StreamLocalBindMask=0777 须 fail-closed 返回 ErrInvalidArgument，实际 %v", err)
	}
}

type recordingListenTransport struct {
	*memTunnelTransport
	lastListenTCP string
}

func (r *recordingListenTransport) ListenTCP(ctx context.Context, bindAddr string) (net.Listener, error) {
	r.lastListenTCP = bindAddr
	return r.memTunnelTransport.ListenTCP(ctx, bindAddr)
}

func TestForwarder_RemoteTCPWildcardNormalized(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fwd := forward.NewForwarder(forward.Config{})
	defOpts := ports.DefaultForwardBindOptions()
	for _, tc := range []struct {
		bindAddr string
		wantAddr string
	}{
		{"*:9090", ":9090"},
		{":9090", ":9090"},
		{"0.0.0.0:9090", "0.0.0.0:9090"},
		{"127.0.0.1:9090", "127.0.0.1:9090"},
	} {
		tr := &recordingListenTransport{memTunnelTransport: newMemTunnelTransport()}
		spec, err := ports.NewForwardSpec(ports.ForwardRemote, tc.bindAddr, "127.0.0.1:3000")
		if err != nil {
			t.Fatalf("NewForwardSpec(%q): %v", tc.bindAddr, err)
		}
		h, err := fwd.StartForward(ctx, tr, spec, defOpts)
		if err != nil {
			t.Fatalf("StartForward(-R %q): %v", tc.bindAddr, err)
		}
		_ = h.Close()
		if tr.lastListenTCP != tc.wantAddr {
			t.Fatalf("-R %q 传入 ListenTCP 地址 = %q，期望 %q", tc.bindAddr, tr.lastListenTCP, tc.wantAddr)
		}
	}
}

func assertSocketPerm(t *testing.T, sockPath string, want os.FileMode) {
	t.Helper()
	fi, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("Lstat(%s): %v", sockPath, err)
	}
	if got := fi.Mode().Perm(); got != want {
		t.Fatalf("套接字 %s 权限 = %04o，期望 %04o", sockPath, got, want)
	}
}

func shortForwardTempDir(t *testing.T) string {
	t.Helper()
	parent := ""
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat("/tmp"); err == nil && fi.IsDir() {
			parent = "/tmp"
		}
	}
	dir, err := os.MkdirTemp(parent, "xfwd-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}
