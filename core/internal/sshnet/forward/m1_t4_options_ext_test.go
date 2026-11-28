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

func TestForwarder_GatewayPortsModes(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	tr := newMemTunnelTransport()

	// 1. GatewayPorts=no：拒绝 0.0.0.0 / * / 省略主机 ":0"，仅放行回环。
	fwdNo := forward.NewForwarder(forward.Config{GatewayPorts: option.GatewayPortsNo})
	for _, addr := range []string{"0.0.0.0:0", "*:0", ":0"} {
		spec, _ := ports.NewForwardSpec(ports.ForwardLocal, addr, "10.0.0.1:80")
		if _, err := fwdNo.StartForward(ctx, tr, spec); !errors.Is(err, ports.ErrPermissionDenied) {
			t.Fatalf("GatewayPorts=no 对 %q 须返回 ErrPermissionDenied，实际 %v", addr, err)
		}
	}

	// 2. GatewayPorts=yes：放行 0.0.0.0 / * / ":0"。
	fwdYes := forward.NewForwarder(forward.Config{GatewayPorts: option.GatewayPortsYes})
	for _, addr := range []string{"0.0.0.0:0", "*:0", ":0"} {
		spec, _ := ports.NewForwardSpec(ports.ForwardLocal, addr, "10.0.0.1:80")
		h, err := fwdYes.StartForward(ctx, tr, spec)
		if err != nil {
			t.Fatalf("GatewayPorts=yes 绑定 %q 失败: %v", addr, err)
		}
		_ = h.Close()
	}

	// 3. GatewayPorts=clientspecified：
	//    - 省略主机 ":0" 默认安全绑定回环 127.0.0.1；
	//    - 显式 "*:0" 或 "0.0.0.0:0" 按客户端意图绑定通配地址；
	//    - 同时验证动态 SOCKS5（-D）与单次 StartForwardWithOptions 覆盖均生效。
	fwdCS := forward.NewForwarder(forward.Config{GatewayPorts: option.GatewayPortsClientSpecified})
	specOmitted, _ := ports.NewForwardSpec(ports.ForwardLocal, ":0", "10.0.0.1:80")
	hLoop, err := fwdCS.StartForward(ctx, tr, specOmitted)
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
	hWild, err := fwdNo.StartForwardWithOptions(ctx, tr, specWild, forward.StartOptions{
		GatewayPorts: option.GatewayPortsClientSpecified,
	})
	if err != nil {
		t.Fatalf("StartForwardWithOptions(clientspecified, *:0) 失败: %v", err)
	}
	_ = hWild.Close()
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

	// 制造一个已陈旧（无活跃监听者）的 AF_UNIX 套接字文件。
	var lc net.ListenConfig
	staleLn, err := lc.Listen(ctx, "unix", sockPath)
	if err != nil {
		t.Fatalf("创建过期套接字夹具失败: %v", err)
	}
	if uln, ok := staleLn.(*net.UnixListener); ok {
		uln.SetUnlinkOnClose(false)
	}
	_ = staleLn.Close()

	// 1. StreamLocalBindUnlink=false 拒绝接管过期套接字。
	fwdDefault := forward.NewForwarder(forward.Config{})
	if _, err := fwdDefault.StartForward(ctx, tr, spec); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("StreamLocalBindUnlink=false 须返回 ErrAlreadyExists，实际 %v", err)
	}

	// 2. StreamLocalBindUnlink=true + StreamLocalBindMask=0117（Unix 权限 0o777 &^ 0o117 = 0o660）。
	mask0117, err := option.NewStreamLocalBindMask(0o117)
	if err != nil {
		t.Fatalf("NewStreamLocalBindMask(0117): %v", err)
	}
	h, err := fwdDefault.StartForwardWithOptions(ctx, tr, spec, forward.StartOptions{
		StreamLocalBindUnlink: algebraic.Some(true),
		StreamLocalBindMask:   algebraic.Some(mask0117),
	})
	if err != nil {
		t.Fatalf("StreamLocalBindUnlink=true + Mask=0117 接管失败: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, sErr := os.Lstat(sockPath)
		if sErr != nil {
			_ = h.Close()
			t.Fatalf("Lstat(%s): %v", sockPath, sErr)
		}
		if got := fi.Mode().Perm(); got != 0o660 {
			_ = h.Close()
			t.Fatalf("StreamLocalBindMask=0117 套接字权限 = %04o，期望 0660", got)
		}
	}
	_ = h.Close()

	// 3. 显式 mask=0777（权限位 0o000）与非法零值 mask 均须 fail-closed 返回 ErrInvalidArgument。
	mask0777, _ := option.NewStreamLocalBindMask(0o777)
	if _, err := fwdDefault.StartForwardWithOptions(ctx, tr, spec, forward.StartOptions{
		StreamLocalBindMask: algebraic.Some(mask0777),
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("StreamLocalBindMask=0777 须 fail-closed 返回 ErrInvalidArgument，实际 %v", err)
	}
	var zeroMask option.StreamLocalBindMask
	if _, err := fwdDefault.StartForwardWithOptions(ctx, tr, spec, forward.StartOptions{
		StreamLocalBindMask: algebraic.Some(zeroMask),
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("非法零值 StreamLocalBindMask 须返回 ErrInvalidArgument，实际 %v", err)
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
