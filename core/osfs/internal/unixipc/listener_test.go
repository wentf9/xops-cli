package unixipc_test

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"

	"github.com/wentf9/xops-cli/core/osfs/internal/unixipc"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestBorrowedUnixListenerFailClosed(t *testing.T) {
	var zero unixipc.BorrowedUnixListener
	if _, err := zero.Accept(); !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("零值 Accept = %v, 期望 ErrHandleExpired", err)
	}
	if err := zero.Close(); !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("零值 Close = %v, 期望 ErrHandleExpired", err)
	}
	if addr := zero.Addr(); addr == nil || addr.Network() != "unix" {
		t.Fatalf("零值 Addr = %v, 期望 unix 网络", addr)
	}

	var off atomic.Bool
	addr := &net.UnixAddr{Net: "unix", Name: "/tmp/example.sock"}
	ln := unixipc.NewBorrowedUnixListener(nil, &off, addr, nil)
	if _, err := ln.Accept(); !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("失效监听器 Accept = %v, 期望 ErrHandleExpired", err)
	}
	if err := ln.Close(); !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("失效监听器 Close = %v, 期望 ErrHandleExpired", err)
	}
	if got := ln.Addr(); got != addr {
		t.Fatalf("监听器 Addr = %v, 期望 %v", got, addr)
	}
}

func TestRunUnixRawControlAndCloseNilGuards(t *testing.T) {
	sentinel := ports.ErrPermissionDenied
	if _, err := unixipc.RunUnixRawControl[int](nil, func(uintptr) (int, error) { return 1, nil }, sentinel); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("nil conn RunUnixRawControl = %v, 期望 ErrInvalidArgument", err)
	}
	if err := unixipc.CloseUnixListenerSafe(nil); err != nil {
		t.Fatalf("nil listener CloseUnixListenerSafe = %v, 期望 nil", err)
	}
}
