//go:build !unix

package unixipc_test

import (
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/osfs/internal/unixipc"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestSCMOtherUnsupported(t *testing.T) {
	if unixipc.Supported() {
		t.Fatal("非 Unix 平台 Supported() 必须为 false")
	}
	if err := unixipc.SendFD(nil, 0); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("SendFD = %v, 期望 ErrUnsupported", err)
	}
	if fd, err := unixipc.RecvFD(nil); !errors.Is(err, ports.ErrUnsupported) || fd != -1 {
		t.Fatalf("RecvFD = (%d, %v), 期望 (-1, ErrUnsupported)", fd, err)
	}
	unixipc.CloseFD(-1)
	unixipc.CloseFD(0)
	if sz, err := unixipc.TerminalSize(0); !errors.Is(err, ports.ErrUnsupported) || sz.IsValid() {
		t.Fatalf("TerminalSize = (%v, %v), 期望 ErrUnsupported", sz, err)
	}
}
