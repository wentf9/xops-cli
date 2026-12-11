//go:build !unix

package osfs_test

import (
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestUnixFDNonUnixUnsupported(t *testing.T) {
	if err := osfs.SendUnixFD(nil, nil); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("SendUnixFD = %v, 期望 ErrUnsupported", err)
	}
	if f, err := osfs.RecvUnixFD(nil); !errors.Is(err, ports.ErrUnsupported) || f != nil {
		t.Fatalf("RecvUnixFD = (%v, %v), 期望 ErrUnsupported", f, err)
	}
	if sz, err := osfs.TerminalSizeOfFD(nil); !errors.Is(err, ports.ErrUnsupported) || sz.IsValid() {
		t.Fatalf("TerminalSizeOfFD = (%v, %v), 期望 ErrUnsupported", sz, err)
	}
}
