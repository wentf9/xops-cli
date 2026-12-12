//go:build linux

package x11

import (
	"context"
	"encoding/hex"
	"io"
	"net"
	"path/filepath"
	"testing"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"go.uber.org/goleak"
)

func TestDialLinuxUnixAbstractSocketFallback(t *testing.T) {
	defer goleak.VerifyNone(t)

	var rnd [8]byte
	if _, err := io.ReadFull(sys.NewCryptoEntropy(), rnd[:]); err != nil {
		t.Fatal(err)
	}
	abstractAddr := "\x00xops-x11-test-" + hex.EncodeToString(rnd[:])
	ln, err := net.Listen("unix", abstractAddr)
	if err != nil {
		t.Fatalf("net.Listen(unix, abstract): %v", err)
	}
	defer func() { _ = ln.Close() }()

	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Go(func(context.Context) error {
		c, aErr := ln.Accept()
		if aErr != nil {
			return nil
		}
		defer func() { _ = c.Close() }()
		_, _ = c.Write([]byte("abstract-ok"))
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	missingFSPath := filepath.Join(t.TempDir(), "missing-X99")
	conn, err := dialLinuxUnixWithAbstractFallback(context.Background(), &net.Dialer{Timeout: x11DialTimeout}, missingFSPath, abstractAddr)
	if err != nil {
		_ = ln.Close()
		_ = n.Close()
		t.Fatalf("dialLinuxUnixWithAbstractFallback failed: %v", err)
	}
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	_ = n.Close()
	if err != nil || string(got) != "abstract-ok" {
		t.Fatalf("abstract socket read = (%q, %v), want abstract-ok", string(got), err)
	}
}
