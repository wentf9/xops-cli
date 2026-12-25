package keysigner_test

import (
	"bytes"
	"context"
	"errors"
	"math"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/keysigner"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubKeyOperatorReadFS struct {
	data []byte
}

func (s stubKeyOperatorReadFS) WithOperatorRead(
	_ context.Context,
	_ pathalg.LocalSourcePath,
	_ pathalg.SymlinkPolicy,
	fn func(r ports.BoundedReadHandle, size int64) error,
) error {
	return fn(bytes.NewReader(s.data), int64(len(s.data)))
}

func TestReadBoundedFile_MaxInt64NoOverflow(t *testing.T) {
	want := []byte("ssh-private-key-material")
	srcPath, err := pathalg.ParseLocalSourcePath("/tmp/id_ed25519")
	if err != nil {
		t.Fatalf("ParseLocalSourcePath: %v", err)
	}
	fs := stubKeyOperatorReadFS{data: want}
	ctx := context.Background()

	got, err := keysigner.ReadBoundedFile(ctx, fs, srcPath, math.MaxInt64)
	if err != nil {
		t.Fatalf("ReadBoundedFile(MaxInt64): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("ReadBoundedFile(MaxInt64) = %q, want %q", got, want)
	}

	gotExact, err := keysigner.ReadBoundedFile(ctx, fs, srcPath, int64(len(want)))
	if err != nil || !bytes.Equal(gotExact, want) {
		t.Fatalf("ReadBoundedFile(exact) = (%q, %v), want (%q, nil)", gotExact, err, want)
	}
	if _, err := keysigner.ReadBoundedFile(ctx, fs, srcPath, int64(len(want)-1)); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("ReadBoundedFile(exact-1): err = %v, want ErrLimitExceeded", err)
	}
	if _, err := keysigner.ReadBoundedFile(ctx, fs, srcPath, -1); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("ReadBoundedFile(-1): err = %v, want ErrLimitExceeded", err)
	}
}
