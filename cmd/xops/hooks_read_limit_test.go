package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestReadOperatorFileHook_MaxInt64NoOverflow(t *testing.T) {
	dir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	dest, err := pathalg.ParseLocalRootedDest("sample.txt")
	if err != nil {
		t.Fatalf("ParseLocalRootedDest: %v", err)
	}
	want := []byte("operator-file-payload")
	if err := osfs.NewScopedRootFS().WithRoot(dir, func(root ports.RootHandle) error {
		return root.CreateExclusive(dest, 0o600, func(w io.Writer) error {
			_, wErr := w.Write(want)
			return wErr
		})
	}); err != nil {
		t.Fatalf("CreateExclusive: %v", err)
	}
	srcPath, err := pathalg.ParseLocalSourcePath(dir.String() + "/sample.txt")
	if err != nil {
		t.Fatalf("ParseLocalSourcePath: %v", err)
	}

	ctx := context.Background()
	got, err := readOperatorFileHook(ctx, srcPath, pathalg.SymlinkReject, math.MaxInt64)
	if err != nil {
		t.Fatalf("readOperatorFileHook(MaxInt64): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("readOperatorFileHook(MaxInt64) = %q, want %q", got, want)
	}

	gotExact, err := readOperatorFileHook(ctx, srcPath, pathalg.SymlinkReject, int64(len(want)))
	if err != nil || !bytes.Equal(gotExact, want) {
		t.Fatalf("readOperatorFileHook(exact) = (%q, %v), want (%q, nil)", gotExact, err, want)
	}
	if _, err := readOperatorFileHook(ctx, srcPath, pathalg.SymlinkReject, int64(len(want)-1)); !errors.Is(err, engine.ErrLimitExceeded) {
		t.Fatalf("readOperatorFileHook(exact-1): err = %v, want ErrLimitExceeded", err)
	}
	gotDefault, err := readOperatorFileHook(ctx, srcPath, pathalg.SymlinkReject, 0)
	if err != nil || !bytes.Equal(gotDefault, want) {
		t.Fatalf("readOperatorFileHook(default) = (%q, %v), want (%q, nil)", gotDefault, err, want)
	}
}
