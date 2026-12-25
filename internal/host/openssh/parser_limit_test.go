package openssh

import (
	"bytes"
	"context"
	"errors"
	"math"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubOpenSSHReadFS struct {
	data []byte
}

func (s stubOpenSSHReadFS) WithOperatorRead(
	_ context.Context,
	_ pathalg.LocalSourcePath,
	_ pathalg.SymlinkPolicy,
	fn func(r ports.BoundedReadHandle, size int64) error,
) error {
	return fn(bytes.NewReader(s.data), int64(len(s.data)))
}

func TestReadFileBounded_MaxInt64NoOverflow(t *testing.T) {
	want := []byte("Host web\n  HostName 192.0.2.10\n")
	srcPath, err := pathalg.ParseLocalSourcePath("/tmp/ssh_config")
	if err != nil {
		t.Fatalf("ParseLocalSourcePath: %v", err)
	}
	ctx := context.Background()

	st := &loadState{
		readFS:        stubOpenSSHReadFS{data: want},
		symlinkPolicy: pathalg.SymlinkReject,
		maxFileBytes:  math.MaxInt64,
		maxTotalBytes: math.MaxInt64,
	}
	got, exists, err := st.readFileBounded(ctx, srcPath)
	if err != nil || !exists {
		t.Fatalf("readFileBounded(MaxInt64) = (exists=%v, err=%v)", exists, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("readFileBounded(MaxInt64) = %q, want %q", got, want)
	}

	stExact := &loadState{
		readFS:        stubOpenSSHReadFS{data: want},
		symlinkPolicy: pathalg.SymlinkReject,
		maxFileBytes:  int64(len(want)),
		maxTotalBytes: int64(len(want)),
	}
	gotExact, exists, err := stExact.readFileBounded(ctx, srcPath)
	if err != nil || !exists || !bytes.Equal(gotExact, want) {
		t.Fatalf("readFileBounded(exact) = (%q, %v, %v)", gotExact, exists, err)
	}

	stSmall := &loadState{
		readFS:        stubOpenSSHReadFS{data: want},
		symlinkPolicy: pathalg.SymlinkReject,
		maxFileBytes:  int64(len(want) - 1),
		maxTotalBytes: math.MaxInt64,
	}
	if _, _, err := stSmall.readFileBounded(ctx, srcPath); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("readFileBounded(exact-1): err = %v, want ErrLimitExceeded", err)
	}
}
