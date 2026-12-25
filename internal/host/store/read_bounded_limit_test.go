package store

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
)

func TestReadBoundedStream_MaxInt64NoOverflow(t *testing.T) {
	want := []byte("store-stream-payload")

	got, err := readBoundedStream(bytes.NewReader(want), math.MaxInt64)
	if err != nil {
		t.Fatalf("readBoundedStream(MaxInt64): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("readBoundedStream(MaxInt64) = %q, want %q", got, want)
	}

	gotExact, err := readBoundedStream(bytes.NewReader(want), int64(len(want)))
	if err != nil || !bytes.Equal(gotExact, want) {
		t.Fatalf("readBoundedStream(exact) = (%q, %v), want (%q, nil)", gotExact, err, want)
	}
	if _, err := readBoundedStream(bytes.NewReader(want), int64(len(want)-1)); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("readBoundedStream(exact-1): err = %v, want ErrLimitExceeded", err)
	}
	gotEmpty, err := readBoundedStream(bytes.NewReader(nil), 0)
	if err != nil || len(gotEmpty) != 0 {
		t.Fatalf("readBoundedStream(empty, 0) = (%q, %v), want (empty, nil)", gotEmpty, err)
	}
	if _, err := readBoundedStream(bytes.NewReader([]byte("x")), 0); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("readBoundedStream(non-empty, 0): err = %v, want ErrLimitExceeded", err)
	}
	if _, err := readBoundedStream(bytes.NewReader(nil), -1); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("readBoundedStream(empty, -1): err = %v, want ErrLimitExceeded", err)
	}
}
