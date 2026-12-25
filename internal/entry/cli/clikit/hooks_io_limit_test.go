package clikit_test

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

func TestReadBounded_MaxInt64NoOverflow(t *testing.T) {
	want := []byte("cli-stdin-payload")

	got, err := clikit.ReadBounded(bytes.NewReader(want), math.MaxInt64)
	if err != nil {
		t.Fatalf("ReadBounded(MaxInt64): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("ReadBounded(MaxInt64) = %q, want %q", got, want)
	}

	gotExact, err := clikit.ReadBounded(bytes.NewReader(want), int64(len(want)))
	if err != nil || !bytes.Equal(gotExact, want) {
		t.Fatalf("ReadBounded(exact) = (%q, %v), want (%q, nil)", gotExact, err, want)
	}
	if _, err := clikit.ReadBounded(bytes.NewReader(want), int64(len(want)-1)); !errors.Is(err, engine.ErrLimitExceeded) {
		t.Fatalf("ReadBounded(exact-1): err = %v, want ErrLimitExceeded", err)
	}
	gotDefault, err := clikit.ReadBounded(bytes.NewReader(want), 0)
	if err != nil || !bytes.Equal(gotDefault, want) {
		t.Fatalf("ReadBounded(default) = (%q, %v), want (%q, nil)", gotDefault, err, want)
	}
}
