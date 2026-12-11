package termkit_test

import (
	"math"
	"testing"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
)

func TestFormatIEC_RoundingBoundaryPromotion(t *testing.T) {
	cases := []struct {
		n       uint64
		spaced  string
		compact string
	}{
		{1023, "1023 B", "1023B"},
		{1024, "1.0 KiB", "1.0KiB"},
		{1048524, "1023.9 KiB", "1023.9KiB"},
		{1048525, "1.0 MiB", "1.0MiB"},
		{1048550, "1.0 MiB", "1.0MiB"},
		{1024*1024 - 1, "1.0 MiB", "1.0MiB"},
		{1024*1024*1024 - 1, "1.0 GiB", "1.0GiB"},
		{math.MaxUint64, "16.0 EiB", "16.0EiB"},
	}
	for _, tc := range cases {
		if got := termkit.FormatIECUint64(tc.n); got != tc.spaced {
			t.Fatalf("FormatIECUint64(%d) = %q, want %q", tc.n, got, tc.spaced)
		}
		if got := termkit.FormatIECCompact(tc.n); got != tc.compact {
			t.Fatalf("FormatIECCompact(%d) = %q, want %q", tc.n, got, tc.compact)
		}
		if tc.n <= math.MaxInt64 {
			if got := termkit.FormatIEC(int64(tc.n)); got != tc.spaced {
				t.Fatalf("FormatIEC(%d) = %q, want %q", tc.n, got, tc.spaced)
			}
		}
	}
}
