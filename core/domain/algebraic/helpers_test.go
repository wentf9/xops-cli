package algebraic

import "testing"

func TestZeroPrimitivesAndOpaqueTypes(t *testing.T) {
	if got := Zero[int](); got != 0 {
		t.Fatalf("Zero[int]() = %d, want 0", got)
	}
	if got := Zero[string](); got != "" {
		t.Fatalf("Zero[string]() = %q, want empty", got)
	}
	if got := Zero[bool](); got {
		t.Fatal("Zero[bool]() = true, want false")
	}
	if got := Zero[*int](); got != nil {
		t.Fatalf("Zero[*int]() = %v, want nil", got)
	}
	if got := Zero[[]byte](); got != nil {
		t.Fatalf("Zero[[]byte]() = %v, want nil", got)
	}
	if got := Zero[Option[int]](); !got.IsNone() {
		t.Fatalf("Zero[Option[int]]() = %+v, want None", got)
	}
	if got := Zero[Duration](); !got.IsZero() {
		t.Fatalf("Zero[Duration]() = %+v, want zero Duration", got)
	}
}

func TestOrZeroReturnsValueOrZero(t *testing.T) {
	if got := OrZero(true, 42); got != 42 {
		t.Fatalf("OrZero(true, 42) = %d, want 42", got)
	}
	if got := OrZero(false, 42); got != 0 {
		t.Fatalf("OrZero(false, 42) = %d, want 0", got)
	}
	if got := OrZero(true, "ok"); got != "ok" {
		t.Fatalf("OrZero(true, ok) = %q, want %q", got, "ok")
	}
	if got := OrZero(false, "ok"); got != "" {
		t.Fatalf("OrZero(false, ok) = %q, want empty", got)
	}
	opt := Some(7)
	if got := OrZero(true, opt); !EqualOption(got, opt) {
		t.Fatalf("OrZero(true, Some(7)) = %+v, want Some(7)", got)
	}
	if got := OrZero(false, opt); !got.IsNone() {
		t.Fatalf("OrZero(false, Some(7)) = %+v, want None", got)
	}
}
