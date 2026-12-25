package tablecodec

import (
	"archive/zip"
	"bytes"
	"errors"
	"math"
	"testing"
)

func buildTestZipSingle(t *testing.T, name, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(name)
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	if _, err := w.Write([]byte(body)); err != nil {
		t.Fatalf("zip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestXLSXReadEntryBounded_MaxInt64NoOverflow(t *testing.T) {
	const entry = "xl/workbook.xml"
	const payload = "<workbook/>"
	raw := buildTestZipSingle(t, entry, payload)

	xr, err := openXLSXReader(raw)
	if err != nil {
		t.Fatalf("openXLSXReader: %v", err)
	}
	got, err := xr.readEntryBounded(entry, math.MaxInt64, math.MaxInt64)
	if err != nil {
		t.Fatalf("readEntryBounded(MaxInt64): %v", err)
	}
	if string(got) != payload {
		t.Fatalf("readEntryBounded(MaxInt64) = %q, want %q", got, payload)
	}

	xrExact, err := openXLSXReader(raw)
	if err != nil {
		t.Fatalf("openXLSXReader: %v", err)
	}
	gotExact, err := xrExact.readEntryBounded(entry, int64(len(payload)), int64(len(payload)))
	if err != nil || string(gotExact) != payload {
		t.Fatalf("readEntryBounded(exact) = (%q, %v), want (%q, nil)", gotExact, err, payload)
	}

	xrSmall, err := openXLSXReader(raw)
	if err != nil {
		t.Fatalf("openXLSXReader: %v", err)
	}
	if _, err := xrSmall.readEntryBounded(entry, int64(len(payload)-1), math.MaxInt64); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("readEntryBounded(entry-1): err = %v, want ErrLimitExceeded", err)
	}

	xrRem, err := openXLSXReader(raw)
	if err != nil {
		t.Fatalf("openXLSXReader: %v", err)
	}
	xrRem.totalRead = math.MaxInt64 - int64(len(payload)-1)
	if _, err := xrRem.readEntryBounded(entry, math.MaxInt64, math.MaxInt64); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("readEntryBounded(remaining-1 at MaxInt64): err = %v, want ErrLimitExceeded", err)
	}
}
