package updater

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"testing"
)

func TestExtractSingleBinary_MaxInt64NoOverflow(t *testing.T) {
	want := []byte("#!/bin/sh\necho updater-ok\n")

	tgz := buildTestTarGz(t, []testTarEntry{{name: "xops", typeflag: tar.TypeReg, body: want}})
	for _, limit := range []int64{math.MaxInt64, math.MaxInt64 - 10, int64(len(want))} {
		got, err := ExtractSingleBinary("xops-linux-amd64.tar.gz", tgz, "xops", limit)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("ExtractSingleBinary(tar.gz, limit=%d) = (%q, %v), want (%q, nil)", limit, got, err, want)
		}
	}

	zipBytes := buildTestZip(t, []testZipEntry{{name: "xops.exe", mode: 0o755, body: want}})
	for _, limit := range []int64{math.MaxInt64, int64(len(want))} {
		got, err := ExtractSingleBinary("xops-windows-amd64.zip", zipBytes, "xops.exe", limit)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("ExtractSingleBinary(zip, limit=%d) = (%q, %v), want (%q, nil)", limit, got, err, want)
		}
	}
}

func TestDoBoundedGET_MaxInt64NoOverflow(t *testing.T) {
	want := []byte(`{"tag_name":"v2.0.0"}`)
	client := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(want)),
				Header:     make(http.Header),
			}, nil
		}),
	}
	u := &Upgrader{
		currentVersion: "v1.0.0",
		apiBaseURL:     DefaultAPIBaseURL,
		valid:          true,
	}
	ctx := context.Background()
	urlStr := DefaultAPIBaseURL + "/repos/wentf9/xops-cli/releases/latest"

	got, err := u.doBoundedGET(ctx, client, urlStr, "application/vnd.github+json", "", math.MaxInt64)
	if err != nil {
		t.Fatalf("doBoundedGET(MaxInt64): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("doBoundedGET(MaxInt64) = %q, want %q", got, want)
	}

	gotExact, err := u.doBoundedGET(ctx, client, urlStr, "application/vnd.github+json", "", int64(len(want)))
	if err != nil || !bytes.Equal(gotExact, want) {
		t.Fatalf("doBoundedGET(exact) = (%q, %v), want (%q, nil)", gotExact, err, want)
	}
	if _, err := u.doBoundedGET(ctx, client, urlStr, "application/vnd.github+json", "", int64(len(want)-1)); !errors.Is(err, ErrInvalidRelease) {
		t.Fatalf("doBoundedGET(exact-1): err = %v, want ErrInvalidRelease", err)
	}
}
