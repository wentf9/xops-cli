package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"strings"
	"testing"
)

func TestLookupPlatformTarget(t *testing.T) {
	cases := []struct {
		goos, goarch string
		wantCLI      string
		wantEntry    string
	}{
		{"linux", "amd64", "xops-linux-amd64.tar.gz", "xops"},
		{"linux", "arm64", "xops-linux-aarch64.tar.gz", "xops"},
		{"darwin", "amd64", "xops-darwin-amd64.tar.gz", "xops"},
		{"darwin", "arm64", "xops-darwin-arm64.tar.gz", "xops"},
		{"freebsd", "amd64", "xops-freebsd-amd64.tar.gz", "xops"},
		{"freebsd", "arm64", "xops-freebsd-arm64.tar.gz", "xops"},
		{"windows", "amd64", "xops-windows-amd64.zip", "xops.exe"},
		{"windows", "arm64", "xops-windows-arm64.zip", "xops.exe"},
	}
	for _, tc := range cases {
		got, err := lookupPlatformTarget(tc.goos, tc.goarch)
		if err != nil {
			t.Fatalf("lookupPlatformTarget(%s,%s): %v", tc.goos, tc.goarch, err)
		}
		if got.cliArchive != tc.wantCLI || got.cliEntry != tc.wantEntry {
			t.Fatalf("lookupPlatformTarget(%s,%s) = %+v", tc.goos, tc.goarch, got)
		}
	}
	if _, err := lookupPlatformTarget("plan9", "amd64"); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("expected ErrUnsupportedPlatform, got %v", err)
	}
}

func TestChecksumResolutionAndVerification(t *testing.T) {
	payload := []byte("xops-binary-payload-v2")
	sumBytes := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sumBytes[:])
	otherHex := strings.Repeat("a", 64)

	csData := []byte("# comment\n\n" + sumHex + "  xops-linux-amd64.tar.gz\n" + otherHex + " *./xops-windows-amd64.zip\nbadline\n")
	csMap := ParseChecksumsFile(csData)
	if csMap["xops-linux-amd64.tar.gz"] != sumHex || csMap["xops-windows-amd64.zip"] != otherHex {
		t.Fatalf("ParseChecksumsFile mismatch: %+v", csMap)
	}

	asset := GitHubAsset{Name: "xops-linux-amd64.tar.gz", Digest: "SHA256:" + strings.ToUpper(sumHex)}
	got, err := ResolveExpectedSHA256(asset, csMap)
	if err != nil || got != sumHex {
		t.Fatalf("ResolveExpectedSHA256(both match) = (%q, %v)", got, err)
	}
	if verified, err := VerifySHA256(asset.Name, payload, got); err != nil || verified != sumHex {
		t.Fatalf("VerifySHA256(valid) = (%q, %v)", verified, err)
	}

	if got, err := ResolveExpectedSHA256(asset, nil); err != nil || got != sumHex {
		t.Fatalf("ResolveExpectedSHA256(digest only) = (%q, %v)", got, err)
	}
	if got, err := ResolveExpectedSHA256(GitHubAsset{Name: "xops-linux-amd64.tar.gz"}, csMap); err != nil || got != sumHex {
		t.Fatalf("ResolveExpectedSHA256(file only) = (%q, %v)", got, err)
	}

	mismatchAsset := GitHubAsset{Name: "xops-linux-amd64.tar.gz", Digest: "sha256:" + otherHex}
	if _, err := ResolveExpectedSHA256(mismatchAsset, csMap); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch on digest/file conflict, got %v", err)
	}

	if _, err := ResolveExpectedSHA256(GitHubAsset{Name: "missing.tar.gz"}, csMap); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch when missing, got %v", err)
	}

	if _, err := VerifySHA256(asset.Name, append(payload, '!'), sumHex); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch on tamper, got %v", err)
	}
}

func TestExtractSingleBinary_TarGzAndZipSafety(t *testing.T) {
	want := []byte("#!/bin/sh\necho ok\n")
	tgz := buildTestTarGz(t, []testTarEntry{{name: "xops", typeflag: tar.TypeReg, body: want}})
	got, err := ExtractSingleBinary("xops-linux-amd64.tar.gz", tgz, "xops", 1<<20)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("ExtractSingleBinary(valid tar.gz) = (%q, %v)", string(got), err)
	}

	zipBytes := buildTestZip(t, []testZipEntry{{name: "xops.exe", mode: 0o755, body: want}})
	gotZip, err := ExtractSingleBinary("xops-windows-amd64.zip", zipBytes, "xops.exe", 1<<20)
	if err != nil || !bytes.Equal(gotZip, want) {
		t.Fatalf("ExtractSingleBinary(valid zip) = (%q, %v)", string(gotZip), err)
	}

	badTars := []struct {
		name    string
		entries []testTarEntry
		max     int64
	}{
		{"multi_entry", []testTarEntry{{name: "xops", typeflag: tar.TypeReg, body: want}, {name: "extra", typeflag: tar.TypeReg, body: want}}, 1 << 20},
		{"symlink", []testTarEntry{{name: "xops", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}}, 1 << 20},
		{"traversal", []testTarEntry{{name: "../xops", typeflag: tar.TypeReg, body: want}}, 1 << 20},
		{"wrong_name", []testTarEntry{{name: "other", typeflag: tar.TypeReg, body: want}}, 1 << 20},
		{"too_large", []testTarEntry{{name: "xops", typeflag: tar.TypeReg, body: bytes.Repeat([]byte("A"), 2048)}}, 512},
	}
	for _, tc := range badTars {
		raw := buildTestTarGz(t, tc.entries)
		if _, err := ExtractSingleBinary("xops-linux-amd64.tar.gz", raw, "xops", tc.max); !errors.Is(err, ErrUnsafeArchive) {
			t.Fatalf("tar.gz %s: err=%v, want ErrUnsafeArchive", tc.name, err)
		}
	}

	badZips := []struct {
		name    string
		entries []testZipEntry
		max     int64
	}{
		{"multi_entry", []testZipEntry{{name: "xops.exe", mode: 0o755, body: want}, {name: "evil.dll", mode: 0o644, body: want}}, 1 << 20},
		{"symlink", []testZipEntry{{name: "xops.exe", mode: fs.ModeSymlink | 0o777, body: []byte("target")}}, 1 << 20},
		{"traversal", []testZipEntry{{name: "../xops.exe", mode: 0o755, body: want}}, 1 << 20},
		{"too_large", []testZipEntry{{name: "xops.exe", mode: 0o755, body: bytes.Repeat([]byte("B"), 2048)}}, 512},
	}
	for _, tc := range badZips {
		raw := buildTestZip(t, tc.entries)
		if _, err := ExtractSingleBinary("xops-windows-amd64.zip", raw, "xops.exe", tc.max); !errors.Is(err, ErrUnsafeArchive) {
			t.Fatalf("zip %s: err=%v, want ErrUnsafeArchive", tc.name, err)
		}
	}

	if _, err := ExtractSingleBinary("xops.bin", want, "xops", 1<<20); !errors.Is(err, ErrUnsafeArchive) {
		t.Fatalf("expected ErrUnsafeArchive on unknown ext, got %v", err)
	}
}

func TestExtractSingleBinary_RejectsOversizedPAXHeaderBomb(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{
		Name:       "xops",
		Typeflag:   tar.TypeReg,
		Mode:       0o755,
		Size:       16,
		PAXRecords: map[string]string{"comment": strings.Repeat("P", int(tarFramingSlack)+8192)},
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatalf("tar WriteHeader(PAX): %v", err)
	}
	if _, err := tw.Write(bytes.Repeat([]byte("A"), 16)); err != nil {
		t.Fatalf("tar Write: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}
	if _, err := ExtractSingleBinary("xops-linux-amd64.tar.gz", buf.Bytes(), "xops", 512); !errors.Is(err, ErrUnsafeArchive) {
		t.Fatalf("expected ErrUnsafeArchive for oversized PAX header bomb, got %v", err)
	}
}

type testTarEntry struct {
	name     string
	typeflag byte
	linkname string
	body     []byte
}

func buildTestTarGz(t *testing.T, entries []testTarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: e.typeflag,
			Linkname: e.linkname,
			Mode:     0o755,
			Size:     int64(len(e.body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar WriteHeader: %v", err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("tar Write: %v", err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}
	return buf.Bytes()
}

type testZipEntry struct {
	name string
	mode fs.FileMode
	body []byte
}

func buildTestZip(t *testing.T, entries []testZipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{
			Name:   e.name,
			Method: zip.Deflate,
		}
		hdr.SetMode(e.mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("zip CreateHeader: %v", err)
		}
		if len(e.body) > 0 {
			if _, err := w.Write(e.body); err != nil {
				t.Fatalf("zip Write: %v", err)
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip Close: %v", err)
	}
	return buf.Bytes()
}
