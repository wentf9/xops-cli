package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"math"
	"strings"

	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	checksumsAssetName       = "checksums.txt"
	sha256HexLen             = 64
	tarFramingSlack    int64 = 64 << 10
)

type platformTarget struct {
	goos       string
	goarch     string
	cliArchive string
	cliEntry   string
}

func lookupPlatformTarget(goos, goarch string) (platformTarget, error) {
	key := strings.ToLower(strings.TrimSpace(goos)) + "/" + strings.ToLower(strings.TrimSpace(goarch))
	switch key {
	case "windows/amd64":
		return platformTarget{goos: "windows", goarch: "amd64", cliArchive: "xops-windows-amd64.zip", cliEntry: "xops.exe"}, nil
	case "windows/arm64":
		return platformTarget{goos: "windows", goarch: "arm64", cliArchive: "xops-windows-arm64.zip", cliEntry: "xops.exe"}, nil
	case "linux/amd64":
		return platformTarget{goos: "linux", goarch: "amd64", cliArchive: "xops-linux-amd64.tar.gz", cliEntry: "xops"}, nil
	case "linux/arm64":
		return platformTarget{goos: "linux", goarch: "arm64", cliArchive: "xops-linux-aarch64.tar.gz", cliEntry: "xops"}, nil
	case "darwin/amd64":
		return platformTarget{goos: "darwin", goarch: "amd64", cliArchive: "xops-darwin-amd64.tar.gz", cliEntry: "xops"}, nil
	case "darwin/arm64":
		return platformTarget{goos: "darwin", goarch: "arm64", cliArchive: "xops-darwin-arm64.tar.gz", cliEntry: "xops"}, nil
	case "freebsd/amd64":
		return platformTarget{goos: "freebsd", goarch: "amd64", cliArchive: "xops-freebsd-amd64.tar.gz", cliEntry: "xops"}, nil
	case "freebsd/arm64":
		return platformTarget{goos: "freebsd", goarch: "arm64", cliArchive: "xops-freebsd-arm64.tar.gz", cliEntry: "xops"}, nil
	default:
		return platformTarget{}, i18n.EF(ErrUnsupportedPlatform, i18n.KeyHostUpdaterUnsupportedTarget, i18n.BoundStr("goos", goos), i18n.BoundStr("goarch", goarch))
	}
}

func ParseSHA256Digest(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) != len("sha256:")+sha256HexLen {
		return "", false
	}
	if !strings.EqualFold(trimmed[:7], "sha256:") {
		return "", false
	}
	hexPart := strings.ToLower(trimmed[7:])
	if !isLowerSHA256Hex(hexPart) {
		return "", false
	}
	return hexPart, true
}

func ParseChecksumsFile(data []byte) map[string]string {
	out := make(map[string]string)
	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	for line := range strings.SplitSeq(normalized, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(fields[0])
		if !isLowerSHA256Hex(sum) {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		name = strings.TrimPrefix(name, "./")
		if name != "" {
			out[name] = sum
		}
	}
	return out
}

func isLowerSHA256Hex(s string) bool {
	if len(s) != sha256HexLen {
		return false
	}
	for i := range len(s) {
		ch := s[i]
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
			return false
		}
	}
	return true
}

func ResolveExpectedSHA256(asset GitHubAsset, checksums map[string]string) (string, error) {
	digestSum, hasDigest := ParseSHA256Digest(asset.Digest)
	fileSum, hasFileSum := checksums[asset.Name]
	if hasFileSum && !isLowerSHA256Hex(fileSum) {
		hasFileSum = false
	}
	if hasDigest && hasFileSum {
		if subtle.ConstantTimeCompare([]byte(digestSum), []byte(fileSum)) != 1 {
			return "", i18n.EF(
				ErrChecksumMismatch,
				i18n.KeyHostUpdaterChecksumMismatchDetail,
				i18n.BoundStr("asset", asset.Name),
				i18n.BoundStr("want", fileSum),
				i18n.BoundStr("got", digestSum),
			)
		}
		return digestSum, nil
	}
	if hasDigest {
		return digestSum, nil
	}
	if hasFileSum {
		return fileSum, nil
	}
	return "", i18n.EF(ErrChecksumMismatch, i18n.KeyHostUpdaterChecksumMissing, i18n.BoundStr("asset", asset.Name))
}

func VerifySHA256(assetName string, data []byte, expectedHex string) (string, error) {
	want := strings.ToLower(strings.TrimSpace(expectedHex))
	if !isLowerSHA256Hex(want) {
		return "", i18n.EF(ErrChecksumMismatch, i18n.KeyHostUpdaterChecksumMissing, i18n.BoundStr("asset", assetName))
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return "", i18n.EF(
			ErrChecksumMismatch,
			i18n.KeyHostUpdaterChecksumMismatchDetail,
			i18n.BoundStr("asset", assetName),
			i18n.BoundStr("want", want),
			i18n.BoundStr("got", got),
		)
	}
	return got, nil
}

func ExtractSingleBinary(archiveName string, data []byte, expectedEntry string, maxBytes int64) ([]byte, error) {
	if expectedEntry == "" || strings.ContainsAny(expectedEntry, `/\`) || expectedEntry == "." || expectedEntry == ".." {
		return nil, i18n.EF(ErrUnsafeArchive, i18n.KeyHostUpdaterArchiveInvalid, i18n.BoundStr("asset", archiveName))
	}
	if maxBytes <= 0 {
		maxBytes = maxArchiveBytes
	}
	switch {
	case strings.HasSuffix(archiveName, ".tar.gz"):
		return extractTarGzSingle(archiveName, data, expectedEntry, maxBytes)
	case strings.HasSuffix(archiveName, ".zip"):
		return extractZipSingle(archiveName, data, expectedEntry, maxBytes)
	default:
		return nil, i18n.EF(ErrUnsafeArchive, i18n.KeyHostUpdaterArchiveInvalid, i18n.BoundStr("asset", archiveName))
	}
}

func extractTarGzSingle(archiveName string, data []byte, expectedEntry string, maxBytes int64) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, i18n.WrapS(ErrUnsafeArchive, err, i18n.KeyHostUpdaterArchiveInvalid, i18n.BoundStr("asset", archiveName))
	}
	defer func() { _ = gz.Close() }()

	streamLimit := int64(math.MaxInt64)
	if maxBytes <= math.MaxInt64-tarFramingSlack {
		streamLimit = maxBytes + tarFramingSlack
	}
	tr := tar.NewReader(io.LimitReader(gz, streamLimit))
	hdr, err := tr.Next()
	if err != nil {
		return nil, i18n.WrapS(ErrUnsafeArchive, err, i18n.KeyHostUpdaterArchiveInvalid, i18n.BoundStr("asset", archiveName))
	}
	if err := validateTarHeader(archiveName, hdr, expectedEntry, maxBytes); err != nil {
		return nil, err
	}
	payload, err := readBoundedEntry(tr, expectedEntry, maxBytes)
	if err != nil {
		return nil, err
	}
	if int64(len(payload)) != hdr.Size {
		return nil, i18n.EF(ErrUnsafeArchive, i18n.KeyHostUpdaterArchiveInvalid, i18n.BoundStr("asset", archiveName))
	}
	if extra, nextErr := tr.Next(); !errors.Is(nextErr, io.EOF) {
		found := archiveName
		if extra != nil && extra.Name != "" {
			found = extra.Name
		}
		return nil, i18n.EF(ErrUnsafeArchive, i18n.KeyHostUpdaterArchiveEntryMismatch, i18n.BoundStr("asset", archiveName), i18n.BoundStr("expected", expectedEntry), i18n.BoundStr("found", found))
	}
	return payload, nil
}

func validateTarHeader(archiveName string, hdr *tar.Header, expectedEntry string, maxBytes int64) error {
	if hdr.Typeflag != tar.TypeReg || hdr.Name != expectedEntry {
		return i18n.EF(
			ErrUnsafeArchive,
			i18n.KeyHostUpdaterArchiveEntryMismatch,
			i18n.BoundStr("asset", archiveName),
			i18n.BoundStr("expected", expectedEntry),
			i18n.BoundStr("found", hdr.Name),
		)
	}
	if hdr.Size <= 0 {
		return i18n.EF(ErrUnsafeArchive, i18n.KeyHostUpdaterArchiveInvalid, i18n.BoundStr("asset", archiveName))
	}
	if hdr.Size > maxBytes {
		return i18n.EF(ErrUnsafeArchive, i18n.KeyHostUpdaterArchiveTooLarge, i18n.BoundStr("entry", expectedEntry), i18n.Int64("max", maxBytes))
	}
	return nil
}

func extractZipSingle(archiveName string, data []byte, expectedEntry string, maxBytes int64) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, i18n.WrapS(ErrUnsafeArchive, err, i18n.KeyHostUpdaterArchiveInvalid, i18n.BoundStr("asset", archiveName))
	}
	if len(zr.File) != 1 {
		found := archiveName
		if len(zr.File) > 1 {
			found = zr.File[1].Name
		}
		return nil, i18n.EF(ErrUnsafeArchive, i18n.KeyHostUpdaterArchiveEntryMismatch, i18n.BoundStr("asset", archiveName), i18n.BoundStr("expected", expectedEntry), i18n.BoundStr("found", found))
	}
	f := zr.File[0]
	if err := validateZipEntry(archiveName, f, expectedEntry, maxBytes); err != nil {
		return nil, err
	}
	rc, err := f.Open()
	if err != nil {
		return nil, i18n.WrapS(ErrUnsafeArchive, err, i18n.KeyHostUpdaterArchiveInvalid, i18n.BoundStr("asset", archiveName))
	}
	defer func() { _ = rc.Close() }()
	return readBoundedEntry(rc, expectedEntry, maxBytes)
}

func validateZipEntry(archiveName string, f *zip.File, expectedEntry string, maxBytes int64) error {
	mode := f.Mode()
	if f.Name != expectedEntry || f.FileInfo().IsDir() || mode&fs.ModeSymlink != 0 || !mode.IsRegular() {
		return i18n.EF(
			ErrUnsafeArchive,
			i18n.KeyHostUpdaterArchiveEntryMismatch,
			i18n.BoundStr("asset", archiveName),
			i18n.BoundStr("expected", expectedEntry),
			i18n.BoundStr("found", f.Name),
		)
	}
	if f.UncompressedSize64 > uint64(maxBytes) {
		return i18n.EF(ErrUnsafeArchive, i18n.KeyHostUpdaterArchiveTooLarge, i18n.BoundStr("entry", expectedEntry), i18n.Int64("max", maxBytes))
	}
	return nil
}

func readBoundedEntry(r io.Reader, entryName string, maxBytes int64) ([]byte, error) {
	lr := r
	if maxBytes < math.MaxInt64 {
		lr = io.LimitReader(r, maxBytes+1)
	}
	payload, err := io.ReadAll(lr)
	if err != nil {
		return nil, i18n.WrapS(ErrUnsafeArchive, err, i18n.KeyHostUpdaterArchiveInvalid, i18n.BoundStr("asset", entryName))
	}
	if len(payload) == 0 {
		return nil, i18n.EF(ErrUnsafeArchive, i18n.KeyHostUpdaterArchiveInvalid, i18n.BoundStr("asset", entryName))
	}
	if int64(len(payload)) > maxBytes {
		return nil, i18n.EF(ErrUnsafeArchive, i18n.KeyHostUpdaterArchiveTooLarge, i18n.BoundStr("entry", entryName), i18n.Int64("max", maxBytes))
	}
	return payload, nil
}
