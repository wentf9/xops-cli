package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/sys/updater"
)

func TestRunProcess_UpgradeHelpAndVersionZeroDiskZeroNetwork(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	tmp := t.TempDir()
	xopsHome := filepath.Join(tmp, "never-created-xops")
	t.Setenv("HOME", filepath.Join(tmp, "never-created-home"))
	t.Setenv("USERPROFILE", filepath.Join(tmp, "never-created-home"))
	t.Setenv("XOPS_HOME", xopsHome)
	t.Setenv("LANG", "en_US.UTF-8")
	cases := []struct {
		args    []string
		wantSub string
	}{
		{[]string{"upgrade", "--help"}, "xops upgrade [flags]"},
		{[]string{"self-update", "--help", "--lang", "zh"}, "xops upgrade [选项]"},
		{[]string{"help", "upgrade"}, "xops self-update"},
		{[]string{"help", "self-update"}, "Package Manager Safety"},
		{[]string{"version", "--json"}, `"version":`},
	}
	for _, tc := range cases {
		var out, errBuf bytes.Buffer
		code := runProcessWithContext(ctx, tc.args, strings.NewReader(""), &out, &errBuf)
		if code != 0 || errBuf.Len() != 0 || !strings.Contains(out.String(), tc.wantSub) || strings.Contains(out.String(), "--with-migrate") {
			t.Fatalf("args=%v failed: code=%d out=%q err=%q", tc.args, code, out.String(), errBuf.String())
		}
	}
	if _, err := os.Stat(xopsHome); !os.IsNotExist(err) {
		t.Fatalf("help/version must not create XOPS_HOME (%s), stat err=%v", xopsHome, err)
	}

	for _, badArgs := range [][]string{
		{"upgrade", "--version", "not-a-semver", "--json"},
		{"upgrade", "--repo", "invalid-repo", "--json"},
	} {
		var out, errBuf bytes.Buffer
		code := runProcessWithContext(ctx, badArgs, strings.NewReader(""), &out, &errBuf)
		if code != 2 || errBuf.Len() != 0 || !strings.Contains(out.String(), `"usage_error"`) {
			t.Fatalf("args=%v expected exit 2 usage_error JSON, got code=%d out=%q err=%q", badArgs, code, out.String(), errBuf.String())
		}
	}
	if _, err := os.Stat(xopsHome); !os.IsNotExist(err) {
		t.Fatalf("invalid upgrade args must not create XOPS_HOME (%s), stat err=%v", xopsHome, err)
	}
}

func TestRunUpgradeWithDeps_LoopbackE2EAndManagedRefusal(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	homeDir, xopsHome := setupIsolatedRootEnv(t)
	exeName := "xops"
	archiveName := testHostArchiveName(runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		exeName = "xops.exe"
	}
	exePath := filepath.Join(filepath.FromSlash(homeDir.String()), ".local", "bin", exeName)
	if err := os.MkdirAll(filepath.Dir(exePath), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(exePath, []byte("xops-v2.0.0"), 0o755); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	newPayload := []byte("xops-v2.5.0-upgraded")
	archiveBytes := makeWireTestArchive(t, archiveName, exeName, newPayload)
	sum := sha256.Sum256(archiveBytes)
	sumHex := hex.EncodeToString(sum[:])

	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	relJSON, _ := jsonv2.Marshal(updater.GitHubRelease{
		TagName: "v2.5.0",
		HTMLURL: srv.URL + "/releases/tag/v2.5.0",
		Assets: []updater.GitHubAsset{
			{Name: archiveName, BrowserDownloadURL: srv.URL + "/assets/" + archiveName, Digest: "sha256:" + sumHex},
		},
	})
	mux.HandleFunc("/repos/wentf9/xops-cli/releases/latest", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(relJSON)
	})
	mux.HandleFunc("/assets/"+archiveName, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(archiveBytes)
	})

	env := sys.NewHomeAwareEnv(sys.NewSystemEnv())
	bi := cli.BuildInfo{Version: "v2.0.0", Commit: "deadbeef"}
	overrides := updater.Config{
		ResolveExecutable: func() (string, error) { return exePath, nil },
		ResolvePhysical:   func(p string) (string, error) { return p, nil },
		VerifyBinary:      func(context.Context, string, string) error { return nil },
		HTTPTransport:     srv.Client().Transport,
		APIBaseURL:        srv.URL,
	}

	chkRes, err := runUpgradeWithDeps(ctx, cli.UpgradeRequest{CheckOnly: true}, bi, env, overrides)
	if err != nil || chkRes.Action != updater.ActionCheck || !chkRes.UpdateAvailable || chkRes.SHA256 != sumHex {
		t.Fatalf("check failed: res=%+v err=%v", chkRes, err)
	}

	upRes, err := runUpgradeWithDeps(ctx, cli.UpgradeRequest{}, bi, env, overrides)
	if err != nil || upRes.Action != updater.ActionUpgraded || upRes.TargetVersion != "v2.5.0" || upRes.Channel != "script" {
		t.Fatalf("upgrade failed: res=%+v err=%v", upRes, err)
	}
	if raw, _ := os.ReadFile(exePath); !bytes.Equal(raw, newPayload) {
		t.Fatalf("upgraded binary mismatch: got %q", string(raw))
	}
	receiptPath := filepath.Join(filepath.FromSlash(xopsHome.String()), updater.ReceiptFileName)
	assertWireReceipt7Fields(t, receiptPath)
	assertZeroRemainingLocks(t, xopsHome)

	brewOverrides := overrides
	brewOverrides.ResolveExecutable = func() (string, error) { return "/opt/homebrew/Cellar/xops/2.0.0/bin/xops", nil }
	mgdRes, mgdErr := runUpgradeWithDeps(ctx, cli.UpgradeRequest{Force: true}, bi, env, brewOverrides)
	if !errors.Is(mgdErr, updater.ErrManagedByPackageManager) || mgdRes.Action != updater.ActionManagedExternally || mgdRes.PackageManagerCommand != "brew upgrade wentf9/tap/xops" {
		t.Fatalf("expected managed refusal: res=%+v err=%v", mgdRes, mgdErr)
	}

	if _, uErr := runUpgradeWithDeps(ctx, cli.UpgradeRequest{Version: "not-semver"}, bi, env, overrides); !errors.Is(uErr, clikit.ErrUsage) {
		t.Fatalf("expected clikit.ErrUsage on invalid version, got %v", uErr)
	}
	if _, uErr := runUpgradeWithDeps(ctx, cli.UpgradeRequest{Repo: "badrepo"}, bi, env, overrides); !errors.Is(uErr, clikit.ErrUsage) {
		t.Fatalf("expected clikit.ErrUsage on invalid repo, got %v", uErr)
	}
}

func TestMCPWire_DoesNotExposeUpgradeOrUpdater(t *testing.T) {
	defer goleak.VerifyNone(t)
	for _, fname := range []string{"wire_mcp.go", "wire_mcp_auth.go", "wire_mcp_keys.go", "wire_mcp_vault_unlock.go", "hooks.go"} {
		raw, err := os.ReadFile(fname)
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", fname, err)
		}
		text := string(raw)
		if strings.Contains(text, "host/sys/updater") || strings.Contains(text, "buildUpgradeHook") || strings.Contains(text, "RunUpgrade") {
			t.Fatalf("%s must remain physically isolated from self-upgrade", fname)
		}
	}
}

func testHostArchiveName(goos, goarch string) string {
	switch goos + "/" + goarch {
	case "windows/amd64":
		return "xops-windows-amd64.zip"
	case "windows/arm64":
		return "xops-windows-arm64.zip"
	case "linux/amd64":
		return "xops-linux-amd64.tar.gz"
	case "linux/arm64":
		return "xops-linux-aarch64.tar.gz"
	case "darwin/amd64":
		return "xops-darwin-amd64.tar.gz"
	case "darwin/arm64":
		return "xops-darwin-arm64.tar.gz"
	case "freebsd/amd64":
		return "xops-freebsd-amd64.tar.gz"
	default:
		return "xops-freebsd-arm64.tar.gz"
	}
}

func makeWireTestArchive(t *testing.T, archiveName, entry string, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if strings.HasSuffix(archiveName, ".zip") {
		zw := zip.NewWriter(&buf)
		hdr := &zip.FileHeader{Name: entry, Method: zip.Deflate}
		hdr.SetMode(0o755)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("zip CreateHeader: %v", err)
		}
		_, _ = w.Write(payload)
		_ = zw.Close()
		return buf.Bytes()
	}
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: entry, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(payload))})
	_, _ = tw.Write(payload)
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func assertWireReceipt7Fields(t *testing.T, receiptPath string) {
	t.Helper()
	raw, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatalf("expected install-receipt.json written at %s: %v", receiptPath, err)
	}
	var fields map[string]any
	if err := jsonv2.Unmarshal(raw, &fields); err != nil || len(fields) != 7 {
		t.Fatalf("expected exact 7-field receipt JSON, got err=%v len=%d raw=%s", err, len(fields), string(raw))
	}
	if _, hasOld := fields["with_migrate"]; hasOld {
		t.Fatalf("receipt JSON must not contain with_migrate: %s", string(raw))
	}
}
