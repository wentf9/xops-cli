package updater

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
)

type mapEnvPort struct {
	vals map[string]string
	home string
}

func (e mapEnvPort) LookupEnv(key string) (string, bool) {
	v, ok := e.vals[key]
	return v, ok
}

func (e mapEnvPort) Environ() map[string]string {
	out := make(map[string]string, len(e.vals))
	for k, v := range e.vals {
		out[k] = v
	}
	return out
}

func (e mapEnvPort) LookupLocalIdentity() (ports.LocalIdentityInfo, error) {
	return ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "test-host",
		LocalUser: "tester",
		LocalUID:  "1000",
		HomeDir:   e.home,
	})
}

type mockReleaseSpec struct {
	tag          string
	cliPayload   []byte
	draft        bool
	serveTag     string
	omitDigest   bool
	omitChecksum bool
	corruptHash  bool
	tamperBody   bool
	unsafeTar    bool
}

type mockGitHubServer struct {
	srv      *httptest.Server
	requests atomic.Int32
	cliSum   string
}

func startMockGitHubServer(t *testing.T, goos, goarch string, spec mockReleaseSpec) *mockGitHubServer {
	t.Helper()
	tgt, err := lookupPlatformTarget(goos, goarch)
	if err != nil {
		t.Fatalf("lookupPlatformTarget: %v", err)
	}
	cliArchive := packTestAsset(t, tgt.cliArchive, tgt.cliEntry, spec.cliPayload, spec.unsafeTar)

	cliHash := sha256Hex(cliArchive)
	ms := &mockGitHubServer{cliSum: cliHash}

	mux := http.NewServeMux()
	ms.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ms.requests.Add(1)
		mux.ServeHTTP(w, r)
	}))

	base := ms.srv.URL
	cliDigest := "sha256:" + cliHash
	if spec.omitDigest {
		cliDigest = ""
	}
	if spec.corruptHash {
		cliDigest = "sha256:" + strings.Repeat("0", 64)
	}
	assets := []GitHubAsset{
		{Name: tgt.cliArchive, BrowserDownloadURL: base + "/download/" + tgt.cliArchive, Digest: cliDigest, Size: int64(len(cliArchive))},
	}
	if !spec.omitChecksum {
		assets = append(assets, GitHubAsset{Name: checksumsAssetName, BrowserDownloadURL: base + "/download/" + checksumsAssetName})
	}
	relTag := spec.tag
	if spec.serveTag != "" {
		relTag = spec.serveTag
	}
	rel := GitHubRelease{
		TagName: relTag,
		HTMLURL: base + "/releases/tag/" + relTag,
		Draft:   spec.draft,
		Assets:  assets,
	}
	relJSON, err := jsonv2.Marshal(rel)
	if err != nil {
		t.Fatalf("marshal release: %v", err)
	}
	csBody := cliHash + "  " + tgt.cliArchive + "\n"
	if spec.corruptHash {
		csBody = strings.Repeat("f", 64) + "  " + tgt.cliArchive + "\n"
	}

	mux.HandleFunc("/repos/wentf9/xops-cli/releases/latest", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(relJSON)
	})
	mux.HandleFunc("/repos/wentf9/xops-cli/releases/tags/"+spec.tag, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(relJSON)
	})
	mux.HandleFunc("/download/"+tgt.cliArchive, func(w http.ResponseWriter, _ *http.Request) {
		body := cliArchive
		if spec.tamperBody {
			body = append(bytes.Clone(cliArchive), 'X')
		}
		_, _ = w.Write(body)
	})
	mux.HandleFunc("/download/"+checksumsAssetName, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(csBody))
	})
	return ms
}

func packTestAsset(t *testing.T, archiveName, entry string, payload []byte, unsafeTar bool) []byte {
	t.Helper()
	if len(payload) == 0 {
		payload = []byte("default-binary-content")
	}
	if strings.HasSuffix(archiveName, ".zip") {
		return buildTestZip(t, []testZipEntry{{name: entry, mode: 0o755, body: payload}})
	}
	entries := []testTarEntry{{name: entry, typeflag: tar.TypeReg, body: payload}}
	if unsafeTar {
		entries = append(entries, testTarEntry{name: "../evil", typeflag: tar.TypeReg, body: []byte("bad")})
	}
	return buildTestTarGz(t, entries)
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func newTestHarness(t *testing.T, curVer string, srv *mockGitHubServer, exePath string, verify BinaryVerifier) (*Upgrader, string, string) {
	t.Helper()
	tmp := t.TempDir()
	homePath := filepath.Join(tmp, "home")
	statePath := filepath.Join(tmp, "state")
	if exePath == "" {
		binName := "xops"
		if runtime.GOOS == "windows" {
			binName = "xops.exe"
		}
		exePath = filepath.Join(homePath, ".local", "bin", binName)
		if err := os.MkdirAll(filepath.Dir(exePath), 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(exePath, []byte("old-binary-v1"), 0o755); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}
	homeDir, err := pathalg.ParseLocalDir(homePath)
	if err != nil {
		t.Fatalf("ParseLocalDir(home): %v", err)
	}
	stateDir, err := pathalg.ParseLocalDir(statePath)
	if err != nil {
		t.Fatalf("ParseLocalDir(state): %v", err)
	}
	var tr http.RoundTripper
	apiBase := DefaultAPIBaseURL
	if srv != nil {
		tr = srv.srv.Client().Transport
		apiBase = srv.srv.URL
	}
	if verify == nil {
		verify = func(context.Context, string, string) error { return nil }
	}
	u, err := NewUpgrader(Config{
		CurrentVersion:    curVer,
		ScopedFS:          osfs.NewScopedRootFS(),
		Env:               mapEnvPort{home: homePath},
		Clock:             sys.NewSystemClock(),
		Entropy:           sys.NewCryptoEntropy(),
		HomeDir:           homeDir,
		StateDir:          stateDir,
		ResolveExecutable: func() (string, error) { return exePath, nil },
		ResolvePhysical:   func(p string) (string, error) { return p, nil },
		VerifyBinary:      verify,
		HTTPTransport:     tr,
		APIBaseURL:        apiBase,
		TargetGOOS:        runtime.GOOS,
		TargetGOARCH:      runtime.GOARCH,
	})
	if err != nil {
		t.Fatalf("NewUpgrader: %v", err)
	}
	return u, exePath, statePath
}

func TestUpgrader_CheckUpgradeAndUpToDate(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	newCLI := []byte("new-xops-binary-v2.1.0")
	srv := startMockGitHubServer(t, runtime.GOOS, runtime.GOARCH, mockReleaseSpec{
		tag:        "v2.1.0",
		cliPayload: newCLI,
	})
	defer srv.srv.Close()
	u, exePath, statePath := newTestHarness(t, "v2.0.0", srv, "", nil)

	chkRes, err := u.Run(ctx, Request{CheckOnly: true})
	if err != nil {
		t.Fatalf("Run(--check): %v", err)
	}
	if chkRes.Action != ActionCheck || !chkRes.UpdateAvailable || chkRes.TargetVersion != "v2.1.0" || chkRes.SHA256 != srv.cliSum {
		t.Fatalf("unexpected check result: %+v", chkRes)
	}
	if raw, _ := os.ReadFile(exePath); string(raw) != "old-binary-v1" {
		t.Fatalf("--check modified binary: %q", string(raw))
	}

	upRes, err := u.Run(ctx, Request{})
	if err != nil {
		t.Fatalf("Run(upgrade): %v", err)
	}
	if upRes.Action != ActionUpgraded || upRes.SHA256 != srv.cliSum {
		t.Fatalf("unexpected upgrade result: %+v", upRes)
	}
	assertUpgradedFilesAndReceipt(t, exePath, statePath, newCLI)
	assertUpToDateShortCircuit(t, ctx, srv, exePath, statePath)
}

func assertUpgradedFilesAndReceipt(t *testing.T, exePath, statePath string, newCLI []byte) {
	t.Helper()
	if gotCLI, err := os.ReadFile(exePath); err != nil || !bytes.Equal(gotCLI, newCLI) {
		t.Fatalf("upgraded xops mismatch: err=%v got=%q", err, string(gotCLI))
	}
	recBytes, err := os.ReadFile(filepath.Join(statePath, ReceiptFileName))
	if err != nil {
		t.Fatalf("read receipt: %v", err)
	}
	var rec InstallReceipt
	if err := jsonv2.Unmarshal(recBytes, &rec); err != nil || rec.InstalledVersion != "v2.1.0" || rec.SchemaVersion != 1 {
		t.Fatalf("unexpected receipt: err=%v rec=%+v", err, rec)
	}
	assertExactReceiptFields(t, recBytes)
	if entries, err := os.ReadDir(filepath.Join(statePath, "run")); err == nil && len(entries) != 0 {
		t.Fatalf("expected clean run dir, found %v", entries)
	}
}

func assertExactReceiptFields(t *testing.T, recBytes []byte) {
	t.Helper()
	var fields map[string]any
	if err := jsonv2.Unmarshal(recBytes, &fields); err != nil {
		t.Fatalf("unmarshal receipt map: %v", err)
	}
	wantKeys := []string{
		"schema_version", "install_method", "repo",
		"install_dir", "binary_path", "installed_version", "installed_at",
	}
	if len(fields) != len(wantKeys) {
		t.Fatalf("receipt JSON key count=%d want=%d (raw=%s)", len(fields), len(wantKeys), string(recBytes))
	}
	for _, k := range wantKeys {
		if _, ok := fields[k]; !ok {
			t.Fatalf("receipt JSON missing key %q (raw=%s)", k, string(recBytes))
		}
	}
}

func assertUpToDateShortCircuit(t *testing.T, ctx context.Context, srv *mockGitHubServer, exePath, statePath string) {
	t.Helper()
	stateDir, _ := pathalg.ParseLocalDir(statePath)
	uSame, err := NewUpgrader(Config{
		CurrentVersion:    "v2.1.0",
		ScopedFS:          osfs.NewScopedRootFS(),
		Env:               mapEnvPort{home: filepath.Dir(filepath.Dir(filepath.Dir(exePath)))},
		Clock:             sys.NewSystemClock(),
		Entropy:           sys.NewCryptoEntropy(),
		StateDir:          stateDir,
		ResolveExecutable: func() (string, error) { return exePath, nil },
		ResolvePhysical:   func(p string) (string, error) { return p, nil },
		VerifyBinary:      func(context.Context, string, string) error { return nil },
		HTTPTransport:     srv.srv.Client().Transport,
		APIBaseURL:        srv.srv.URL,
		TargetGOOS:        runtime.GOOS,
		TargetGOARCH:      runtime.GOARCH,
	})
	if err != nil {
		t.Fatalf("NewUpgrader(same): %v", err)
	}
	sameRes, err := uSame.Run(ctx, Request{})
	if err != nil || sameRes.Action != ActionUpToDate || sameRes.UpdateAvailable {
		t.Fatalf("expected up_to_date, got res=%+v err=%v", sameRes, err)
	}
}

func TestUpgrader_PackageManagerGuardCannotBeBypassedWithForce(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	srv := startMockGitHubServer(t, runtime.GOOS, runtime.GOARCH, mockReleaseSpec{tag: "v2.1.0"})
	defer srv.srv.Close()
	u, _, _ := newTestHarness(t, "v2.0.0", srv, "/opt/homebrew/Cellar/xops/2.0.0/bin/xops", nil)

	t.Run("apply_without_force_refused_zero_http", func(t *testing.T) {
		res, err := u.Run(ctx, Request{})
		if !errors.Is(err, ErrManagedByPackageManager) || res.Action != ActionManagedExternally || res.PackageManagerCommand != "brew upgrade wentf9/tap/xops" {
			t.Fatalf("expected managed_externally refusal, got res=%+v err=%v", res, err)
		}
	})
	t.Run("apply_with_force_still_refused_zero_http", func(t *testing.T) {
		resForce, errForce := u.Run(ctx, Request{Force: true, Version: "v2.1.0"})
		if !errors.Is(errForce, ErrManagedByPackageManager) || resForce.Action != ActionManagedExternally {
			t.Fatalf("--force MUST NOT bypass package manager guard: res=%+v err=%v", resForce, errForce)
		}
		if srv.requests.Load() != 0 {
			t.Fatalf("expected 0 HTTP requests on PM refusal, got %d", srv.requests.Load())
		}
	})
	t.Run("check_allowed_on_pm_install", func(t *testing.T) {
		chkRes, chkErr := u.Run(ctx, Request{CheckOnly: true})
		if chkErr != nil || chkRes.Action != ActionCheck || chkRes.Channel != ChannelHomebrew || chkRes.PackageManagerCommand != "brew upgrade wentf9/tap/xops" {
			t.Fatalf("expected --check to succeed on PM install: res=%+v err=%v", chkRes, chkErr)
		}
	})
}

func TestUpgrader_DevBuildGuardAndUnknownChannelAndPinVersion(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	srv := startMockGitHubServer(t, runtime.GOOS, runtime.GOARCH, mockReleaseSpec{tag: "v2.1.0", cliPayload: []byte("pinned")})
	defer srv.srv.Close()
	uDev, exePath, _ := newTestHarness(t, "dev", srv, "", nil)

	t.Run("dev_build_without_version_refused_zero_http", func(t *testing.T) {
		if _, err := uDev.Run(ctx, Request{}); !errors.Is(err, ErrDevBuildGuard) {
			t.Fatalf("expected ErrDevBuildGuard, got %v", err)
		}
		if srv.requests.Load() != 0 {
			t.Fatalf("expected 0 HTTP requests on dev guard, got %d", srv.requests.Load())
		}
	})
	t.Run("dev_build_with_version_succeeds", func(t *testing.T) {
		resPin, err := uDev.Run(ctx, Request{Version: "2.1.0"})
		if err != nil || resPin.Action != ActionUpgraded || resPin.TargetVersion != "v2.1.0" {
			t.Fatalf("dev build with --version failed: res=%+v err=%v", resPin, err)
		}
		if raw, _ := os.ReadFile(exePath); string(raw) != "pinned" {
			t.Fatalf("expected pinned binary content, got %q", string(raw))
		}
	})
	t.Run("unknown_channel_requires_force", func(t *testing.T) {
		customDir := t.TempDir()
		customBin := filepath.Join(customDir, "xops")
		_ = os.WriteFile(customBin, []byte("old-custom"), 0o755)
		uUnk, _, _ := newTestHarness(t, "v2.0.0", srv, customBin, nil)
		if _, err := uUnk.Run(ctx, Request{}); err == nil {
			t.Fatal("expected unknown channel without --force to fail")
		}
		resUnk, err := uUnk.Run(ctx, Request{Force: true})
		if err != nil || resUnk.Action != ActionUpgraded {
			t.Fatalf("unknown channel with --force failed: res=%+v err=%v", resUnk, err)
		}
	})
}

func TestUpgrader_SecurityFailuresPreserveOriginalBinary(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	cases := []struct {
		name    string
		spec    mockReleaseSpec
		verify  BinaryVerifier
		wantErr error
	}{
		{"tampered_payload", mockReleaseSpec{tag: "v2.1.0", tamperBody: true}, nil, ErrChecksumMismatch},
		{"missing_checksums", mockReleaseSpec{tag: "v2.1.0", omitDigest: true, omitChecksum: true}, nil, ErrChecksumMismatch},
		{"digest_vs_file_conflict", mockReleaseSpec{tag: "v2.1.0", corruptHash: true}, nil, ErrChecksumMismatch},
		{"unsafe_archive", mockReleaseSpec{tag: "v2.1.0", unsafeTar: true}, nil, ErrUnsafeArchive},
		{"verify_failed_rollback", mockReleaseSpec{tag: "v2.1.0"}, func(context.Context, string, string) error { return ErrBinaryVerificationFailed }, ErrBinaryVerificationFailed},
	}

	for _, tc := range cases {
		if tc.name == "unsafe_archive" && runtime.GOOS == "windows" {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			assertSecurityFailurePreservesBinary(t, ctx, tc.spec, tc.verify, tc.wantErr)
		})
	}
}

func assertSecurityFailurePreservesBinary(t *testing.T, ctx context.Context, spec mockReleaseSpec, verify BinaryVerifier, wantErr error) {
	t.Helper()
	srv := startMockGitHubServer(t, runtime.GOOS, runtime.GOARCH, spec)
	defer srv.srv.Close()
	u, exePath, _ := newTestHarness(t, "v2.0.0", srv, "", verify)
	if _, err := u.Run(ctx, Request{}); !errors.Is(err, wantErr) {
		t.Fatalf("got err=%v, want %v", err, wantErr)
	}
	if raw, _ := os.ReadFile(exePath); string(raw) != "old-binary-v1" {
		t.Fatalf("original binary was altered on failure: %q", string(raw))
	}
	entries, _ := os.ReadDir(filepath.Dir(exePath))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".xops-upgrade-") {
			t.Fatalf("leftover staged temp file after rollback: %s", e.Name())
		}
	}
}

func TestUpgrader_CrossHostRedirectStripsAuthAndBlocksDisallowed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var capturedAuthB atomic.Value
	var capturedBounceAuthA atomic.Value
	var srvA *httptest.Server
	srvB := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuthB.Store(r.Header.Get("Authorization"))
		if r.URL.Path == "/bounce-back" {
			http.Redirect(w, r, srvA.URL+"/bounce-target", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("asset-body"))
	}))
	defer srvB.Close()

	srvA = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect-ok":
			http.Redirect(w, r, srvB.URL+"/asset", http.StatusFound)
		case "/redirect-bounce":
			http.Redirect(w, r, srvB.URL+"/bounce-back", http.StatusFound)
		case "/bounce-target":
			capturedBounceAuthA.Store(r.Header.Get("Authorization"))
			_, _ = w.Write([]byte("bounced-body"))
		case "/redirect-evil":
			http.Redirect(w, r, "https://evil.example.invalid/asset", http.StatusFound)
		default:
			http.Redirect(w, r, "http://127.0.0.1/downgrade", http.StatusFound)
		}
	}))
	defer srvA.Close()

	uB, _ := url.Parse(srvB.URL)
	trA := srvA.Client().Transport.(*http.Transport).Clone()
	trB := srvB.Client().Transport.(*http.Transport).Clone()
	dualTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == uB.Host {
			return trB.RoundTrip(req)
		}
		return trA.RoundTrip(req)
	})
	defer trA.CloseIdleConnections()
	defer trB.CloseIdleConnections()

	client := newSecureHTTPClient(dualTransport, srvA.URL, []string{uB.Hostname()})
	up, err := NewUpgrader(Config{
		CurrentVersion:       "v2.0.0",
		ScopedFS:             osfs.NewScopedRootFS(),
		Env:                  mapEnvPort{vals: map[string]string{"GITHUB_TOKEN": "secret-token"}},
		APIBaseURL:           srvA.URL,
		AllowedRedirectHosts: []string{uB.Hostname()},
		HTTPTransport:        dualTransport,
	})
	if err != nil {
		t.Fatalf("NewUpgrader: %v", err)
	}

	body, err := up.doBoundedGET(ctx, client, srvA.URL+"/redirect-ok", "application/octet-stream", "secret-token", 1024)
	if err != nil || string(body) != "asset-body" {
		t.Fatalf("allowed cross-host redirect failed: body=%q err=%v", string(body), err)
	}
	if auth, _ := capturedAuthB.Load().(string); auth != "" {
		t.Fatalf("Authorization header leaked across host redirect: %q", auth)
	}

	bounced, err := up.doBoundedGET(ctx, client, srvA.URL+"/redirect-bounce", "application/octet-stream", "secret-token", 1024)
	if err != nil || string(bounced) != "bounced-body" {
		t.Fatalf("bounce-back redirect failed: body=%q err=%v", string(bounced), err)
	}
	if auth, _ := capturedBounceAuthA.Load().(string); auth != "" {
		t.Fatalf("Authorization header re-attached on bounce-back redirect: %q", auth)
	}

	if _, err := up.doBoundedGET(ctx, client, srvA.URL+"/redirect-evil", "", "secret-token", 1024); !errors.Is(err, ErrInvalidRelease) {
		t.Fatalf("expected disallowed redirect blocked, got %v", err)
	}

	if _, err := up.doBoundedGET(ctx, client, srvA.URL+"/redirect-http", "", "secret-token", 1024); !errors.Is(err, ErrInvalidRelease) {
		t.Fatalf("expected HTTP downgrade redirect blocked, got %v", err)
	}

	assertInitialHostAllowlistAndTokenPinning(t, ctx, up, client, srvB.URL, &capturedAuthB)
}

func assertInitialHostAllowlistAndTokenPinning(
	t *testing.T,
	ctx context.Context,
	up *Upgrader,
	client *http.Client,
	nonAPIAllowlistedURL string,
	capturedAuthB *atomic.Value,
) {
	t.Helper()
	if _, err := up.downloadAsset(ctx, client, "v2.0.0", GitHubAsset{
		Name:               "xops.tar.gz",
		BrowserDownloadURL: "https://evil.example.invalid/xops.tar.gz",
	}, 1024); !errors.Is(err, ErrInvalidRelease) {
		t.Fatalf("expected disallowed initial BrowserDownloadURL blocked, got %v", err)
	}
	if _, err := up.downloadAsset(ctx, client, "v2.0.0", GitHubAsset{
		Name:               "xops.tar.gz",
		BrowserDownloadURL: "https://alice:supersecret@github.com/wentf9/xops-cli/releases/download/v2.0.0/xops.tar.gz",
	}, 1024); !errors.Is(err, ErrInvalidRelease) || strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("expected userinfo URL blocked without credential leak, got %v", err)
	}
	if _, err := up.downloadAsset(ctx, client, "v2.3.4", GitHubAsset{
		Name: "xops.tar.gz",
	}, 1024); !errors.Is(err, ErrInvalidRelease) || !strings.Contains(err.Error(), "v2.3.4") {
		t.Fatalf("expected missing-asset error to include v2.3.4, got %v", err)
	}
	if _, err := up.downloadAsset(ctx, client, "v2.0.0", GitHubAsset{
		Name:               "xops.tar.gz",
		URL:                "https://evil.example.invalid/steal",
		BrowserDownloadURL: nonAPIAllowlistedURL + "/asset",
	}, 1024); !errors.Is(err, ErrInvalidRelease) {
		t.Fatalf("expected disallowed asset.URL blocked, got %v", err)
	}
	if _, err := up.downloadAsset(ctx, client, "v2.0.0", GitHubAsset{
		Name:               "xops.tar.gz",
		URL:                nonAPIAllowlistedURL + "/asset",
		BrowserDownloadURL: nonAPIAllowlistedURL + "/asset",
	}, 1024); !errors.Is(err, ErrInvalidRelease) {
		t.Fatalf("expected non-API asset.URL blocked with token set, got %v", err)
	}
	capturedAuthB.Store("sentinel")
	if _, err := up.doBoundedGET(ctx, client, nonAPIAllowlistedURL+"/asset", "application/octet-stream", "secret-token", 1024); err != nil {
		t.Fatalf("doBoundedGET to allowlisted non-API host failed: %v", err)
	}
	if auth, _ := capturedAuthB.Load().(string); auth != "" {
		t.Fatalf("Authorization leaked to non-API allowlisted host: %q", auth)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUpgrader_ConcurrentLockConflict(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	srv := startMockGitHubServer(t, runtime.GOOS, runtime.GOARCH, mockReleaseSpec{tag: "v2.1.0"})
	defer srv.srv.Close()
	u, _, statePath := newTestHarness(t, "v2.0.0", srv, "", nil)

	stateDir, _ := pathalg.ParseLocalDir(statePath)
	sfs := osfs.NewScopedRootFS()
	if err := sfs.EnsureRoot(stateDir, 0o700); err != nil {
		t.Fatalf("EnsureRoot: %v", err)
	}
	runDest, _ := pathalg.ParseLocalRootedDest("run")
	lockDest, _ := runDest.JoinComponent("upgrade.lock")
	err := sfs.WithRoot(stateDir, func(root ports.RootHandle) error {
		if err := root.MkdirAll(runDest, 0o700); err != nil {
			return err
		}
		acq, lErr := root.TryWithLockedFile(lockDest, ports.LockExclusive, true, 0o600, func(_ ports.LockedFile) error {
			_, runErr := u.Run(ctx, Request{})
			if !errors.Is(runErr, ErrUpgradeInProgress) {
				t.Fatalf("expected ErrUpgradeInProgress while locked, got %v", runErr)
			}
			return nil
		})
		if !acq || lErr != nil {
			t.Fatalf("failed to pre-lock upgrade.lock: acq=%v err=%v", acq, lErr)
		}
		_, _ = osfs.RemoveLockedFileSafely(root, lockDest)
		return nil
	})
	if err != nil {
		t.Fatalf("WithRoot: %v", err)
	}
}

func TestUpgrader_RealDefaultVerifierUnixAndTwoPhaseSwapRollback(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	dirPath := t.TempDir()

	assertTwoPhaseSwapAndRollback(t, ctx, dirPath)
	assertUnixDefaultVerifier(t, ctx, dirPath)
	assertZeroUpgraderAndBadRepos(t, ctx)
}

func assertTwoPhaseSwapAndRollback(t *testing.T, ctx context.Context, dirPath string) {
	t.Helper()
	installDir, _ := pathalg.ParseLocalDir(dirPath)
	targetPath := filepath.Join(dirPath, "xops.exe")
	staleOldPath := filepath.Join(dirPath, ".xops.exe.old")
	_ = os.WriteFile(targetPath, []byte("orig-v1"), 0o755)
	_ = os.WriteFile(staleOldPath, []byte("stale-old"), 0o755)

	err := replaceBinaryTwoPhase(ctx, osfs.NewScopedRootFS(), sys.NewCryptoEntropy(), installDir, "xops.exe", []byte("new-v2"), "v2.0.0", func(context.Context, string, string) error { return nil })
	if err != nil {
		t.Fatalf("replaceBinaryTwoPhase happy path: %v", err)
	}
	if raw, _ := os.ReadFile(targetPath); string(raw) != "new-v2" {
		t.Fatalf("expected new-v2 after two-phase swap, got %q", string(raw))
	}
	if _, err := os.Stat(staleOldPath); !os.IsNotExist(err) {
		t.Fatalf("expected .xops.exe.old removed, stat err=%v", err)
	}

	failFS := &failSecondRenameFS{inner: osfs.NewScopedRootFS()}
	if err := replaceBinaryTwoPhase(ctx, failFS, sys.NewCryptoEntropy(), installDir, "xops.exe", []byte("broken-v3"), "v3.0.0", func(context.Context, string, string) error {
		return nil
	}); err == nil {
		t.Fatal("expected error on 2nd rename failure")
	}
	if raw, _ := os.ReadFile(targetPath); string(raw) != "new-v2" {
		t.Fatalf("two-phase rollback failed to restore original binary: got %q", string(raw))
	}

	failBothFS := &failSecondRenameFS{inner: osfs.NewScopedRootFS(), failRollbackErr: ports.ErrNotFound}
	rbErr := replaceBinaryTwoPhase(ctx, failBothFS, sys.NewCryptoEntropy(), installDir, "xops.exe", []byte("broken-v4"), "v4.0.0", func(context.Context, string, string) error { return nil })
	if !errors.Is(rbErr, ports.ErrPermissionDenied) || !errors.Is(rbErr, ports.ErrNotFound) {
		t.Fatalf("expected both swap and rollback errors surfaced via errors.Join, got %v", rbErr)
	}
	if countOldFiles(t, dirPath) != 1 {
		t.Fatalf("expected backup .old file preserved for manual recovery when rollback fails, got %d", countOldFiles(t, dirPath))
	}
}

func assertUnixDefaultVerifier(t *testing.T, ctx context.Context, dirPath string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	goodStub := filepath.Join(dirPath, "good-stub")
	_ = os.WriteFile(goodStub, []byte("#!/bin/sh\necho '{\"version\":\"v2.2.0\",\"commit\":\"abc\",\"build_time\":\"now\",\"go_version\":\"go1.27\"}'\n"), 0o755)
	if err := defaultVerifyStagedBinary(ctx, goodStub, "v2.2.0"); err != nil {
		t.Fatalf("defaultVerifyStagedBinary(good): %v", err)
	}
	if err := defaultVerifyStagedBinary(
		ctx,
		goodStub,
		"v9.9.9",
	); !errors.Is(err, ErrBinaryVerificationFailed) || !strings.Contains(err.Error(), "v2.2.0") || !strings.Contains(err.Error(), "v9.9.9") {
		t.Fatalf("defaultVerifyStagedBinary(version mismatch) = %v, want ErrBinaryVerificationFailed with got/want versions", err)
	}
	badStub := filepath.Join(dirPath, "bad-stub")
	_ = os.WriteFile(badStub, []byte("#!/bin/sh\necho 'not-json'\n"), 0o755)
	if err := defaultVerifyStagedBinary(ctx, badStub, "v2.2.0"); !errors.Is(err, ErrBinaryVerificationFailed) {
		t.Fatalf("defaultVerifyStagedBinary(bad json) = %v, want ErrBinaryVerificationFailed", err)
	}
	devStub := filepath.Join(dirPath, "dev-stub")
	_ = os.WriteFile(devStub, []byte("#!/bin/sh\necho '{\"version\":\"dev\",\"commit\":\"abc\",\"build_time\":\"now\",\"go_version\":\"go1.27\"}'\n"), 0o755)
	if err := defaultVerifyStagedBinary(ctx, devStub, "v2.2.0"); !errors.Is(err, ErrBinaryVerificationFailed) || !strings.Contains(err.Error(), "dev") {
		t.Fatalf("defaultVerifyStagedBinary(non-semver dev) = %v, want ErrBinaryVerificationFailed reporting dev", err)
	}
}

func assertZeroUpgraderAndBadRepos(t *testing.T, ctx context.Context) {
	t.Helper()
	var zero Upgrader
	if _, err := zero.Run(ctx, Request{}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("zero Upgrader err=%v, want ErrInvalidArgument", err)
	}
	for _, badRepo := range []string{"", "noslash", "a/b/c", "../evil", "owner/repo name"} {
		if _, err := ValidateRepo(badRepo); !errors.Is(err, ErrInvalidRelease) {
			t.Fatalf("ValidateRepo(%q) = %v, want ErrInvalidRelease", badRepo, err)
		}
	}
}

type failSecondRenameFS struct {
	inner           ports.ScopedRootFS
	failRollbackErr error
}

func (f *failSecondRenameFS) EnsureRoot(dir pathalg.LocalDir, perm fs.FileMode) error {
	return f.inner.EnsureRoot(dir, perm)
}

func (f *failSecondRenameFS) WithRoot(dir pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	return fn(&failSecondRenameRoot{inner: f.inner, dir: dir, failRollbackErr: f.failRollbackErr})
}

type failSecondRenameRoot struct {
	ports.RootHandle
	inner           ports.ScopedRootFS
	dir             pathalg.LocalDir
	renames         int
	failRollbackErr error
}

func (r *failSecondRenameRoot) CreateExclusive(dest pathalg.LocalRootedDest, perm fs.FileMode, fn func(w io.Writer) error) error {
	var buf bytes.Buffer
	if err := fn(&buf); err != nil {
		return err
	}
	payload := buf.Bytes()
	return r.inner.WithRoot(r.dir, func(root ports.RootHandle) error {
		return root.CreateExclusive(dest, perm, func(w io.Writer) error {
			_, err := w.Write(payload)
			return err
		})
	})
}

func (r *failSecondRenameRoot) Lstat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	var info ports.LocalFileInfo
	err := r.inner.WithRoot(r.dir, func(root ports.RootHandle) error {
		var sErr error
		info, sErr = root.Lstat(dest)
		return sErr
	})
	return info, err
}

func (r *failSecondRenameRoot) ReadDir(dir algebraic.Option[pathalg.LocalRootedDest]) ([]ports.LocalDirEntry, error) {
	var out []ports.LocalDirEntry
	err := r.inner.WithRoot(r.dir, func(root ports.RootHandle) error {
		var rErr error
		out, rErr = root.ReadDir(dir)
		return rErr
	})
	return out, err
}

func (r *failSecondRenameRoot) Remove(dest pathalg.LocalRootedDest) error {
	return r.inner.WithRoot(r.dir, func(root ports.RootHandle) error {
		return root.Remove(dest)
	})
}

func (r *failSecondRenameRoot) Rename(oldDest, newDest pathalg.LocalRootedDest) error {
	r.renames++
	if r.renames == 2 {
		return ports.ErrPermissionDenied
	}
	if r.renames == 3 && r.failRollbackErr != nil {
		return r.failRollbackErr
	}
	return r.inner.WithRoot(r.dir, func(root ports.RootHandle) error {
		return root.Rename(oldDest, newDest)
	})
}

func TestUpgrader_LegacyReceiptIgnoresWithMigrateAndPreservesSibling(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	newCLI := []byte("cli-v2.2.0")
	srv := startMockGitHubServer(t, runtime.GOOS, runtime.GOARCH, mockReleaseSpec{
		tag:        "v2.2.0",
		cliPayload: newCLI,
	})
	defer srv.srv.Close()
	u, exePath, statePath := newTestHarness(t, "v2.0.0", srv, "", nil)

	migName := "xops-migrate"
	if runtime.GOOS == "windows" {
		migName = "xops-migrate.exe"
	}
	migPath := filepath.Join(filepath.Dir(exePath), migName)
	if err := os.WriteFile(migPath, []byte("existing-legacy-mig"), 0o755); err != nil {
		t.Fatalf("WriteFile(mig): %v", err)
	}

	if err := os.MkdirAll(statePath, 0o700); err != nil {
		t.Fatalf("MkdirAll(state): %v", err)
	}
	legacyReceipt, err := jsonv2.Marshal(map[string]any{
		"schema_version":    ReceiptSchemaVersion,
		"install_method":    ReceiptInstallMethodScript,
		"repo":              DefaultRepo,
		"install_dir":       filepath.Dir(exePath),
		"binary_path":       exePath,
		"installed_version": "v2.0.0",
		"with_migrate":      true,
		"installed_at":      "2026-12-08T05:00:00Z",
	})
	if err != nil {
		t.Fatalf("marshal legacy receipt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(statePath, ReceiptFileName), legacyReceipt, 0o600); err != nil {
		t.Fatalf("WriteFile(legacy receipt): %v", err)
	}

	res, err := u.Run(ctx, Request{})
	if err != nil || res.Action != ActionUpgraded {
		t.Fatalf("upgrade with legacy receipt failed: res=%+v err=%v", res, err)
	}
	if raw, _ := os.ReadFile(exePath); !bytes.Equal(raw, newCLI) {
		t.Fatalf("expected upgraded xops content, got %q", string(raw))
	}
	if raw, _ := os.ReadFile(migPath); string(raw) != "existing-legacy-mig" {
		t.Fatalf("xops upgrade must not touch sibling xops-migrate, got %q", string(raw))
	}
	rewritten, err := os.ReadFile(filepath.Join(statePath, ReceiptFileName))
	if err != nil {
		t.Fatalf("read rewritten receipt: %v", err)
	}
	assertExactReceiptFields(t, rewritten)
}

func TestTwoPhaseSwap_ConsecutiveSwapsWithLockedOldFiles(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	dirPath := t.TempDir()
	installDir, err := pathalg.ParseLocalDir(dirPath)
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	targetPath := filepath.Join(dirPath, "xops.exe")
	legacyOldPath := filepath.Join(dirPath, ".xops.exe.old")
	if err := os.WriteFile(targetPath, []byte("bin-v1"), 0o755); err != nil {
		t.Fatalf("WriteFile(target): %v", err)
	}
	if err := os.WriteFile(legacyOldPath, []byte("locked-legacy-old"), 0o755); err != nil {
		t.Fatalf("WriteFile(legacy old): %v", err)
	}

	lockFS := &lockedOldFilesFS{inner: osfs.NewScopedRootFS(), locked: true}
	noopVerify := func(context.Context, string, string) error { return nil }

	for _, step := range []struct {
		ver  string
		body string
	}{
		{"v2.0.0", "bin-v2"},
		{"v2.1.0", "bin-v3"},
	} {
		if err := replaceBinaryTwoPhase(ctx, lockFS, sys.NewCryptoEntropy(), installDir, "xops.exe", []byte(step.body), step.ver, noopVerify); err != nil {
			t.Fatalf("replaceBinaryTwoPhase(%s) while .old locked failed: %v", step.ver, err)
		}
		if raw, _ := os.ReadFile(targetPath); string(raw) != step.body {
			t.Fatalf("expected %q after swap, got %q", step.body, string(raw))
		}
	}
	if countOldFiles(t, dirPath) < 3 {
		t.Fatalf("expected locked legacy + 2 unique .old files preserved while locked, got %d", countOldFiles(t, dirPath))
	}

	lockFS.locked = false
	if err := replaceBinaryTwoPhase(ctx, lockFS, sys.NewCryptoEntropy(), installDir, "xops.exe", []byte("bin-v4"), "v2.2.0", noopVerify); err != nil {
		t.Fatalf("replaceBinaryTwoPhase(unlocked sweep) failed: %v", err)
	}
	if raw, _ := os.ReadFile(targetPath); string(raw) != "bin-v4" {
		t.Fatalf("expected bin-v4, got %q", string(raw))
	}
	if n := countOldFiles(t, dirPath); n != 0 {
		t.Fatalf("expected all stale .old files swept after unlock, remaining=%d", n)
	}
}

func countOldFiles(t *testing.T, dirPath string) int {
	t.Helper()
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	n := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".old") {
			n++
		}
	}
	return n
}

type lockedOldFilesFS struct {
	inner  ports.ScopedRootFS
	locked bool
}

func (f *lockedOldFilesFS) EnsureRoot(dir pathalg.LocalDir, perm fs.FileMode) error {
	return f.inner.EnsureRoot(dir, perm)
}

func (f *lockedOldFilesFS) WithRoot(dir pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	return fn(&lockedOldFilesRoot{inner: f.inner, dir: dir, parent: f})
}

type lockedOldFilesRoot struct {
	ports.RootHandle
	inner  ports.ScopedRootFS
	dir    pathalg.LocalDir
	parent *lockedOldFilesFS
}

func (r *lockedOldFilesRoot) CreateExclusive(dest pathalg.LocalRootedDest, perm fs.FileMode, fn func(w io.Writer) error) error {
	var buf bytes.Buffer
	if err := fn(&buf); err != nil {
		return err
	}
	payload := buf.Bytes()
	return r.inner.WithRoot(r.dir, func(root ports.RootHandle) error {
		return root.CreateExclusive(dest, perm, func(w io.Writer) error {
			_, err := w.Write(payload)
			return err
		})
	})
}

func (r *lockedOldFilesRoot) Lstat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	var info ports.LocalFileInfo
	err := r.inner.WithRoot(r.dir, func(root ports.RootHandle) error {
		var sErr error
		info, sErr = root.Lstat(dest)
		return sErr
	})
	return info, err
}

func (r *lockedOldFilesRoot) ReadDir(dir algebraic.Option[pathalg.LocalRootedDest]) ([]ports.LocalDirEntry, error) {
	var out []ports.LocalDirEntry
	err := r.inner.WithRoot(r.dir, func(root ports.RootHandle) error {
		var rErr error
		out, rErr = root.ReadDir(dir)
		return rErr
	})
	return out, err
}

func (r *lockedOldFilesRoot) Remove(dest pathalg.LocalRootedDest) error {
	if r.parent.locked && strings.HasSuffix(dest.Base(), ".old") {
		return ports.ErrPermissionDenied
	}
	return r.inner.WithRoot(r.dir, func(root ports.RootHandle) error {
		return root.Remove(dest)
	})
}

func (r *lockedOldFilesRoot) Rename(oldDest, newDest pathalg.LocalRootedDest) error {
	if r.parent.locked && strings.HasSuffix(newDest.Base(), ".old") {
		if _, err := r.Lstat(newDest); err == nil {
			return ports.ErrPermissionDenied
		}
	}
	return r.inner.WithRoot(r.dir, func(root ports.RootHandle) error {
		return root.Rename(oldDest, newDest)
	})
}

func TestUpgrader_RejectsDraftAndTagMismatchReleases(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("draft_release_rejected", func(t *testing.T) {
		draftSrv := startMockGitHubServer(t, runtime.GOOS, runtime.GOARCH, mockReleaseSpec{
			tag:   "v2.1.0",
			draft: true,
		})
		defer draftSrv.srv.Close()
		uDraft, _, _ := newTestHarness(t, "v2.0.0", draftSrv, "", nil)
		if _, err := uDraft.Run(ctx, Request{CheckOnly: true}); !errors.Is(err, ErrInvalidRelease) || !strings.Contains(err.Error(), "draft") {
			t.Fatalf("expected ErrInvalidRelease for draft release, got %v", err)
		}
	})

	t.Run("explicit_version_tag_mismatch_rejected", func(t *testing.T) {
		mismatchSrv := startMockGitHubServer(t, runtime.GOOS, runtime.GOARCH, mockReleaseSpec{
			tag:      "v2.1.0",
			serveTag: "v2.9.9",
		})
		defer mismatchSrv.srv.Close()
		uMismatch, _, _ := newTestHarness(t, "v2.0.0", mismatchSrv, "", nil)
		if _, err := uMismatch.Run(ctx, Request{CheckOnly: true, Version: "v2.1.0"}); !errors.Is(err, ErrInvalidRelease) || !strings.Contains(err.Error(), "v2.9.9") {
			t.Fatalf("expected ErrInvalidRelease for mismatched tag_name, got %v", err)
		}
	})
}

func TestUpgrader_HTTPTransferTimeoutAndUserinfoRedirectBlocked(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stalled":
			w.Header().Set("Content-Length", "512")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("partial-chunk"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
		case "/redirect-userinfo":
			parsed, _ := url.Parse(srv.URL + "/ok")
			parsed.User = url.UserPassword("alice", "topsecret")
			http.Redirect(w, r, parsed.String(), http.StatusFound)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()

	tr := srv.Client().Transport.(*http.Transport).Clone()
	defer tr.CloseIdleConnections()
	client := newSecureHTTPClient(tr, srv.URL, nil)
	up, err := NewUpgrader(Config{
		CurrentVersion: "v2.0.0",
		ScopedFS:       osfs.NewScopedRootFS(),
		APIBaseURL:     srv.URL,
		HTTPTransport:  tr,
	})
	if err != nil {
		t.Fatalf("NewUpgrader: %v", err)
	}
	t.Run("stalled_post_200_transfer_times_out", func(t *testing.T) {
		up.requestTimeout = 50 * time.Millisecond
		if _, err := up.doBoundedGET(ctx, client, srv.URL+"/stalled", "", "", 1024); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded on stalled transfer, got %v", err)
		}
	})

	t.Run("userinfo_redirect_rejected_without_leak", func(t *testing.T) {
		up.requestTimeout = 5 * time.Second
		if _, err := up.doBoundedGET(ctx, client, srv.URL+"/redirect-userinfo", "", "", 1024); !errors.Is(err, ErrInvalidRelease) || strings.Contains(err.Error(), "topsecret") {
			t.Fatalf("expected userinfo redirect blocked without leaking secret, got %v", err)
		}
	})
}

func TestUpgrader_ExactSemVerBuildMetadataMatching(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertExactSemVerMatchesHelper(t)
	assertBuildMetadataReleaseTagMatching(t, ctx)
	assertBuildMetadataStagedVerifier(t, ctx)
}

func assertExactSemVerMatchesHelper(t *testing.T) {
	t.Helper()
	cases := []struct {
		got  string
		want string
		ok   bool
	}{
		{"v2.0.0+build.1", "v2.0.0+build.1", true},
		{"2.0.0+build.1", "v2.0.0+build.1", true},
		{"v2.0.0+build.2", "v2.0.0+build.1", false},
		{"v2.0.0", "v2.0.0+build.1", false},
		{"v2.0.0+build.1", "v2.0.0", true},
		{"v2.0.0-rc.1+build.2", "v2.0.0-rc.1+build.1", false},
		{"v2.0.0-rc.1+build.1", "v2.0.0-rc.1+build.1", true},
		{"dev", "v2.0.0+build.1", false},
		{"v2.0.0+build.1", "invalid", false},
	}
	for _, tc := range cases {
		if got := exactSemVerMatches(tc.got, tc.want); got != tc.ok {
			t.Fatalf("exactSemVerMatches(%q, %q) = %v, want %v", tc.got, tc.want, got, tc.ok)
		}
	}
}

func assertBuildMetadataReleaseTagMatching(t *testing.T, ctx context.Context) {
	t.Helper()
	for _, badTag := range []string{"v2.0.0+build.2", "v2.0.0"} {
		srv := startMockGitHubServer(t, runtime.GOOS, runtime.GOARCH, mockReleaseSpec{
			tag:      "v2.0.0+build.1",
			serveTag: badTag,
		})
		u, _, _ := newTestHarness(t, "v1.0.0", srv, "", nil)
		_, err := u.Run(ctx, Request{CheckOnly: true, Version: "v2.0.0+build.1"})
		srv.srv.Close()
		if !errors.Is(err, ErrInvalidRelease) {
			t.Fatalf("--version v2.0.0+build.1 with tag_name=%q: expected ErrInvalidRelease, got %v", badTag, err)
		}
	}

	matchSrv := startMockGitHubServer(t, runtime.GOOS, runtime.GOARCH, mockReleaseSpec{
		tag:        "v2.0.0+build.1",
		cliPayload: []byte("build-1-binary"),
	})
	defer matchSrv.srv.Close()
	uMatch, exePath, _ := newTestHarness(t, "v2.0.0", matchSrv, "", nil)
	res, err := uMatch.Run(ctx, Request{Version: "v2.0.0+build.1"})
	if err != nil || res.Action != ActionUpgraded || res.TargetVersion != "v2.0.0+build.1" {
		t.Fatalf("--version v2.0.0+build.1 matching tag failed: res=%+v err=%v", res, err)
	}
	if raw, _ := os.ReadFile(exePath); string(raw) != "build-1-binary" {
		t.Fatalf("expected build-1-binary, got %q", string(raw))
	}
}

func assertBuildMetadataStagedVerifier(t *testing.T, ctx context.Context) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	dir := t.TempDir()
	writeStub := func(name, ver string) string {
		p := filepath.Join(dir, name)
		body := "#!/bin/sh\necho '{\"version\":\"" + ver + "\",\"commit\":\"abc\",\"build_time\":\"now\",\"go_version\":\"go1.27\"}'\n"
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatalf("WriteFile(%s): %v", name, err)
		}
		return p
	}
	wrongBuild := writeStub("stub-build2", "v2.0.0+build.2")
	if err := defaultVerifyStagedBinary(ctx, wrongBuild, "v2.0.0+build.1"); !errors.Is(err, ErrBinaryVerificationFailed) {
		t.Fatalf("staged binary v2.0.0+build.2 vs want v2.0.0+build.1: got %v, want ErrBinaryVerificationFailed", err)
	}
	noBuild := writeStub("stub-nobuild", "v2.0.0")
	if err := defaultVerifyStagedBinary(ctx, noBuild, "v2.0.0+build.1"); !errors.Is(err, ErrBinaryVerificationFailed) {
		t.Fatalf("staged binary v2.0.0 vs want v2.0.0+build.1: got %v, want ErrBinaryVerificationFailed", err)
	}
	exactBuild := writeStub("stub-build1", "v2.0.0+build.1")
	if err := defaultVerifyStagedBinary(ctx, exactBuild, "v2.0.0+build.1"); err != nil {
		t.Fatalf("staged binary v2.0.0+build.1 vs want v2.0.0+build.1 failed: %v", err)
	}
}

func TestUpgrader_GitDescribeAndDevVersionComparisonAndGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertDevVersionCheckMatrix(t, ctx)
	assertGitDescribeDevGuardAndOverrides(t, ctx)
}

func assertDevVersionCheckMatrix(t *testing.T, ctx context.Context) {
	t.Helper()
	cases := []struct {
		name        string
		curVer      string
		curCommit   string
		latestTag   string
		explicit    string
		wantAvail   bool
		wantGuarded bool
	}{
		{"git_describe_ahead_same_release", "v0.17.0-4-g81f2dcb9", "81f2dcb9", "v0.17.0", "", false, true},
		{"git_describe_ahead_older_release", "v0.17.0-4-g81f2dcb9", "81f2dcb9", "v0.16.9", "", false, true},
		{"git_describe_ahead_newer_release", "v0.17.0-4-g81f2dcb9", "81f2dcb9", "v0.17.1", "", true, true},
		{"git_describe_explicit_pin_base", "v0.17.0-4-g81f2dcb9", "81f2dcb9", "v0.17.0", "v0.17.0", true, false},
		{"git_describe_dirty_same_release", "v0.17.0-4-g81f2dcb9-dirty", "81f2dcb9", "v0.17.0", "", false, true},
		{"git_describe_dirty_newer_release", "v0.17.0-4-g81f2dcb9-dirty", "81f2dcb9", "v0.17.1", "", true, true},
		{"git_describe_prerelease_same_rc", "v0.17.0-rc.1-4-g81f2dcb9", "81f2dcb9", "v0.17.0-rc.1", "", false, true},
		{"git_describe_prerelease_to_final", "v0.17.0-rc.1-4-g81f2dcb9", "81f2dcb9", "v0.17.0", "", true, true},
		{"tag_dirty_same_release", "v0.17.0-dirty", "81f2dcb9", "v0.17.0", "", false, true},
		{"tag_dirty_newer_release", "v0.17.0-dirty", "81f2dcb9", "v0.17.1", "", true, true},
		{"tag_plus_dirty_same_release", "v0.17.0+dirty", "81f2dcb9", "v0.17.0", "", false, true},
		{"clean_tag_dirty_commit_same", "v0.17.0", "81f2dcb9-dirty", "v0.17.0", "", false, true},
		{"clean_tag_dirty_commit_newer", "v0.17.0", "81f2dcb9-dirty", "v0.17.1", "", true, true},
		{"go_pseudo_after_tag_same", "v0.17.1-0.20261211075303-81f2dcb91234", "81f2dcb9", "v0.17.0", "", false, true},
		{"go_pseudo_after_tag_newer", "v0.17.1-0.20261211075303-81f2dcb91234", "81f2dcb9", "v0.17.1", "", true, true},
		{"unversioned_dev_check_available", "dev", "unknown", "v0.17.0", "", true, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := startMockGitHubServer(t, runtime.GOOS, runtime.GOARCH, mockReleaseSpec{
				tag:        tc.latestTag,
				cliPayload: []byte("release-" + tc.latestTag),
			})
			defer srv.srv.Close()

			u, _, _ := newTestHarness(t, tc.curVer, srv, "", nil)
			u.currentCommit = tc.curCommit

			chkRes, err := u.Run(ctx, Request{CheckOnly: true, Version: tc.explicit})
			if err != nil {
				t.Fatalf("CheckOnly failed: %v", err)
			}
			if chkRes.Action != ActionCheck || chkRes.UpdateAvailable != tc.wantAvail {
				t.Fatalf("CheckOnly(%s -> %s, explicit=%q): got action=%q update_available=%v, want %v",
					tc.curVer, tc.latestTag, tc.explicit, chkRes.Action, chkRes.UpdateAvailable, tc.wantAvail)
			}
			if tc.wantGuarded {
				before := srv.requests.Load()
				if _, err := u.Run(ctx, Request{}); !errors.Is(err, ErrDevBuildGuard) {
					t.Fatalf("expected ErrDevBuildGuard for %s (commit=%s), got %v", tc.curVer, tc.curCommit, err)
				}
				if srv.requests.Load() != before {
					t.Fatalf("expected 0 HTTP requests on ErrDevBuildGuard, got %d", srv.requests.Load()-before)
				}
			}
		})
	}
}

func assertGitDescribeDevGuardAndOverrides(t *testing.T, ctx context.Context) {
	t.Helper()
	srv := startMockGitHubServer(t, runtime.GOOS, runtime.GOARCH, mockReleaseSpec{
		tag:        "v0.17.0",
		cliPayload: []byte("official-v0.17.0"),
	})
	defer srv.srv.Close()

	t.Run("explicit_version_switches_git_describe_to_base_release", func(t *testing.T) {
		u, exePath, _ := newTestHarness(t, "v0.17.0-4-g81f2dcb9", srv, "", nil)
		res, err := u.Run(ctx, Request{Version: "v0.17.0"})
		if err != nil || res.Action != ActionUpgraded || res.TargetVersion != "v0.17.0" {
			t.Fatalf("explicit --version v0.17.0 from git-describe failed: res=%+v err=%v", res, err)
		}
		if raw, _ := os.ReadFile(exePath); string(raw) != "official-v0.17.0" {
			t.Fatalf("expected official-v0.17.0 payload, got %q", string(raw))
		}
	})

	t.Run("force_reinstalls_release_from_git_describe", func(t *testing.T) {
		u, exePath, _ := newTestHarness(t, "v0.17.0-4-g81f2dcb9", srv, "", nil)
		res, err := u.Run(ctx, Request{Force: true})
		if err != nil || res.Action != ActionUpgraded || res.TargetVersion != "v0.17.0" || res.UpdateAvailable {
			t.Fatalf("--force from git-describe failed: res=%+v err=%v", res, err)
		}
		if raw, _ := os.ReadFile(exePath); string(raw) != "official-v0.17.0" {
			t.Fatalf("expected official-v0.17.0 payload, got %q", string(raw))
		}
	})
}

func TestUpdater_RejectsUnicodeCaseFoldHostAndSchemeBypass(t *testing.T) {
	allowed := buildAllowedRedirectHosts("https://xops.example.com", []string{"k8s.local"})
	for _, badURL := range []string{
		"https://g\u0130thub.com/owner/repo",
		"https://ap\u0130.github.com/repos/owner/repo",
		"https://objects.g\u0130thubusercontent.com/asset",
		"https://\u212a8s.local/asset",
	} {
		if _, err := parseAllowedHTTPSURL(badURL, allowed); !errors.Is(err, ErrInvalidRelease) {
			t.Fatalf("parseAllowedHTTPSURL(%q) = %v, want ErrInvalidRelease", badURL, err)
		}
		u, err := url.Parse(badURL)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", badURL, err)
		}
		req := &http.Request{URL: u, Header: make(http.Header)}
		if err := validateRedirect(req, nil, allowed); !errors.Is(err, ErrInvalidRelease) {
			t.Fatalf("validateRedirect(%q) = %v, want ErrInvalidRelease", badURL, err)
		}
	}
	badSchemeReq := &http.Request{
		URL:    &url.URL{Scheme: "http\u017f", Host: "github.com", Path: "/x"},
		Header: make(http.Header),
	}
	if err := validateRedirect(badSchemeReq, nil, allowed); !errors.Is(err, ErrInvalidRelease) {
		t.Fatalf("validateRedirect(http\\u017f) = %v, want ErrInvalidRelease", err)
	}
	originReq := &http.Request{URL: &url.URL{Scheme: "https", Host: "xops.example.com"}}
	if !redirectLeftOriginHost("xop\u017f.example.com", []*http.Request{originReq}) {
		t.Fatal("redirectLeftOriginHost must treat U+017F lookalike as cross-origin")
	}
	originKReq := &http.Request{URL: &url.URL{Scheme: "https", Host: "k8s.local"}}
	if !redirectLeftOriginHost("\u212a8s.local", []*http.Request{originKReq}) {
		t.Fatal("redirectLeftOriginHost must treat U+212A Kelvin lookalike as cross-origin")
	}
}
