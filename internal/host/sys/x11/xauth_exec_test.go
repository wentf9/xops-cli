package x11

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.uber.org/goleak"
)

func TestResolveXAuthBinaryTildeAndDefaults(t *testing.T) {
	defer goleak.VerifyNone(t)

	env := stubEnv{homeDir: "/home/alice"}
	var seen []string
	look := func(name string) (string, error) {
		seen = append(seen, name)
		if name == "/opt/X11/bin/xauth" {
			return "/opt/X11/bin/xauth", nil
		}
		return "", errors.New("not found")
	}
	got, err := resolveXAuthBinary(algebraic.None[option.XAuthLocationSpec](), env, look)
	if err != nil || got != "/opt/X11/bin/xauth" {
		t.Fatalf("resolveXAuthBinary(default) = (%q, %v), want /opt/X11/bin/xauth", got, err)
	}
	wantProbed := []string{"xauth", "/usr/bin/xauth", "/usr/local/bin/xauth", "/opt/X11/bin/xauth"}
	if !slices.Equal(seen, wantProbed) {
		t.Fatalf("default probe order = %v, want %v", seen, wantProbed)
	}

	customTilde, err := option.ParseXAuthLocation("~/bin/custom-xauth")
	if err != nil {
		t.Fatal(err)
	}
	wantExpanded := filepath.FromSlash("/home/alice/bin/custom-xauth")
	var customSeen []string
	got, err = resolveXAuthBinary(algebraic.Some(customTilde), env, func(name string) (string, error) {
		customSeen = append(customSeen, name)
		if name == wantExpanded {
			return wantExpanded, nil
		}
		return "", errors.New("not found")
	})
	if err != nil || got != wantExpanded || !slices.Equal(customSeen, []string{wantExpanded}) {
		t.Fatalf("resolveXAuthBinary(tilde) = (%q, %v, seen=%v), want %q", got, err, customSeen, wantExpanded)
	}

	// Explicit custom XAuthLocation missing must fail closed (never fall back to /usr/bin/xauth).
	customAbs, err := option.ParseXAuthLocation("/custom/missing/xauth")
	if err != nil {
		t.Fatal(err)
	}
	var failSeen []string
	if _, err := resolveXAuthBinary(algebraic.Some(customAbs), env, func(name string) (string, error) {
		failSeen = append(failSeen, name)
		if name == "/usr/bin/xauth" {
			return "/usr/bin/xauth", nil
		}
		return "", errors.New("not found")
	}); err == nil {
		t.Fatal("missing explicit XAuthLocation must fail closed")
	}
	if !slices.Equal(failSeen, []string{"/custom/missing/xauth"}) {
		t.Fatalf("explicit missing XAuthLocation probed unexpected candidates: %v", failSeen)
	}
}

func TestUntrustedGenerateSuccessTimeoutZeroAndCleanup(t *testing.T) {
	defer goleak.VerifyNone(t)

	stateTmp := t.TempDir()
	stateDir, err := pathalg.ParseLocalDir(stateTmp)
	if err != nil {
		t.Fatal(err)
	}
	explicitXA, err := pathalg.ParseLocalSourcePath(filepath.Join(stateTmp, "operator.Xauthority"))
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name           string
		timeout        time.Duration
		wantTimeoutArg string
	}{
		{"timeout_zero_explicit", 0, "0"},
		{"timeout_20m_adds_60s_slack", 20 * time.Minute, "1260"},
		{"timeout_max_clamped", option.MaxForwardX11Timeout, strconv.FormatInt(int64(option.MaxForwardX11Timeout/time.Second), 10)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runUntrustedGenerateCase(t, stateDir, explicitXA, tc.timeout, tc.wantTimeoutArg)
		})
	}
}

func runUntrustedGenerateCase(
	t *testing.T,
	stateDir pathalg.LocalDir,
	explicitXA pathalg.LocalSourcePath,
	timeout time.Duration,
	wantTimeoutArg string,
) {
	t.Helper()
	wantCookie := bytes.Repeat([]byte{0xab}, 16)
	var createdTmpPath string
	proc := &stubProcess{
		runFn: func(ctx context.Context, spec ports.ProcessSpec) (ports.ProcessResult, error) {
			return handleStubXAuthGenerate(ctx, spec, explicitXA, wantTimeoutArg, wantCookie, &createdTmpPath)
		},
	}

	fwd, err := NewSystemX11Forward(Spec{
		Env:      stubEnv{host: "test-workstation"},
		Process:  proc,
		ScopedFS: osfs.NewScopedRootFS(),
		StateDir: algebraic.Some(stateDir),
		Entropy:  sys.NewCryptoEntropy(),
	})
	if err != nil {
		t.Fatal(err)
	}
	fwd.lookPath = func(name string) (string, error) {
		if name == "xauth" {
			return "/usr/bin/xauth", nil
		}
		return "", errors.New("not found")
	}

	req := mustNewX11Spec(t, ports.X11ForwardSpecInput{
		Trusted:    false,
		Strict:     true,
		Timeout:    algebraic.FromStdDuration(timeout),
		Display:    algebraic.Some(":10.2"),
		XAuthority: algebraic.Some(explicitXA),
	})
	binding, err := fwd.PrepareX11(context.Background(), req)
	if err != nil {
		t.Fatalf("PrepareX11(untrusted) failed: %v", err)
	}
	defer func() { _ = binding.Close() }()

	if binding.ScreenNumber() != 2 || binding.AuthProtocol() != x11AuthProtoMIT || !binding.HasRealAuth() {
		t.Fatalf("unexpected binding metadata: screen=%d proto=%q hasAuth=%v",
			binding.ScreenNumber(), binding.AuthProtocol(), binding.HasRealAuth())
	}
	if err := binding.WithRealAuthData(func(box *secret.SecretBox) error {
		return secret.WithBytes(bytes.Clone(wantCookie), func(wantBox *secret.SecretBox) error {
			if !box.Equal(wantBox) {
				return errors.New("generated cookie mismatch")
			}
			return nil
		})
	}); err != nil {
		t.Fatalf("WithRealAuthData mismatch: %v", err)
	}

	// Verify <tmpPath> and -c/-l/-n sidecar files were all cleaned up.
	for _, suf := range []string{"", "-c", "-l", "-n"} {
		if _, statErr := os.Stat(createdTmpPath + suf); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("temp file %q was not cleaned up (statErr=%v)", createdTmpPath+suf, statErr)
		}
	}
}

func handleStubXAuthGenerate(
	ctx context.Context,
	spec ports.ProcessSpec,
	explicitXA pathalg.LocalSourcePath,
	wantTimeoutArg string,
	wantCookie []byte,
	createdTmpPath *string,
) (ports.ProcessResult, error) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		return algebraic.Zero[ports.ProcessResult](), errors.New("expected 10s context deadline")
	}
	args := spec.Args()
	if len(args) != 8 || args[0] != "-f" || args[2] != "generate" ||
		args[3] != ":10.2" || args[4] != x11AuthProtoMIT || args[5] != "untrusted" ||
		args[6] != "timeout" || args[7] != wantTimeoutArg {
		return algebraic.Zero[ports.ProcessResult](), fmt.Errorf("unexpected args: %v", args)
	}
	envMap := spec.Env()
	if envMap["DISPLAY"] != ":10.2" || envMap["XAUTHORITY"] != filepath.FromSlash(explicitXA.String()) {
		return algebraic.Zero[ports.ProcessResult](), fmt.Errorf("unexpected env: %v", envMap)
	}
	*createdTmpPath = args[1]
	entry := encodeTestXAuthEntry(xauthFamilyLocal, []byte("test-workstation"), []byte("10"), []byte(x11AuthProtoMIT), wantCookie)
	if wErr := os.WriteFile(*createdTmpPath, entry, 0o600); wErr != nil {
		return algebraic.Zero[ports.ProcessResult](), wErr
	}
	for _, suf := range []string{"-c", "-l", "-n"} {
		if wErr := os.WriteFile(*createdTmpPath+suf, []byte("lock"), 0o600); wErr != nil {
			return algebraic.Zero[ports.ProcessResult](), wErr
		}
	}
	return ports.NewProcessResult(ports.ProcessResultSpec{ExitStatus: execution.NewExitCode(0)})
}

func TestUntrustedFailClosedNeverDowngradesToTrusted(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	enLoc := cat.For(domi18n.LocaleEn)
	zhLoc := cat.For(domi18n.LocaleZh)

	stateDir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Populate a VALID trusted ~/.Xauthority to prove untrusted mode NEVER falls back to it.
	trustedCookie := bytes.Repeat([]byte{0xde}, 16)
	trustedEntry := encodeTestXAuthEntry(xauthFamilyLocal, []byte("test-workstation"), []byte("0"), []byte(x11AuthProtoMIT), trustedCookie)
	readFS := memReadFS{files: map[string][]byte{"/home/ops/.Xauthority": trustedEntry}}

	failCases := []struct {
		name  string
		build func() *SystemX11Forward
	}{
		{
			name: "missing_state_dir",
			build: func() *SystemX11Forward {
				f, _ := NewSystemX11Forward(Spec{
					Env:      stubEnv{vals: map[string]string{"DISPLAY": ":0"}},
					ReadFS:   readFS,
					ScopedFS: osfs.NewScopedRootFS(),
				})
				return f
			},
		},
		{
			name: "missing_scoped_fs",
			build: func() *SystemX11Forward {
				f, _ := NewSystemX11Forward(Spec{
					Env:      stubEnv{vals: map[string]string{"DISPLAY": ":0"}},
					ReadFS:   readFS,
					StateDir: algebraic.Some(stateDir),
				})
				return f
			},
		},
		{
			name: "missing_xauth_binary",
			build: func() *SystemX11Forward {
				f, _ := NewSystemX11Forward(Spec{
					Env:      stubEnv{vals: map[string]string{"DISPLAY": ":0"}},
					ReadFS:   readFS,
					ScopedFS: osfs.NewScopedRootFS(),
					StateDir: algebraic.Some(stateDir),
				})
				f.lookPath = func(string) (string, error) { return "", errors.New("not found") }
				return f
			},
		},
		{
			name: "xauth_nonzero_exit",
			build: func() *SystemX11Forward {
				proc := &stubProcess{
					runFn: func(context.Context, ports.ProcessSpec) (ports.ProcessResult, error) {
						return ports.NewProcessResult(ports.ProcessResultSpec{
							ExitStatus: execution.NewExitCode(1),
							Stderr:     []byte("xauth: SECURITY extension not supported"),
						})
					},
				}
				f, _ := NewSystemX11Forward(Spec{
					Env:      stubEnv{vals: map[string]string{"DISPLAY": ":0"}},
					Process:  proc,
					ReadFS:   readFS,
					ScopedFS: osfs.NewScopedRootFS(),
					StateDir: algebraic.Some(stateDir),
				})
				f.lookPath = func(string) (string, error) { return "/usr/bin/xauth", nil }
				return f
			},
		},
		{
			name: "xauth_succeeds_but_writes_no_cookie",
			build: func() *SystemX11Forward {
				proc := &stubProcess{
					runFn: func(context.Context, ports.ProcessSpec) (ports.ProcessResult, error) {
						return ports.NewProcessResult(ports.ProcessResultSpec{ExitStatus: execution.NewExitCode(0)})
					},
				}
				f, _ := NewSystemX11Forward(Spec{
					Env:      stubEnv{vals: map[string]string{"DISPLAY": ":0"}},
					Process:  proc,
					ReadFS:   readFS,
					ScopedFS: osfs.NewScopedRootFS(),
					StateDir: algebraic.Some(stateDir),
				})
				f.lookPath = func(string) (string, error) { return "/usr/bin/xauth", nil }
				return f
			},
		},
	}

	req := mustNewX11Spec(t, ports.X11ForwardSpecInput{
		Trusted: false,
		Strict:  true,
		Timeout: algebraic.FromStdDuration(20 * time.Minute),
	})
	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.build()
			binding, err := f.PrepareX11(context.Background(), req)
			if binding != nil {
				_ = binding.Close()
				t.Fatalf("%s must not return a binding on untrusted failure", tc.name)
			}
			if !errors.Is(err, ports.ErrUnsupported) {
				t.Fatalf("%s error = %v, want ports.ErrUnsupported", tc.name, err)
			}
			if id, ok := domi18n.ErrorID(err); !ok || id != domi18n.KeyUCSessForwardX11UntrustedFailed {
				t.Fatalf("%s ErrorID = (%q, %v), want %q", tc.name, id, ok, domi18n.KeyUCSessForwardX11UntrustedFailed)
			}
			gotEn := enLoc.RenderError(err)
			gotZh := zhLoc.RenderError(err)
			if !strings.Contains(gotEn, "-Y") || strings.ContainsAny(gotEn, "{}") {
				t.Fatalf("%s EN message unexpected: %q", tc.name, gotEn)
			}
			if !strings.Contains(gotZh, "-Y") || strings.ContainsAny(gotZh, "{}") {
				t.Fatalf("%s ZH message unexpected: %q", tc.name, gotZh)
			}
		})
	}

	assertUntrustedFailureCleansTempFiles(t, stateDir, req)
}

func assertUntrustedFailureCleansTempFiles(t *testing.T, stateDir pathalg.LocalDir, req ports.X11ForwardSpec) {
	t.Helper()
	var failedTmpPath string
	failProc := &stubProcess{
		runFn: func(_ context.Context, spec ports.ProcessSpec) (ports.ProcessResult, error) {
			failedTmpPath = spec.Args()[1]
			for _, suf := range []string{"-c", "-l", "-n"} {
				_ = os.WriteFile(failedTmpPath+suf, []byte("lock"), 0o600)
			}
			return ports.NewProcessResult(ports.ProcessResultSpec{ExitStatus: execution.NewExitCode(1)})
		},
	}
	failFwd, err := NewSystemX11Forward(Spec{
		Env:      stubEnv{vals: map[string]string{"DISPLAY": ":0"}},
		Process:  failProc,
		ScopedFS: osfs.NewScopedRootFS(),
		StateDir: algebraic.Some(stateDir),
	})
	if err != nil {
		t.Fatal(err)
	}
	failFwd.lookPath = func(string) (string, error) { return "/usr/bin/xauth", nil }
	if _, err := failFwd.PrepareX11(context.Background(), req); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported on failing xauth, got %v", err)
	}
	if failedTmpPath == "" {
		t.Fatal("expected failing xauth to have received temp file path")
	}
	for _, suf := range []string{"", "-c", "-l", "-n"} {
		if _, statErr := os.Stat(failedTmpPath + suf); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("failed temp file %q was not cleaned up (statErr=%v)", failedTmpPath+suf, statErr)
		}
	}
}
