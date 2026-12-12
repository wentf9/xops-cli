package x11

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"go.uber.org/goleak"
)

type stubEnv struct {
	vals    map[string]string
	host    string
	user    string
	homeDir string
	idErr   error
}

func (e stubEnv) LookupEnv(key string) (string, bool) {
	v, ok := e.vals[key]
	return v, ok
}

func (e stubEnv) Environ() map[string]string {
	return maps.Clone(e.vals)
}

func (e stubEnv) LookupLocalIdentity() (ports.LocalIdentityInfo, error) {
	if e.idErr != nil {
		return algebraic.Zero[ports.LocalIdentityInfo](), e.idErr
	}
	host, user, home := e.host, e.user, e.homeDir
	if host == "" {
		host = "test-workstation"
	}
	if user == "" {
		user = "ops"
	}
	if home == "" {
		home = "/home/ops"
	}
	return ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: host,
		LocalUser: user,
		HomeDir:   home,
	})
}

type memReadFS struct {
	files map[string][]byte
	errs  map[string]error
}

func (m memReadFS) WithOperatorRead(
	ctx context.Context,
	p pathalg.LocalSourcePath,
	_ pathalg.SymlinkPolicy,
	fn func(r ports.BoundedReadHandle, size int64) error,
) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err, has := m.errs[p.String()]; has {
		return err
	}
	raw, ok := m.files[p.String()]
	if !ok {
		return ports.ErrNotFound
	}
	return fn(bytes.NewReader(raw), int64(len(raw)))
}

type stubProcess struct {
	mu    sync.Mutex
	calls []ports.ProcessSpec
	runFn func(ctx context.Context, spec ports.ProcessSpec) (ports.ProcessResult, error)
}

func (p *stubProcess) Run(ctx context.Context, spec ports.ProcessSpec, _ io.Reader) (ports.ProcessResult, error) {
	p.mu.Lock()
	p.calls = append(p.calls, spec)
	fn := p.runFn
	p.mu.Unlock()
	if fn != nil {
		return fn(ctx, spec)
	}
	return ports.NewProcessResult(ports.ProcessResultSpec{ExitStatus: execution.NewExitCode(0)})
}

func (p *stubProcess) RunInteractive(context.Context, ports.ProcessSpec, ports.InteractiveProcessIO) (execution.ExitStatus, error) {
	return nil, ports.ErrUnsupported
}

func (p *stubProcess) DialStdio(context.Context, ports.ProcessSpec) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}

func (p *stubProcess) recordedCalls() []ports.ProcessSpec {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.calls)
}

func mustNewX11Spec(t *testing.T, in ports.X11ForwardSpecInput) ports.X11ForwardSpec {
	t.Helper()
	spec, err := ports.NewX11ForwardSpec(in)
	if err != nil {
		t.Fatalf("NewX11ForwardSpec(%+v): %v", in, err)
	}
	return spec
}

func TestSystemX11ForwardConstructorAndZeroValueFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var zero SystemX11Forward
	validSpec := mustNewX11Spec(t, ports.X11ForwardSpecInput{Trusted: true, Display: algebraic.Some(":0")})
	if _, err := zero.PrepareX11(ctx, validSpec); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("zero SystemX11Forward expected ErrInvalidArgument, got %v", err)
	}
	var zeroBinding systemX11Binding
	if zeroBinding.HasRealAuth() || zeroBinding.AuthProtocol() != "" || zeroBinding.ScreenNumber() != 0 {
		t.Fatal("zero systemX11Binding must fail closed")
	}
	if err := zeroBinding.WithRealAuthData(func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("zero binding WithRealAuthData expected ErrInvalidArgument, got %v", err)
	}
	if _, err := zeroBinding.DialDisplay(ctx); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("zero binding DialDisplay expected ErrInvalidArgument, got %v", err)
	}

	if _, err := NewSystemX11Forward(Spec{
		StateDir: algebraic.Some(algebraic.Zero[pathalg.LocalDir]()),
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("invalid StateDir expected ErrInvalidArgument, got %v", err)
	}

	fwd, err := NewSystemX11Forward(Spec{Env: stubEnv{}})
	if err != nil {
		t.Fatal(err)
	}
	var nilCtx context.Context
	if _, err := fwd.PrepareX11(nilCtx, validSpec); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx expected ErrNilContext, got %v", err)
	}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := fwd.PrepareX11(canceledCtx, validSpec); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx expected context.Canceled, got %v", err)
	}
	if _, err := fwd.PrepareX11(ctx, algebraic.Zero[ports.X11ForwardSpec]()); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("invalid X11ForwardSpec expected ErrInvalidArgument, got %v", err)
	}

	// Missing DISPLAY produces bilingual KeyUCSessForwardX11NoDisplay.
	noDispSpec := mustNewX11Spec(t, ports.X11ForwardSpecInput{Trusted: true})
	_, err = fwd.PrepareX11(ctx, noDispSpec)
	if !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("missing DISPLAY expected ErrInvalidArgument, got %v", err)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != domi18n.KeyUCSessForwardX11NoDisplay {
		t.Fatalf("missing DISPLAY ErrorID = (%q, %v), want %q", id, ok, domi18n.KeyUCSessForwardX11NoDisplay)
	}
}

func TestTrustedModeEnvXAuthorityAndCorruptFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// $XAUTHORITY with ~/ expansion works via EnvPort + OperatorReadFS.
	cookie := bytes.Repeat([]byte{0xc3}, 16)
	raw := encodeTestXAuthEntry(xauthFamilyLocal, []byte("envhost"), []byte("2"), []byte(x11AuthProtoMIT), cookie)
	fwd, err := NewSystemX11Forward(Spec{
		Env: stubEnv{
			host:    "envhost",
			homeDir: "/home/alice",
			vals: map[string]string{
				"DISPLAY":    ":2",
				"XAUTHORITY": "~/.custom_xauth",
			},
		},
		ReadFS: memReadFS{files: map[string][]byte{"/home/alice/.custom_xauth": raw}},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := mustNewX11Spec(t, ports.X11ForwardSpecInput{Trusted: true})
	b, err := fwd.PrepareX11(ctx, req)
	if err != nil {
		t.Fatalf("PrepareX11($XAUTHORITY tilde): %v", err)
	}
	defer func() { _ = b.Close() }()
	if !b.HasRealAuth() {
		t.Fatal("expected cookie from $XAUTHORITY tilde path")
	}
	if err := b.WithRealAuthData(func(box *secret.SecretBox) error {
		return secret.WithBytes(bytes.Clone(cookie), func(want *secret.SecretBox) error {
			if !box.Equal(want) {
				return errors.New("mismatch")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}

	// Corrupt .Xauthority fails closed with ErrCorruptData.
	fwdCorrupt, err := NewSystemX11Forward(Spec{
		Env:    stubEnv{host: "envhost", homeDir: "/home/alice", vals: map[string]string{"DISPLAY": ":2"}},
		ReadFS: memReadFS{files: map[string][]byte{"/home/alice/.Xauthority": {0x01, 0x00, 0x00, 0x05}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fwdCorrupt.PrepareX11(ctx, req); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("corrupt .Xauthority expected ErrCorruptData, got %v", err)
	}
}

func TestTrustedModePureGoXAuthFallbackAndNoAuth(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// 1. Pure-Go .Xauthority match does NOT spawn xauth.
	cookie1 := bytes.Repeat([]byte{0x42}, 16)
	raw1 := encodeTestXAuthEntry(xauthFamilyLocal, []byte("myhost"), []byte("0"), []byte(x11AuthProtoMIT), cookie1)
	proc1 := &stubProcess{}
	fwd1, err := NewSystemX11Forward(Spec{
		Env:     stubEnv{host: "myhost", homeDir: "/home/ops", vals: map[string]string{"DISPLAY": ":0.1"}},
		Process: proc1,
		ReadFS:  memReadFS{files: map[string][]byte{"/home/ops/.Xauthority": raw1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	trustedReq := mustNewX11Spec(t, ports.X11ForwardSpecInput{Trusted: true})
	b1, err := fwd1.PrepareX11(ctx, trustedReq)
	if err != nil {
		t.Fatalf("trusted pure-Go PrepareX11 failed: %v", err)
	}
	defer func() { _ = b1.Close() }()
	if len(proc1.recordedCalls()) != 0 {
		t.Fatalf("pure-Go match should not invoke xauth, got %d calls", len(proc1.recordedCalls()))
	}
	if !b1.HasRealAuth() || b1.AuthProtocol() != x11AuthProtoMIT || b1.ScreenNumber() != 1 {
		t.Fatalf("unexpected b1 state: has=%v proto=%q scr=%d", b1.HasRealAuth(), b1.AuthProtocol(), b1.ScreenNumber())
	}
	if err := b1.WithRealAuthData(func(box *secret.SecretBox) error {
		return secret.WithBytes(bytes.Clone(cookie1), func(want *secret.SecretBox) error {
			if !box.Equal(want) {
				return errors.New("mismatch")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Fallback to `xauth -f <path> list <display>` when pure-Go .Xauthority has no matching entry.
	cookie2 := bytes.Repeat([]byte{0x7f}, 16)
	xaPath, err := pathalg.ParseLocalSourcePath("/tmp/custom.Xauthority")
	if err != nil {
		t.Fatal(err)
	}
	proc2 := &stubProcess{
		runFn: func(_ context.Context, spec ports.ProcessSpec) (ports.ProcessResult, error) {
			wantArgs := []string{"-f", filepath.FromSlash("/tmp/custom.Xauthority"), "list", "xserv.lan:5"}
			if !slices.Equal(spec.Args(), wantArgs) {
				return algebraic.Zero[ports.ProcessResult](), fmt.Errorf("args=%v want=%v", spec.Args(), wantArgs)
			}
			line := fmt.Sprintf("xserv.lan:5  MIT-MAGIC-COOKIE-1  %s\n", hex.EncodeToString(cookie2))
			return ports.NewProcessResult(ports.ProcessResultSpec{
				ExitStatus: execution.NewExitCode(0),
				Stdout:     []byte(line),
			})
		},
	}
	fwd2, err := NewSystemX11Forward(Spec{
		Env:     stubEnv{host: "myhost", homeDir: "/home/ops"},
		Process: proc2,
		ReadFS:  memReadFS{files: map[string][]byte{"/tmp/custom.Xauthority": nil}},
	})
	if err != nil {
		t.Fatal(err)
	}
	fwd2.lookPath = func(string) (string, error) { return "/usr/bin/xauth", nil }
	req2 := mustNewX11Spec(t, ports.X11ForwardSpecInput{
		Trusted:    true,
		Display:    algebraic.Some("xserv.lan:5"),
		XAuthority: algebraic.Some(xaPath),
	})
	b2, err := fwd2.PrepareX11(ctx, req2)
	if err != nil {
		t.Fatalf("trusted xauth list fallback failed: %v", err)
	}
	defer func() { _ = b2.Close() }()
	if !b2.HasRealAuth() || b2.AuthProtocol() != x11AuthProtoMIT {
		t.Fatalf("expected cookie from xauth list fallback: has=%v proto=%q", b2.HasRealAuth(), b2.AuthProtocol())
	}
	if err := b2.WithRealAuthData(func(box *secret.SecretBox) error {
		return secret.WithBytes(bytes.Clone(cookie2), func(want *secret.SecretBox) error {
			if !box.Equal(want) {
				return errors.New("mismatch")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}

	// 3. No-auth trusted mode (e.g. xhost +local: / VcXsrv -ac) when neither .Xauthority nor xauth provides a cookie.
	fwd3, err := NewSystemX11Forward(Spec{
		Env:    stubEnv{host: "myhost", homeDir: "/home/ops", vals: map[string]string{"DISPLAY": ":0"}},
		ReadFS: memReadFS{},
	})
	if err != nil {
		t.Fatal(err)
	}
	fwd3.lookPath = func(string) (string, error) { return "", errors.New("no xauth") }
	b3, err := fwd3.PrepareX11(ctx, trustedReq)
	if err != nil {
		t.Fatalf("trusted no-auth PrepareX11 failed: %v", err)
	}
	defer func() { _ = b3.Close() }()
	if b3.HasRealAuth() || b3.AuthProtocol() != "" {
		t.Fatalf("expected no-auth binding, got has=%v proto=%q", b3.HasRealAuth(), b3.AuthProtocol())
	}
	if err := b3.WithRealAuthData(func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("no-auth WithRealAuthData expected ErrSecretNotFound, got %v", err)
	}
}

func TestBindingDialTCPAndConcurrentCloseRace(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// Allocate a loopback TCP listener on port >= 6000 so DISPLAY=127.0.0.1:<port-6000> maps to it.
	ln, dispNum := listenTCPDisplayPort(t)
	defer func() { _ = ln.Close() }()

	acceptN, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := acceptN.Go(func(context.Context) error {
		conn, aErr := ln.Accept()
		if aErr != nil {
			return nil
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte("x11-ok"))
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	cookie := bytes.Repeat([]byte{0x99}, 16)
	ip4 := [4]byte{127, 0, 0, 1}
	rawAuth := encodeTestXAuthEntry(xauthFamilyInternet, ip4[:], []byte(strconv.Itoa(int(dispNum))), []byte(x11AuthProtoMIT), cookie)
	fwd, err := NewSystemX11Forward(Spec{
		Env:    stubEnv{homeDir: "/home/ops"},
		ReadFS: memReadFS{files: map[string][]byte{"/home/ops/.Xauthority": rawAuth}},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := mustNewX11Spec(t, ports.X11ForwardSpecInput{
		Trusted: true,
		Display: algebraic.Some(fmt.Sprintf("127.0.0.1:%d.3", dispNum)),
	})
	binding, err := fwd.PrepareX11(ctx, req)
	if err != nil {
		t.Fatalf("PrepareX11(tcp): %v", err)
	}
	if binding.ScreenNumber() != 3 {
		t.Fatalf("ScreenNumber = %d, want 3", binding.ScreenNumber())
	}

	conn, err := binding.DialDisplay(ctx)
	if err != nil {
		t.Fatalf("DialDisplay(tcp): %v", err)
	}
	buf, err := io.ReadAll(conn)
	_ = conn.Close()
	_ = acceptN.Close()
	if err != nil || string(buf) != "x11-ok" {
		t.Fatalf("DialDisplay read = (%q, %v), want x11-ok", string(buf), err)
	}

	if err := binding.WithRealAuthData(nil); !errors.Is(err, ports.ErrNilCallback) {
		t.Fatalf("WithRealAuthData(nil) expected ErrNilCallback, got %v", err)
	}

	runBindingConcurrentCloseRace(t, ctx, binding)
}

func runBindingConcurrentCloseRace(t *testing.T, ctx context.Context, binding ports.X11SessionBinding) {
	t.Helper()
	raceN, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	for i := range 24 {
		idx := i
		if err := raceN.Go(func(context.Context) error {
			<-start
			return exerciseBindingReader(binding, idx)
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := raceN.Go(func(context.Context) error {
		<-start
		for range 5 {
			_ = binding.Close()
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	close(start)
	if err := raceN.Wait(); err != nil {
		t.Fatalf("concurrent race workers failed: %v", err)
	}
	assertClosedBindingFailClosed(t, ctx, binding)
}

func exerciseBindingReader(binding ports.X11SessionBinding, idx int) error {
	for range 20 {
		_ = binding.HasRealAuth()
		_ = binding.AuthProtocol()
		_ = binding.ScreenNumber()
		cbErr := binding.WithRealAuthData(func(box *secret.SecretBox) error {
			if !box.IsValid() {
				return errors.New("invalid box inside WithRealAuthData")
			}
			return nil
		})
		if cbErr != nil && !errors.Is(cbErr, ports.ErrHandleExpired) {
			return fmt.Errorf("worker %d unexpected error: %w", idx, cbErr)
		}
	}
	return nil
}

func assertClosedBindingFailClosed(t *testing.T, ctx context.Context, binding ports.X11SessionBinding) {
	t.Helper()
	if err := binding.Close(); err != nil {
		t.Fatalf("second Close() error: %v", err)
	}
	if binding.HasRealAuth() || binding.AuthProtocol() != "" {
		t.Fatalf("closed binding must report no auth: has=%v proto=%q", binding.HasRealAuth(), binding.AuthProtocol())
	}
	if err := binding.WithRealAuthData(func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("closed WithRealAuthData expected ErrHandleExpired, got %v", err)
	}
	if _, err := binding.DialDisplay(ctx); !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("closed DialDisplay expected ErrHandleExpired, got %v", err)
	}
}

func listenTCPDisplayPort(t *testing.T) (net.Listener, uint32) {
	t.Helper()
	for disp := uint32(100); disp < 500; disp++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", x11TCPBasePort+disp))
		if err == nil {
			return ln, disp
		}
	}
	t.Fatal("failed to allocate loopback TCP port in X11 display range")
	return nil, 0
}
