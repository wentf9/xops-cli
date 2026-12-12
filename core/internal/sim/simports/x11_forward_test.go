package simports_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sim/simports"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestX11Forward_LifecycleAndFaults(t *testing.T) {
	ctx := context.Background()
	x11 := simports.NewX11Forward(nil)
	wantCookie := []byte{0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf}
	x11.SetScreenNumber(2)
	x11.SetRealCookie(wantCookie)

	spec, err := ports.NewX11ForwardSpec(ports.X11ForwardSpecInput{
		Trusted: true,
		Strict:  true,
		Display: algebraic.Some(":0.2"),
	})
	if err != nil {
		t.Fatalf("NewX11ForwardSpec: %v", err)
	}
	binding, err := x11.PrepareX11(ctx, spec)
	if err != nil {
		t.Fatalf("PrepareX11: %v", err)
	}
	if binding.ScreenNumber() != 2 || binding.AuthProtocol() != "MIT-MAGIC-COOKIE-1" || !binding.HasRealAuth() {
		t.Fatalf("unexpected binding metadata: screen=%d proto=%q hasAuth=%v", binding.ScreenNumber(), binding.AuthProtocol(), binding.HasRealAuth())
	}
	if x11.ActiveBindings() != 1 || len(x11.PrepareCalls()) != 1 {
		t.Fatalf("unexpected tracking counts: active=%d calls=%d", x11.ActiveBindings(), len(x11.PrepareCalls()))
	}

	var matched bool
	if err := binding.WithRealAuthData(func(box *secret.SecretBox) error {
		return secret.WithBytes(bytes.Clone(wantCookie), func(want *secret.SecretBox) error {
			matched = box.Equal(want)
			return nil
		})
	}); err != nil || !matched {
		t.Fatalf("WithRealAuthData mismatch: matched=%v err=%v", matched, err)
	}

	var dialedSpec ports.X11ForwardSpec
	x11.SetDialHandler(func(_ context.Context, sp ports.X11ForwardSpec) (net.Conn, error) {
		dialedSpec = sp
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	})
	conn, err := binding.DialDisplay(ctx)
	if err != nil {
		t.Fatalf("DialDisplay: %v", err)
	}
	_ = conn.Close()
	if !dialedSpec.Equal(spec) || x11.DialCount() != 1 {
		t.Fatalf("unexpected dial tracking: count=%d spec=%v", x11.DialCount(), dialedSpec)
	}

	if err := binding.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := binding.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if x11.ActiveBindings() != 0 || binding.HasRealAuth() {
		t.Fatalf("binding should be released and wiped after Close: active=%d hasAuth=%v", x11.ActiveBindings(), binding.HasRealAuth())
	}
	if err := binding.WithRealAuthData(func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("WithRealAuthData after Close = %v, want ErrClosed", err)
	}
	if _, err := binding.DialDisplay(ctx); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("DialDisplay after Close = %v, want ErrClosed", err)
	}
}

func TestX11Forward_UntrustedErrorAndZeroValueFailClosed(t *testing.T) {
	ctx := context.Background()
	var zero simports.X11Forward
	spec, err := ports.NewX11ForwardSpec(ports.X11ForwardSpecInput{
		Trusted: false,
		Timeout: algebraic.FromStdDuration(20 * time.Minute),
	})
	if err != nil {
		t.Fatalf("NewX11ForwardSpec: %v", err)
	}
	if _, err := zero.PrepareX11(ctx, spec); !errors.Is(err, simports.ErrSimNotInitialized) {
		t.Fatalf("zero PrepareX11 = %v, want ErrSimNotInitialized", err)
	}

	x11 := simports.NewX11Forward(nil)
	x11.SetUntrustedError(ports.ErrUnsupported)
	if _, err := x11.PrepareX11(ctx, spec); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("untrusted PrepareX11 = %v, want ErrUnsupported", err)
	}

	trustedSpec, err := ports.NewX11ForwardSpec(ports.X11ForwardSpecInput{Trusted: true})
	if err != nil {
		t.Fatalf("NewX11ForwardSpec trusted: %v", err)
	}
	x11.SetRealCookie(nil)
	binding, err := x11.PrepareX11(ctx, trustedSpec)
	if err != nil {
		t.Fatalf("trusted PrepareX11 without cookie: %v", err)
	}
	defer func() { _ = binding.Close() }()
	if binding.HasRealAuth() || binding.AuthProtocol() != "" {
		t.Fatalf("expected empty auth when real cookie cleared: hasAuth=%v proto=%q", binding.HasRealAuth(), binding.AuthProtocol())
	}
	if err := binding.WithRealAuthData(func(*secret.SecretBox) error { return nil }); !errors.Is(err, secret.ErrSecretInvalid) {
		t.Fatalf("WithRealAuthData without real auth = %v, want ErrSecretInvalid", err)
	}
}
