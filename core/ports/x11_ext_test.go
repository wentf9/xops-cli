package ports_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestX11ForwardSpecValidationNormalizationAndEquality(t *testing.T) {
	var zero ports.X11ForwardSpec
	if zero.IsValid() || !zero.IsZero() || zero.Trusted() || zero.Strict() ||
		zero.Timeout().Std() != 0 || zero.Display().IsSome() || zero.XAuthority().IsSome() ||
		zero.XAuthLocation().IsSome() || zero.Equal(zero) {
		t.Fatalf("zero X11ForwardSpec must fail closed: %+v", zero)
	}

	xauthPath, err := pathalg.ParseLocalSourcePath("/home/alice/.Xauthority")
	if err != nil {
		t.Fatalf("ParseLocalSourcePath: %v", err)
	}
	xauthBin, err := option.ParseXAuthLocation("/opt/X11/bin/xauth")
	if err != nil {
		t.Fatalf("ParseXAuthLocation: %v", err)
	}

	untrusted, err := ports.NewX11ForwardSpec(ports.X11ForwardSpecInput{
		Trusted:       false,
		Strict:        true,
		Timeout:       algebraic.FromStdDuration(20 * time.Minute),
		Display:       algebraic.Some(" :0.0 "),
		XAuthority:    algebraic.Some(xauthPath),
		XAuthLocation: algebraic.Some(xauthBin),
	})
	if err != nil || !untrusted.IsValid() || untrusted.IsZero() {
		t.Fatalf("NewX11ForwardSpec(untrusted) failed: (%+v, %v)", untrusted, err)
	}
	if untrusted.Trusted() || !untrusted.Strict() || untrusted.Timeout().Std() != 20*time.Minute {
		t.Fatalf("untrusted X11ForwardSpec flags/timeout mismatch: %+v", untrusted)
	}
	if disp, ok := untrusted.Display().Get(); !ok || disp != ":0.0" {
		t.Fatalf("Display trim mismatch: (%q, %v)", disp, ok)
	}
	if gotXA, ok := untrusted.XAuthority().Get(); !ok || !gotXA.Equal(xauthPath) {
		t.Fatalf("XAuthority mismatch: (%v, %v)", gotXA, ok)
	}
	if gotXL, ok := untrusted.XAuthLocation().Get(); !ok || !gotXL.Equal(xauthBin) {
		t.Fatalf("XAuthLocation mismatch: (%v, %v)", gotXL, ok)
	}

	trusted, err := ports.NewX11ForwardSpec(ports.X11ForwardSpecInput{
		Trusted: true,
		Strict:  false,
		Timeout: algebraic.FromStdDuration(20 * time.Minute),
		Display: algebraic.Some("localhost:10.0"),
	})
	if err != nil || !trusted.IsValid() || !trusted.Trusted() || trusted.Strict() || trusted.Timeout().Std() != 0 {
		t.Fatalf("trusted X11ForwardSpec must normalize timeout to 0: (%+v, %v)", trusted, err)
	}
	trustedZeroTo, err := ports.NewX11ForwardSpec(ports.X11ForwardSpecInput{
		Trusted: true,
		Strict:  false,
		Timeout: algebraic.ZeroDuration(),
		Display: algebraic.Some("localhost:10.0"),
	})
	if err != nil || !trusted.Equal(trustedZeroTo) || trusted.Equal(untrusted) || !untrusted.Equal(untrusted) {
		t.Fatalf("X11ForwardSpec.Equal semantics mismatch: err=%v", err)
	}

	streams := ports.ExecStreams{ForwardX11: algebraic.Some(untrusted)}
	if got, ok := streams.ForwardX11.Get(); !ok || !got.Equal(untrusted) {
		t.Fatal("ExecStreams.ForwardX11 wiring mismatch")
	}

	assertX11ForwardSpecInvalidInputs(t)
}

func assertX11ForwardSpecInvalidInputs(t *testing.T) {
	t.Helper()
	var (
		zeroXA pathalg.LocalSourcePath
		zeroXL option.XAuthLocationSpec
	)
	badCases := []struct {
		name string
		in   ports.X11ForwardSpecInput
	}{
		{"negative timeout", ports.X11ForwardSpecInput{Timeout: algebraic.FromStdDuration(-time.Second)}},
		{"negative timeout even when trusted", ports.X11ForwardSpecInput{Trusted: true, Timeout: algebraic.FromStdDuration(-time.Second)}},
		{"subsecond timeout", ports.X11ForwardSpecInput{Timeout: algebraic.FromStdDuration(500 * time.Millisecond)}},
		{"exceeds max timeout", ports.X11ForwardSpecInput{Timeout: algebraic.FromStdDuration(option.MaxForwardX11Timeout + time.Second)}},
		{"empty display", ports.X11ForwardSpecInput{Display: algebraic.Some("")}},
		{"whitespace display", ports.X11ForwardSpecInput{Display: algebraic.Some("   ")}},
		{"control char display", ports.X11ForwardSpecInput{Display: algebraic.Some(":0\n")}},
		{"bidi display", ports.X11ForwardSpecInput{Display: algebraic.Some(":0\u202e")}},
		{"oversized display", ports.X11ForwardSpecInput{Display: algebraic.Some(strings.Repeat("a", 513))}},
		{"zero xauthority", ports.X11ForwardSpecInput{XAuthority: algebraic.Some(zeroXA)}},
		{"zero xauth_location", ports.X11ForwardSpecInput{XAuthLocation: algebraic.Some(zeroXL)}},
	}
	for _, tc := range badCases {
		if _, err := ports.NewX11ForwardSpec(tc.in); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("NewX11ForwardSpec(%s) expected ErrInvalidArgument, got %v", tc.name, err)
		}
	}
}
