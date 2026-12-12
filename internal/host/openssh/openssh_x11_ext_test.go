package openssh_test

import (
	"errors"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/openssh"
	"go.uber.org/goleak"
)

func TestOpenSSHConfigParsesForwardX11OptionsWithFirstWins(t *testing.T) {
	defer goleak.VerifyNone(t)

	cfg := `
Host gui-untrusted
  HostName 192.0.2.10
  User ops
  ForwardX11 yes
  ForwardX11Trusted no
  ForwardX11Timeout 15m
  XAuthLocation /opt/X11/bin/xauth

Host gui-trusted
  HostName 192.0.2.11
  User ops
  ForwardX11 yes
  ForwardX11Trusted yes
  ForwardX11Timeout none
  XAuthLocation ~/bin/xauth

Host gui-zero-timeout
  HostName 192.0.2.12
  User ops
  ForwardX11 yes
  ForwardX11Timeout 0

Host *
  ForwardX11 no
  ForwardX11Trusted yes
  ForwardX11Timeout 5m
  XAuthLocation /usr/bin/xauth
`
	res, err := openssh.ParseConfigStream("x11.conf", []byte(cfg), algebraic.None[ports.LocalIdentityInfo]())
	if err != nil {
		t.Fatalf("ParseConfigStream(x11.conf): %v", err)
	}

	untrusted := mustFindParsedHost(t, res.Hosts, "gui-untrusted").Layer()
	if got, ok := untrusted.ForwardX11().Get(); !ok || !got {
		t.Fatalf("gui-untrusted ForwardX11 = (%v, %v), want true", got, ok)
	}
	if got, ok := untrusted.ForwardX11Trusted().Get(); !ok || got {
		t.Fatalf("gui-untrusted ForwardX11Trusted = (%v, %v), want false (FirstWins)", got, ok)
	}
	if got, ok := untrusted.ForwardX11Timeout().Get(); !ok || got.Std() != 15*time.Minute {
		t.Fatalf("gui-untrusted ForwardX11Timeout = (%v, %v), want 15m", got, ok)
	}
	if got, ok := untrusted.XAuthLocation().Get(); !ok || got.String() != "/opt/X11/bin/xauth" {
		t.Fatalf("gui-untrusted XAuthLocation = (%v, %v), want /opt/X11/bin/xauth", got, ok)
	}

	trusted := mustFindParsedHost(t, res.Hosts, "gui-trusted").Layer()
	if got, ok := trusted.ForwardX11Trusted().Get(); !ok || !got {
		t.Fatalf("gui-trusted ForwardX11Trusted = (%v, %v), want true", got, ok)
	}
	if got, ok := trusted.ForwardX11Timeout().Get(); !ok || got.Std() != 0 {
		t.Fatalf("gui-trusted ForwardX11Timeout(none) = (%v, %v), want 0s", got, ok)
	}
	if got, ok := trusted.XAuthLocation().Get(); !ok || got.String() != "~/bin/xauth" {
		t.Fatalf("gui-trusted XAuthLocation = (%v, %v), want ~/bin/xauth", got, ok)
	}

	zeroTo := mustFindParsedHost(t, res.Hosts, "gui-zero-timeout").Layer()
	if got, ok := zeroTo.ForwardX11Timeout().Get(); !ok || got.Std() != 0 {
		t.Fatalf("gui-zero-timeout ForwardX11Timeout(0) = (%v, %v), want 0s", got, ok)
	}
	// Inherits XAuthLocation from Host * via FirstWins.
	if got, ok := zeroTo.XAuthLocation().Get(); !ok || got.String() != "/usr/bin/xauth" {
		t.Fatalf("gui-zero-timeout inherited XAuthLocation = (%v, %v), want /usr/bin/xauth", got, ok)
	}
}

func TestOpenSSHConfigRejectsInvalidForwardX11OptionsFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	badConfigs := []struct {
		name string
		raw  string
	}{
		{"bad_forward_x11", "Host ok\n  ForwardX11 maybe\n"},
		{"bad_forward_x11_trusted", "Host ok\n  ForwardX11Trusted always\n"},
		{"negative_timeout", "Host ok\n  ForwardX11Timeout -10s\n"},
		{"subsecond_timeout", "Host ok\n  ForwardX11Timeout 1500ms\n"},
		{"exceeds_max_timeout", "Host ok\n  ForwardX11Timeout 597h\n"},
		{"xauth_none_keyword", "Host ok\n  XAuthLocation none\n"},
		{"xauth_percent_token", "Host ok\n  XAuthLocation /opt/%h/xauth\n"},
		{"xauth_dotdot", "Host ok\n  XAuthLocation /usr/../bin/xauth\n"},
		{"xauth_leading_dash", "Host ok\n  XAuthLocation -xauth\n"},
		{"invalid_in_unmatched_block", "Host never-matches\n  ForwardX11Timeout 600h\nHost ok\n  HostName 192.0.2.1\n"},
	}

	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := openssh.ParseConfigStream("bad-x11.conf", []byte(tc.raw), algebraic.None[ports.LocalIdentityInfo]())
			if !errors.Is(err, openssh.ErrInvalidConfig) {
				t.Fatalf("%s expected ErrInvalidConfig, got %v", tc.name, err)
			}
			if !errors.Is(err, option.ErrInvalidOption) {
				t.Fatalf("%s expected wrapped option.ErrInvalidOption, got %v", tc.name, err)
			}
		})
	}
}
