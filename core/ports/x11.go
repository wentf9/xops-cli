package ports

import (
	"context"
	"net"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

type X11ForwardSpecInput struct {
	Trusted       bool
	Strict        bool
	Timeout       algebraic.Duration
	Display       algebraic.Option[string]
	XAuthority    algebraic.Option[pathalg.LocalSourcePath]
	XAuthLocation algebraic.Option[option.XAuthLocationSpec]
}

//xops:opaque
//xops:failclosed
type X11ForwardSpec struct {
	trusted       bool
	strict        bool
	timeout       algebraic.Duration
	display       algebraic.Option[string]
	xauthority    algebraic.Option[pathalg.LocalSourcePath]
	xauthLocation algebraic.Option[option.XAuthLocationSpec]
	valid         bool
}

func NewX11ForwardSpec(in X11ForwardSpecInput) (X11ForwardSpec, error) {
	if !option.IsValidForwardX11Timeout(in.Timeout) {
		return X11ForwardSpec{}, fieldErr(ErrInvalidArgument, "timeout")
	}
	display := in.Display
	if rawDisp, hasDisp := in.Display.Get(); hasDisp {
		trimmed := strings.TrimSpace(rawDisp)
		if trimmed == "" || len(rawDisp) > maxPortDetailBytes || hasForbiddenControl(rawDisp) {
			return X11ForwardSpec{}, fieldErr(ErrInvalidArgument, "display")
		}
		display = algebraic.Some(trimmed)
	}
	if xa, hasXA := in.XAuthority.Get(); hasXA && !xa.IsValid() {
		return X11ForwardSpec{}, fieldErr(ErrInvalidArgument, "xauthority")
	}
	if xl, hasXL := in.XAuthLocation.Get(); hasXL && !xl.IsValid() {
		return X11ForwardSpec{}, fieldErr(ErrInvalidArgument, "xauth_location")
	}
	timeout := in.Timeout
	if in.Trusted {
		timeout = algebraic.ZeroDuration()
	}
	return X11ForwardSpec{
		trusted:       in.Trusted,
		strict:        in.Strict,
		timeout:       timeout,
		display:       display,
		xauthority:    in.XAuthority,
		xauthLocation: in.XAuthLocation,
		valid:         true,
	}, nil
}

func (s X11ForwardSpec) IsValid() bool {
	if !s.valid || !option.IsValidForwardX11Timeout(s.timeout) {
		return false
	}
	if s.trusted && !s.timeout.IsZero() {
		return false
	}
	if disp, hasDisp := s.display.Get(); hasDisp {
		if strings.TrimSpace(disp) == "" || len(disp) > maxPortDetailBytes || hasForbiddenControl(disp) {
			return false
		}
	}
	if xa, hasXA := s.xauthority.Get(); hasXA && !xa.IsValid() {
		return false
	}
	if xl, hasXL := s.xauthLocation.Get(); hasXL && !xl.IsValid() {
		return false
	}
	return true
}

func (s X11ForwardSpec) IsZero() bool  { return !s.IsValid() }
func (s X11ForwardSpec) Trusted() bool { return s.IsValid() && s.trusted }
func (s X11ForwardSpec) Strict() bool  { return s.IsValid() && s.strict }
func (s X11ForwardSpec) Timeout() algebraic.Duration {
	return algebraic.OrZero(s.IsValid(), s.timeout)
}
func (s X11ForwardSpec) Display() algebraic.Option[string] {
	return algebraic.OrZero(s.IsValid(), s.display)
}
func (s X11ForwardSpec) XAuthority() algebraic.Option[pathalg.LocalSourcePath] {
	return algebraic.OrZero(s.IsValid(), s.xauthority)
}
func (s X11ForwardSpec) XAuthLocation() algebraic.Option[option.XAuthLocationSpec] {
	return algebraic.OrZero(s.IsValid(), s.xauthLocation)
}

func (s X11ForwardSpec) Equal(o X11ForwardSpec) bool {
	return s.IsValid() && o.IsValid() &&
		s.trusted == o.trusted &&
		s.strict == o.strict &&
		s.timeout.Equal(o.timeout) &&
		algebraic.EqualOption(s.display, o.display) &&
		optEqualFunc(s.xauthority, o.xauthority, pathalg.LocalSourcePath.Equal) &&
		optEqualFunc(s.xauthLocation, o.xauthLocation, option.XAuthLocationSpec.Equal)
}

// X11SessionBinding holds the local X11 display dialer and optional real auth cookie.
// Implementations retain session-lifetime cookies in a mutex-guarded *secret.EphemeralBox,
// expose them only via WithRealAuthData under linearlease borrowing, and wipe on Close().
type X11SessionBinding interface {
	ScreenNumber() uint32
	AuthProtocol() string
	HasRealAuth() bool
	//xops:syncclosure
	//xops:borrowed
	WithRealAuthData(fn func(box *secret.SecretBox) error) error
	DialDisplay(ctx context.Context) (net.Conn, error)
	Close() error
}

type X11ForwardPort interface {
	PrepareX11(ctx context.Context, spec X11ForwardSpec) (X11SessionBinding, error)
}
