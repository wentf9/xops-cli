package sessplan

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

const maxForwardX11DisplayBytes = 512

type forwardX11CompatChecker interface {
	CheckForwardX11Compat(requested algebraic.Option[ports.X11ForwardSpec]) error
}

type ForwardX11PolicyInput struct {
	Enabled            bool
	Trusted            bool
	Timeout            algebraic.Option[algebraic.Duration]
	XAuthLocation      algebraic.Option[option.XAuthLocationSpec]
	DisallowForwardX11 bool
	ExplicitRequest    bool
	Env                ports.EnvPort
}

type ForwardX11Resolution struct {
	Spec             algebraic.Option[ports.X11ForwardSpec]
	Enabled          bool
	Trusted          bool
	Clipped          bool
	ElevateDangerous bool
	DiagnosticMsg    string
}

func ResolveForwardX11(in ForwardX11PolicyInput) (ForwardX11Resolution, error) {
	if !in.Enabled {
		return ForwardX11Resolution{}, nil
	}
	if in.DisallowForwardX11 {
		if in.ExplicitRequest {
			return ForwardX11Resolution{}, domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyUCSessForwardX11Disallowed)
		}
		return ForwardX11Resolution{
			Clipped:       true,
			DiagnosticMsg: "inherited ForwardX11 clipped to disabled by DisallowForwardX11 policy",
		}, nil
	}
	disp, diagMsg, err := lookupForwardX11Display(in.Env, in.ExplicitRequest)
	if err != nil {
		return ForwardX11Resolution{}, err
	}
	if diagMsg != "" {
		return ForwardX11Resolution{DiagnosticMsg: diagMsg}, nil
	}
	xauthOpt, xaDiag, err := lookupForwardX11XAuthority(in.Env, in.ExplicitRequest)
	if err != nil {
		return ForwardX11Resolution{}, err
	}
	if xaDiag != "" {
		return ForwardX11Resolution{DiagnosticMsg: xaDiag}, nil
	}
	timeout := in.Timeout.OrElse(algebraic.FromStdDuration(option.DefaultForwardX11Timeout))
	spec, err := ports.NewX11ForwardSpec(ports.X11ForwardSpecInput{
		Trusted:       in.Trusted,
		Strict:        in.ExplicitRequest,
		Timeout:       timeout,
		Display:       algebraic.Some(disp),
		XAuthority:    xauthOpt,
		XAuthLocation: in.XAuthLocation,
	})
	if err != nil {
		return ForwardX11Resolution{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return ForwardX11Resolution{
		Spec:             algebraic.Some(spec),
		Enabled:          true,
		Trusted:          spec.Trusted(),
		ElevateDangerous: spec.Trusted(),
	}, nil
}

// ResolveMuxMasterForwardX11 evaluates Master X11 policy ceiling without requiring $DISPLAY at bind time,
// allowing headless/background ControlMaster daemons to serve passengers that supply their own $DISPLAY.
func ResolveMuxMasterForwardX11(enabled, trusted, disallowForwardX11, explicitRequest bool) (ForwardX11Resolution, error) {
	if !enabled {
		return ForwardX11Resolution{}, nil
	}
	if disallowForwardX11 {
		if explicitRequest {
			return ForwardX11Resolution{}, domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyUCSessForwardX11Disallowed)
		}
		return ForwardX11Resolution{
			Clipped:       true,
			DiagnosticMsg: "inherited ForwardX11 clipped to disabled by DisallowForwardX11 policy",
		}, nil
	}
	return ForwardX11Resolution{
		Enabled:          true,
		Trusted:          trusted,
		ElevateDangerous: trusted,
	}, nil
}

func ForwardX11ResolutionFromSpec(specOpt algebraic.Option[ports.X11ForwardSpec]) ForwardX11Resolution {
	spec, ok := specOpt.Get()
	if !ok || !spec.IsValid() {
		return ForwardX11Resolution{}
	}
	return ForwardX11Resolution{
		Spec:             algebraic.Some(spec),
		Enabled:          true,
		Trusted:          spec.Trusted(),
		ElevateDangerous: spec.Trusted(),
	}
}

func AppendForwardX11Params(params map[string]string, res ForwardX11Resolution) {
	if params == nil || !res.Enabled {
		return
	}
	if res.Trusted {
		params["forward_x11"] = "trusted"
	} else {
		params["forward_x11"] = "untrusted"
	}
	spec, ok := res.Spec.Get()
	if !ok || !spec.IsValid() {
		return
	}
	if spec.Timeout().IsZero() {
		params["forward_x11_timeout"] = "none"
	} else {
		params["forward_x11_timeout"] = spec.Timeout().String()
	}
	if disp, hasDisp := spec.Display().Get(); hasDisp && disp != "" {
		sum := sha256.Sum256([]byte(disp))
		params["forward_x11_display"] = "sha256:" + hex.EncodeToString(sum[:])
	}
}

func ResolveHopDefaultForwardX11(hop plan.HopSpec, env ports.EnvPort) (algebraic.Option[ports.X11ForwardSpec], error) {
	if !hop.IsValid() || !hop.Transport().ForwardX11() {
		return algebraic.None[ports.X11ForwardSpec](), nil
	}
	var dispOpt algebraic.Option[string]
	var xauthOpt algebraic.Option[pathalg.LocalSourcePath]
	if env != nil {
		if rawDisp, ok := env.LookupEnv("DISPLAY"); ok && rawDisp != "" {
			if len(rawDisp) > maxForwardX11DisplayBytes || security.HasForbiddenStrictText(rawDisp) {
				return algebraic.None[ports.X11ForwardSpec](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "DISPLAY"))
			}
			if trimmed := strings.TrimSpace(rawDisp); trimmed != "" {
				dispOpt = algebraic.Some(trimmed)
			}
		}
		if xa, xaDiag, xaErr := lookupForwardX11XAuthority(env, false); xaErr == nil && xaDiag == "" {
			xauthOpt = xa
		}
	}
	spec, err := ports.NewX11ForwardSpec(ports.X11ForwardSpecInput{
		Trusted:    hop.Transport().ForwardX11Trusted(),
		Strict:     false,
		Timeout:    algebraic.FromStdDuration(option.DefaultForwardX11Timeout),
		Display:    dispOpt,
		XAuthority: xauthOpt,
	})
	if err != nil {
		return algebraic.None[ports.X11ForwardSpec](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return algebraic.Some(spec), nil
}

func CheckMuxForwardX11Compat(conn ports.TransportConn, requested algebraic.Option[ports.X11ForwardSpec]) error {
	if conn == nil {
		return ports.ErrClosed
	}
	if checker, ok := conn.(forwardX11CompatChecker); ok {
		return checker.CheckForwardX11Compat(requested)
	}
	return nil
}

func NeedsDirectMuxFallbackOnNoMaster(hop plan.HopSpec, requested algebraic.Option[ports.X11ForwardSpec]) bool {
	req, ok := requested.Get()
	if !ok || !req.IsValid() {
		return false
	}
	return req.XAuthLocation().IsSome() || !hop.Transport().ForwardX11() || (req.Trusted() && !hop.Transport().ForwardX11Trusted())
}

func lookupForwardX11Display(env ports.EnvPort, explicit bool) (display, diagMsg string, err error) {
	var rawDisp string
	var hasDisp bool
	if env != nil {
		rawDisp, hasDisp = env.LookupEnv("DISPLAY")
	}
	if hasDisp && rawDisp != "" {
		if len(rawDisp) > maxForwardX11DisplayBytes || security.HasForbiddenStrictText(rawDisp) {
			return "", "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "DISPLAY"))
		}
	}
	trimmed := strings.TrimSpace(rawDisp)
	if !hasDisp || trimmed == "" {
		if explicit {
			return "", "", domi18n.EF(ErrInvalidRequest, domi18n.KeyUCSessForwardX11NoDisplay)
		}
		return "", "inherited ForwardX11 skipped because DISPLAY environment variable is not set", nil
	}
	return trimmed, "", nil
}

func lookupForwardX11XAuthority(env ports.EnvPort, explicit bool) (algebraic.Option[pathalg.LocalSourcePath], string, error) {
	if env == nil {
		return algebraic.None[pathalg.LocalSourcePath](), "", nil
	}
	rawXA, ok := env.LookupEnv("XAUTHORITY")
	if !ok || rawXA == "" {
		return algebraic.None[pathalg.LocalSourcePath](), "", nil
	}
	if security.HasForbiddenStrictText(rawXA) {
		if explicit {
			return algebraic.None[pathalg.LocalSourcePath](), "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "XAUTHORITY"))
		}
		return algebraic.None[pathalg.LocalSourcePath](), "inherited ForwardX11 skipped because XAUTHORITY environment variable is invalid", nil
	}
	trimmed := strings.TrimSpace(rawXA)
	if trimmed == "" {
		return algebraic.None[pathalg.LocalSourcePath](), "", nil
	}
	expanded := expandOptionalXAuthorityTilde(trimmed, env)
	parsed, pErr := pathalg.ParseLocalSourcePath(expanded)
	if pErr != nil {
		if explicit {
			return algebraic.None[pathalg.LocalSourcePath](), "", domi18n.WrapS(ErrInvalidRequest, pErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "XAUTHORITY"))
		}
		return algebraic.None[pathalg.LocalSourcePath](), "inherited ForwardX11 skipped because XAUTHORITY path is invalid", nil
	}
	return algebraic.Some(parsed), "", nil
}

func expandOptionalXAuthorityTilde(raw string, env ports.EnvPort) string {
	if (!strings.HasPrefix(raw, "~/") && !strings.HasPrefix(raw, `~\`)) || env == nil {
		return raw
	}
	id, err := env.LookupLocalIdentity()
	if err != nil || !id.IsValid() {
		return raw
	}
	home := strings.TrimSpace(id.HomeDir())
	if home == "" {
		return raw
	}
	return strings.TrimRight(home, `/\`) + "/" + strings.ReplaceAll(raw[2:], `\`, "/")
}
