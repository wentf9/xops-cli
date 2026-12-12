package sessplan

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubX11Env struct {
	vals    map[string]string
	localID ports.LocalIdentityInfo
}

func (e stubX11Env) LookupEnv(key string) (string, bool) {
	v, ok := e.vals[key]
	return v, ok
}

func (e stubX11Env) LookupLocalIdentity() (ports.LocalIdentityInfo, error) {
	return e.localID, nil
}

func (e stubX11Env) Environ() map[string]string {
	return e.vals
}

func TestResolveForwardX11_DisabledAndDisallowPolicy(t *testing.T) {
	resOff, err := ResolveForwardX11(ForwardX11PolicyInput{Enabled: false, ExplicitRequest: true})
	if err != nil || resOff.Enabled || resOff.Spec.IsSome() || resOff.Clipped || resOff.ElevateDangerous {
		t.Fatalf("disabled X11 expected zero resolution, got res=%+v err=%v", resOff, err)
	}

	_, errExp := ResolveForwardX11(ForwardX11PolicyInput{
		Enabled: true, DisallowForwardX11: true, ExplicitRequest: true,
		Env: stubX11Env{vals: map[string]string{"DISPLAY": ":0"}},
	})
	if !errors.Is(errExp, ErrInvalidRequest) || !errors.Is(errExp, ports.ErrUnsupported) {
		t.Fatalf("disallow+explicit expected ErrInvalidRequest+ErrUnsupported, got %v", errExp)
	}
	if !strings.Contains(errExp.Error(), string(domi18n.KeyUCSessForwardX11Disallowed)) && !errors.Is(errExp, ports.ErrUnsupported) {
		t.Fatalf("disallow+explicit unexpected error: %v", errExp)
	}

	resInh, errInh := ResolveForwardX11(ForwardX11PolicyInput{
		Enabled: true, DisallowForwardX11: true, ExplicitRequest: false,
		Env: stubX11Env{vals: map[string]string{"DISPLAY": ":0"}},
	})
	if errInh != nil || resInh.Enabled || !resInh.Clipped || resInh.Spec.IsSome() || !strings.Contains(resInh.DiagnosticMsg, "DisallowForwardX11") {
		t.Fatalf("disallow+inherited expected Clipped+diag, got res=%+v err=%v", resInh, errInh)
	}
}

func TestResolveForwardX11_DisplayAndXAuthorityValidation(t *testing.T) {
	_, errNoDisp := ResolveForwardX11(ForwardX11PolicyInput{
		Enabled: true, ExplicitRequest: true, Env: stubX11Env{},
	})
	if !errors.Is(errNoDisp, ErrInvalidRequest) {
		t.Fatalf("explicit missing DISPLAY expected ErrInvalidRequest, got %v", errNoDisp)
	}

	resInhNoDisp, errInhNoDisp := ResolveForwardX11(ForwardX11PolicyInput{
		Enabled: true, ExplicitRequest: false, Env: stubX11Env{vals: map[string]string{"DISPLAY": "   "}},
	})
	if errInhNoDisp != nil || resInhNoDisp.Enabled || resInhNoDisp.Spec.IsSome() || !strings.Contains(resInhNoDisp.DiagnosticMsg, "DISPLAY") {
		t.Fatalf("inherited missing DISPLAY expected diag+disabled, got res=%+v err=%v", resInhNoDisp, errInhNoDisp)
	}

	for _, badDisp := range []string{":0\n", ":0\x00", ":0\u202e", strings.Repeat("a", 513)} {
		for _, explicit := range []bool{true, false} {
			if _, err := ResolveForwardX11(ForwardX11PolicyInput{
				Enabled: true, ExplicitRequest: explicit,
				Env: stubX11Env{vals: map[string]string{"DISPLAY": badDisp}},
			}); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("bad DISPLAY %q (explicit=%v) expected ErrInvalidRequest, got %v", badDisp, explicit, err)
			}
		}
	}

	localID, err := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "devbox", LocalUser: "alice", HomeDir: "/home/alice",
	})
	if err != nil {
		t.Fatalf("NewLocalIdentityInfo: %v", err)
	}
	resTilde, err := ResolveForwardX11(ForwardX11PolicyInput{
		Enabled: true, ExplicitRequest: true,
		Env: stubX11Env{
			vals:    map[string]string{"DISPLAY": ":0.1", "XAUTHORITY": "~/.Xauthority"},
			localID: localID,
		},
	})
	if err != nil || !resTilde.Enabled {
		t.Fatalf("valid tilde XAUTHORITY failed: res=%+v err=%v", resTilde, err)
	}
	specTilde, _ := resTilde.Spec.Get()
	if xa, ok := specTilde.XAuthority().Get(); !ok || xa.String() != "/home/alice/.Xauthority" {
		t.Fatalf("tilde XAUTHORITY expansion mismatch: %v", specTilde.XAuthority())
	}

	if _, err := ResolveForwardX11(ForwardX11PolicyInput{
		Enabled: true, ExplicitRequest: true,
		Env: stubX11Env{vals: map[string]string{"DISPLAY": ":0", "XAUTHORITY": "/tmp/bad\n.xauth"}},
	}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("explicit bad XAUTHORITY expected ErrInvalidRequest, got %v", err)
	}

	resBadXAInh, errBadXAInh := ResolveForwardX11(ForwardX11PolicyInput{
		Enabled: true, ExplicitRequest: false,
		Env: stubX11Env{vals: map[string]string{"DISPLAY": ":0", "XAUTHORITY": "/tmp/bad\n.xauth"}},
	})
	if errBadXAInh != nil || resBadXAInh.Enabled || resBadXAInh.Spec.IsSome() || !strings.Contains(resBadXAInh.DiagnosticMsg, "XAUTHORITY") {
		t.Fatalf("inherited bad XAUTHORITY expected diag+skip, got res=%+v err=%v", resBadXAInh, errBadXAInh)
	}
}

func TestResolveForwardX11_RiskAndAuditParamHashing(t *testing.T) {
	disp := "/private/tmp/com.apple.launchd.secret/org.xquartz:0"
	xauthLoc, err := option.ParseXAuthLocation("/opt/X11/bin/xauth")
	if err != nil {
		t.Fatalf("ParseXAuthLocation: %v", err)
	}
	resUntrusted, err := ResolveForwardX11(ForwardX11PolicyInput{
		Enabled: true, Trusted: false,
		Timeout:         algebraic.Some(algebraic.FromStdDuration(15 * time.Minute)),
		XAuthLocation:   algebraic.Some(xauthLoc),
		ExplicitRequest: true,
		Env:             stubX11Env{vals: map[string]string{"DISPLAY": disp}},
	})
	if err != nil || !resUntrusted.Enabled || resUntrusted.Trusted || resUntrusted.ElevateDangerous {
		t.Fatalf("untrusted resolution unexpected: res=%+v err=%v", resUntrusted, err)
	}
	pUntrusted := map[string]string{}
	AppendForwardX11Params(pUntrusted, resUntrusted)
	wantHash := sha256.Sum256([]byte(disp))
	wantDispParam := "sha256:" + hex.EncodeToString(wantHash[:])
	if pUntrusted["forward_x11"] != "untrusted" ||
		pUntrusted["forward_x11_timeout"] != (15*time.Minute).String() ||
		pUntrusted["forward_x11_display"] != wantDispParam {
		t.Fatalf("untrusted audit params mismatch: %+v", pUntrusted)
	}
	if strings.Contains(pUntrusted["forward_x11_display"], "xquartz") {
		t.Fatalf("raw display leaked in audit params: %+v", pUntrusted)
	}

	resTrusted, err := ResolveForwardX11(ForwardX11PolicyInput{
		Enabled: true, Trusted: true,
		Timeout:         algebraic.Some(algebraic.FromStdDuration(15 * time.Minute)),
		ExplicitRequest: true,
		Env:             stubX11Env{vals: map[string]string{"DISPLAY": disp}},
	})
	if err != nil || !resTrusted.Enabled || !resTrusted.Trusted || !resTrusted.ElevateDangerous {
		t.Fatalf("trusted resolution unexpected: res=%+v err=%v", resTrusted, err)
	}
	pTrusted := map[string]string{}
	AppendForwardX11Params(pTrusted, resTrusted)
	if pTrusted["forward_x11"] != "trusted" ||
		pTrusted["forward_x11_timeout"] != "none" ||
		pTrusted["forward_x11_display"] != wantDispParam {
		t.Fatalf("trusted audit params mismatch: %+v", pTrusted)
	}
}

func TestResolveMuxMasterAndHopDefaultForwardX11(t *testing.T) {
	mTrusted, err := ResolveMuxMasterForwardX11(true, true, false, true)
	if err != nil || !mTrusted.Enabled || !mTrusted.Trusted || !mTrusted.ElevateDangerous || mTrusted.Spec.IsSome() {
		t.Fatalf("master trusted X11 without DISPLAY mismatch: res=%+v err=%v", mTrusted, err)
	}
	mParams := map[string]string{}
	AppendForwardX11Params(mParams, mTrusted)
	if mParams["forward_x11"] != "trusted" || len(mParams) != 1 {
		t.Fatalf("master audit params mismatch: %+v", mParams)
	}
	if _, err := ResolveMuxMasterForwardX11(true, false, true, true); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("master disallow+explicit expected ErrUnsupported, got %v", err)
	}
	mClipped, err := ResolveMuxMasterForwardX11(true, true, true, false)
	if err != nil || mClipped.Enabled || !mClipped.Clipped || mClipped.ElevateDangerous {
		t.Fatalf("master disallow+inherited expected Clipped, got res=%+v err=%v", mClipped, err)
	}

	ep, _ := netaddr.ParseEndpoint("10.0.1.5:22")
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	eff, err := option.ResolveEffectivePolicy(
		option.OriginAdHoc, ep,
		option.UnsetOptionLayer().WithForwardX11(true).WithForwardX11Trusted(true),
		option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer(),
	)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "x11-hop", u, auth, eff)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	hopSpecOpt, err := ResolveHopDefaultForwardX11(hop, stubX11Env{})
	if err != nil {
		t.Fatalf("ResolveHopDefaultForwardX11(no DISPLAY): %v", err)
	}
	hopSpec, ok := hopSpecOpt.Get()
	if !ok || !hopSpec.Trusted() || hopSpec.Display().IsSome() {
		t.Fatalf("hop default X11 spec mismatch: ok=%v spec=%+v", ok, hopSpec)
	}
	if err := CheckMuxForwardX11Compat(nil, hopSpecOpt); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("CheckMuxForwardX11Compat(nil) expected ErrClosed, got %v", err)
	}
}
