package plan

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
)

func TestPlanForwardX11DigestIsolationNormalizationAndStrip(t *testing.T) {
	auth := mustPlanTestAuth(t)
	xauthLoc, err := option.ParseXAuthLocation("/opt/X11/bin/xauth")
	if err != nil {
		t.Fatalf("ParseXAuthLocation: %v", err)
	}

	hUnset := mustHop(t, 0, "app-01", "192.0.2.10:22", "deploy", auth, option.UnsetOptionLayer())
	hDisabled := mustHop(t, 0, "app-01", "192.0.2.10:22", "deploy", auth,
		option.UnsetOptionLayer().WithForwardX11(false).WithForwardX11Trusted(false))
	hDisabledWithTrusted := mustHop(t, 0, "app-01", "192.0.2.10:22", "deploy", auth,
		option.UnsetOptionLayer().WithForwardX11(false).WithForwardX11Trusted(true))
	hUntrusted := mustHop(t, 0, "app-01", "192.0.2.10:22", "deploy", auth,
		option.UnsetOptionLayer().WithForwardX11(true).WithForwardX11Trusted(false))
	hUntrustedCustomMeta := mustHop(t, 0, "app-01", "192.0.2.10:22", "deploy", auth,
		option.UnsetOptionLayer().WithForwardX11(true).
			WithForwardX11Timeout(algebraic.FromStdDuration(5*time.Minute)).
			WithXAuthLocation(xauthLoc))
	hTrusted := mustHop(t, 0, "app-01", "192.0.2.10:22", "deploy", auth,
		option.UnsetOptionLayer().WithForwardX11(true).WithForwardX11Trusted(true))

	pUnset := mustSealPlan(t, hUnset)
	pDisabled := mustSealPlan(t, hDisabled)
	pDisabledWithTrusted := mustSealPlan(t, hDisabledWithTrusted)
	pUntrusted := mustSealPlan(t, hUntrusted)
	pUntrustedCustomMeta := mustSealPlan(t, hUntrustedCustomMeta)
	pTrusted := mustSealPlan(t, hTrusted)

	if hDisabledWithTrusted.Transport().ForwardX11() || hDisabledWithTrusted.Transport().ForwardX11Trusted() {
		t.Fatal("ForwardX11=no + ForwardX11Trusted=yes must normalize forwardX11Trusted to false")
	}
	if !pDisabled.PlanDigest().Equal(pUnset.PlanDigest()) || !pDisabled.PlanDigest().Equal(pDisabledWithTrusted.PlanDigest()) {
		t.Fatal("disabled, unset, and ForwardX11=no+Trusted=yes must produce identical PlanDigest")
	}
	if !pUntrusted.PlanDigest().Equal(pUntrustedCustomMeta.PlanDigest()) {
		t.Fatal("ForwardX11Timeout and XAuthLocation must not fragment HopDigest/PlanDigest")
	}
	if pDisabled.PlanDigest().Equal(pUntrusted.PlanDigest()) ||
		pDisabled.PlanDigest().Equal(pTrusted.PlanDigest()) ||
		pUntrusted.PlanDigest().Equal(pTrusted.PlanDigest()) {
		t.Fatal("disabled, untrusted, and trusted X11 policies must produce distinct PlanDigests")
	}

	assertForwardX11IntermediateStrip(t, hTrusted)
	assertForwardX11CodecAndFailClosed(t, pUntrusted, pTrusted)
}

func assertForwardX11IntermediateStrip(t *testing.T, hTrusted HopSpec) {
	t.Helper()
	auth := mustPlanTestAuth(t)
	ep, _ := netaddr.ParseEndpoint("192.0.2.1:22")
	x11Layer, err := option.ParseOptionLayer("ForwardX11 yes", "ForwardX11Trusted yes", "ForwardX11Timeout 10m", "XAuthLocation /usr/bin/xauth")
	if err != nil {
		t.Fatalf("ParseOptionLayer: %v", err)
	}
	pol, err := option.ResolveEffectivePolicy(option.OriginAdHoc, ep, option.UnsetOptionLayer(), option.UnsetOptionLayer(), x11Layer, option.UnsetOptionLayer())
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	user, _ := option.ParseUsername("jump")
	inter, err := NewIntermediateHopSpecFromAuth(0, "bastion", user, auth, pol)
	if err != nil || inter.Transport().ForwardX11() || inter.Transport().ForwardX11Trusted() {
		t.Fatalf("NewIntermediateHopSpecFromAuth must strip ForwardX11/ForwardX11Trusted: err=%v fx11=%v tr=%v",
			err, inter.Transport().ForwardX11(), inter.Transport().ForwardX11Trusted())
	}
	stripped := hTrusted.StripForIntermediateHop()
	if stripped.Transport().ForwardX11() || stripped.Transport().ForwardX11Trusted() {
		t.Fatal("StripForIntermediateHop must strip ForwardX11 and ForwardX11Trusted")
	}
}

func assertForwardX11CodecAndFailClosed(t *testing.T, pUntrusted, pTrusted SealedConnectionPlan) {
	t.Helper()
	assertPlanJSONRoundTrip(t, pUntrusted)
	assertPlanJSONRoundTrip(t, pTrusted)

	rawTrusted, err := pTrusted.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON(pTrusted): %v", err)
	}
	tampered := strings.Replace(string(rawTrusted), `"forward_x11_trusted":true`, `"forward_x11_trusted":false`, 1)
	if tampered == string(rawTrusted) {
		t.Fatal("fixture did not contain forward_x11_trusted:true")
	}
	var decPlan SealedConnectionPlan
	if err := jsonv2.Unmarshal([]byte(tampered), &decPlan); !errors.Is(err, ErrTamperedPlanDigest) {
		t.Fatalf("tampering forward_x11_trusted expected ErrTamperedPlanDigest, got %v", err)
	}

	leaf, _ := pTrusted.Target()
	forged := leaf.Transport()
	forged.forwardX11 = false
	forged.forwardX11Trusted = true
	if forged.IsValid() || forged.ForwardX11Trusted() {
		t.Fatal("forged forwardX11=false && forwardX11Trusted=true must fail closed")
	}
	var buf bytes.Buffer
	if err := forged.WriteCanonical(&buf); !errors.Is(err, ErrInvalidTransportPolicy) {
		t.Fatalf("WriteCanonical(forged) expected ErrInvalidTransportPolicy, got %v", err)
	}
	if _, err := jsonv2.Marshal(forged); !errors.Is(err, ErrInvalidTransportPolicy) {
		t.Fatalf("Marshal(forged) expected ErrInvalidTransportPolicy, got %v", err)
	}

	rawTP, err := jsonv2.Marshal(leaf.Transport(), jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Marshal TransportPolicySpec: %v", err)
	}
	for _, badJSON := range []string{
		strings.Replace(string(rawTP), `"forward_x11":true,`, ``, 1),
		strings.Replace(string(rawTP), `"forward_x11":true`, `"forward_x11":false`, 1),
	} {
		var badTP TransportPolicySpec
		if err := jsonv2.Unmarshal([]byte(badJSON), &badTP); !errors.Is(err, ErrInvalidTransportPolicy) || badTP.IsValid() {
			t.Fatalf("invalid forward_x11_trusted without forward_x11 expected ErrInvalidTransportPolicy, got err=%v valid=%v", err, badTP.IsValid())
		}
	}
}

func TestSealedConnectionPlan_WithoutForwardX11(t *testing.T) {
	auth := mustPlanTestAuth(t)
	hop0 := mustHop(t, 0, "bastion-01", "192.0.2.1:22", "bastion", auth,
		option.UnsetOptionLayer().WithForwardX11(true).WithForwardX11Trusted(true))
	x11Plan := mustSealPlan(t, hop0, mustHop(t, 1, "app-01", "192.0.2.10:22", "app", auth,
		option.UnsetOptionLayer().WithForwardAgent(true).WithForwardX11(true).WithForwardX11Trusted(true)))
	noX11Plan := mustSealPlan(t, hop0, mustHop(t, 1, "app-01", "192.0.2.10:22", "app", auth,
		option.UnsetOptionLayer().WithForwardAgent(true).WithForwardX11(false)))

	clipped, err := x11Plan.WithoutForwardX11()
	if err != nil {
		t.Fatalf("WithoutForwardX11: %v", err)
	}
	origD0, _ := x11Plan.HopDigestAt(0)
	gotD0, _ := clipped.HopDigestAt(0)
	if !gotD0.Equal(origD0) {
		t.Fatal("WithoutForwardX11 must not alter intermediate HopDigest")
	}
	for i, h := range clipped.HopSlice() {
		if h.Transport().ForwardX11() || h.Transport().ForwardX11Trusted() {
			t.Fatalf("hop %d ForwardX11/ForwardX11Trusted must be false", i)
		}
	}
	leaf, _ := clipped.Target()
	if !leaf.Transport().ForwardAgent() {
		t.Fatal("WithoutForwardX11 must preserve ForwardAgent")
	}
	if !clipped.Equal(noX11Plan) || !clipped.PlanDigest().Equal(noX11Plan.PlanDigest()) || clipped.PlanDigest().Equal(x11Plan.PlanDigest()) {
		t.Fatal("WithoutForwardX11 result digest mismatch")
	}
	if again, err := clipped.WithoutForwardX11(); err != nil || !again.Equal(clipped) {
		t.Fatalf("WithoutForwardX11 must be idempotent: err=%v", err)
	}
	assertPlanJSONRoundTrip(t, clipped)

	var zero SealedConnectionPlan
	if _, err := zero.WithoutForwardX11(); !errors.Is(err, ErrInvalidConnectionPlan) {
		t.Fatalf("zero WithoutForwardX11 expected ErrInvalidConnectionPlan, got %v", err)
	}
}
