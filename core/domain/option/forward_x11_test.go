package option

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

func TestForwardX11TimeoutParseAndBounds(t *testing.T) {
	validCases := []struct {
		raw  string
		want time.Duration
	}{
		{"0", 0},
		{"0s", 0},
		{"none", 0},
		{"NONE", 0},
		{"1200", 20 * time.Minute},
		{"20m", 20 * time.Minute},
		{"1h30m", 90 * time.Minute},
		{"596h", MaxForwardX11Timeout},
		{"2145600", MaxForwardX11Timeout},
	}
	for _, tc := range validCases {
		got, err := ParseForwardX11Timeout(tc.raw)
		if err != nil || got.Std() != tc.want {
			t.Fatalf("ParseForwardX11Timeout(%q) = (%v, %v), want %v", tc.raw, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "   ", "-1s", "-10", "596h1s", "597h", "2145601", "10x", "20m\n", "9999999999999999999w"} {
		if _, err := ParseForwardX11Timeout(bad); !errors.Is(err, ErrInvalidOption) {
			t.Fatalf("ParseForwardX11Timeout(%q) expected ErrInvalidOption, got %v", bad, err)
		}
	}
	for _, d := range []time.Duration{-time.Second, 500 * time.Millisecond, time.Second + time.Millisecond, MaxForwardX11Timeout + time.Second} {
		if IsValidForwardX11Timeout(algebraic.FromStdDuration(d)) {
			t.Fatalf("IsValidForwardX11Timeout(%v) expected false", d)
		}
	}
	for _, d := range []time.Duration{0, time.Second, DefaultForwardX11Timeout, MaxForwardX11Timeout} {
		if !IsValidForwardX11Timeout(algebraic.FromStdDuration(d)) {
			t.Fatalf("IsValidForwardX11Timeout(%v) expected true", d)
		}
	}
}

func TestXAuthLocationSpecParseAndCodecs(t *testing.T) {
	var zero XAuthLocationSpec
	if zero.IsValid() || !zero.IsZero() || zero.String() != "" || zero.Equal(zero) {
		t.Fatalf("zero XAuthLocationSpec must fail closed: %+v", zero)
	}
	if _, err := zero.MarshalText(); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("zero MarshalText expected ErrInvalidOption, got %v", err)
	}
	if _, err := jsonv2.Marshal(zero); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("zero MarshalJSON expected ErrInvalidOption, got %v", err)
	}
	if err := zero.MarshalJSONTo(nil); !errors.Is(err, ErrNilReceiver) {
		t.Fatalf("nil encoder expected ErrNilReceiver, got %v", err)
	}
	var nilPtr *XAuthLocationSpec
	if err := nilPtr.UnmarshalJSONFrom(jsontext.NewDecoder(strings.NewReader(`"xauth"`))); !errors.Is(err, ErrNilReceiver) {
		t.Fatalf("nil receiver expected ErrNilReceiver, got %v", err)
	}

	validPaths := []struct {
		raw  string
		want string
	}{
		{"/usr/bin/xauth", "/usr/bin/xauth"},
		{" /opt/X11/bin/xauth ", "/opt/X11/bin/xauth"},
		{"/Applications/My X11/bin/xauth", "/Applications/My X11/bin/xauth"},
		{"~/bin/xauth", "~/bin/xauth"},
		{`~\bin\xauth.exe`, `~\bin\xauth.exe`},
		{"xauth", "xauth"},
		{"xauth.exe", "xauth.exe"},
		{`C:\Program Files\VcXsrv\xauth.exe`, `C:\Program Files\VcXsrv\xauth.exe`},
		{`C:\Program Files (x86)\Xming\xauth.exe`, `C:\Program Files (x86)\Xming\xauth.exe`},
		{"C:/VcXsrv/xauth.exe", "C:/VcXsrv/xauth.exe"},
	}
	for _, tc := range validPaths {
		spec, err := ParseXAuthLocation(tc.raw)
		if err != nil || !spec.IsValid() || spec.IsZero() || spec.String() != tc.want {
			t.Fatalf("ParseXAuthLocation(%q) = (%+v, %v), want %q", tc.raw, spec, err, tc.want)
		}
		assertXAuthLocationCodecRoundTrip(t, spec)
	}

	invalidPaths := []string{
		"", "   ", "none", "NONE", ".", "..", "-xauth", "~", "~/", `~\`,
		"~alice/bin/xauth", "./xauth", "../xauth", "bin/xauth",
		"/usr/bin/../../tmp/xauth", "~/../xauth", "/usr/bin/", `C:\`, `C:\bin\`,
		"//server/share/xauth", `\\server\share\xauth.exe`,
		"/usr/bin/%h/xauth", "xauth --flag", "/usr/bin/xauth\n", "/usr/bin/xauth\u202e",
		"C:xauth.exe", `C:\bad:colon\xauth.exe`, strings.Repeat("a", maxTokenLen+1),
	}
	for _, bad := range invalidPaths {
		if _, err := ParseXAuthLocation(bad); !errors.Is(err, ErrInvalidOption) {
			t.Fatalf("ParseXAuthLocation(%q) expected ErrInvalidOption, got %v", bad, err)
		}
	}
	for _, badJSON := range []string{`null`, `true`, `123`, `{}`, `""`, `"none"`, `"../xauth"`} {
		var dst XAuthLocationSpec
		if err := jsonv2.Unmarshal([]byte(badJSON), &dst); !errors.Is(err, ErrInvalidOption) || dst.IsValid() {
			t.Fatalf("Unmarshal XAuthLocationSpec(%s) expected ErrInvalidOption, got err=%v valid=%v", badJSON, err, dst.IsValid())
		}
	}
}

func assertXAuthLocationCodecRoundTrip(t *testing.T, spec XAuthLocationSpec) {
	t.Helper()
	txt, err := spec.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText(%q): %v", spec, err)
	}
	var fromTxt XAuthLocationSpec
	if err := fromTxt.UnmarshalText(txt); err != nil || !fromTxt.Equal(spec) {
		t.Fatalf("UnmarshalText(%q) failed: err=%v got=%+v", txt, err, fromTxt)
	}
	raw, err := jsonv2.Marshal(spec, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("MarshalJSON(%q): %v", spec, err)
	}
	var fromJSON XAuthLocationSpec
	if err := jsonv2.Unmarshal(raw, &fromJSON); err != nil || !fromJSON.Equal(spec) {
		t.Fatalf("UnmarshalJSON(%s) failed: err=%v got=%+v", raw, err, fromJSON)
	}
}

func TestForwardX11OptionLayerSolverAndIntermediateStrip(t *testing.T) {
	assertForwardX11SpecMetadata(t)

	var zeroPol EffectivePolicy
	if zeroPol.ForwardX11() || zeroPol.ForwardX11Trusted() || zeroPol.ForwardX11Timeout().Std() != 0 || zeroPol.XAuthLocation().IsSome() {
		t.Fatalf("zero EffectivePolicy X11 getters must fail closed")
	}

	ep, err := netaddr.ParseEndpoint("192.0.2.10:22")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	defPol, err := ResolveEffectivePolicy(OriginManaged, ep, UnsetOptionLayer(), UnsetOptionLayer(), UnsetOptionLayer(), UnsetOptionLayer())
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(default): %v", err)
	}
	if defPol.ForwardX11() || defPol.ForwardX11Trusted() || defPol.ForwardX11Timeout().Std() != DefaultForwardX11Timeout || defPol.XAuthLocation().IsSome() {
		t.Fatalf("default EffectivePolicy X11 mismatch: fx11=%v trusted=%v to=%v xauth=%v",
			defPol.ForwardX11(), defPol.ForwardX11Trusted(), defPol.ForwardX11Timeout(), defPol.XAuthLocation())
	}

	assertForwardX11BuilderAndJSONValidation(t)
	assertForwardX11ClearAllAndIntermediateStrip(t, ep)
}

func assertForwardX11SpecMetadata(t *testing.T) {
	t.Helper()
	expected := []struct {
		key  OptionKey
		name string
	}{
		{KeyForwardX11, "ForwardX11"},
		{KeyForwardX11Trusted, "ForwardX11Trusted"},
		{KeyForwardX11Timeout, "ForwardX11Timeout"},
		{KeyXAuthLocation, "XAuthLocation"},
	}
	for _, tc := range expected {
		spec, ok := LookupOptionSpec(tc.key)
		if !ok || spec.OpenSSHName != tc.name || spec.Class != OptionClassForward || spec.WholeLineCommand {
			t.Fatalf("LookupOptionSpec(%q) unexpected: ok=%v spec=%+v", tc.key, ok, spec)
		}
		if got, ok := CanonicalOptionKey(strings.ToLower(tc.name)); !ok || got != tc.key {
			t.Fatalf("CanonicalOptionKey(%q) = (%q, %v), want %q", tc.name, got, ok, tc.key)
		}
		if got, ok := CanonicalOptionKey(string(tc.key)); !ok || got != tc.key {
			t.Fatalf("CanonicalOptionKey(%q) = (%q, %v), want %q", tc.key, got, ok, tc.key)
		}
	}
}

func assertForwardX11BuilderAndJSONValidation(t *testing.T) {
	t.Helper()
	for _, badDur := range []time.Duration{-time.Second, 500 * time.Millisecond, MaxForwardX11Timeout + time.Second} {
		l := UnsetOptionLayer().WithForwardX11Timeout(algebraic.FromStdDuration(badDur))
		if l.ForwardX11Timeout().IsSome() {
			t.Fatalf("WithForwardX11Timeout(%v) must reject invalid duration", badDur)
		}
	}
	if l := UnsetOptionLayer().WithXAuthLocation(XAuthLocationSpec{}); l.XAuthLocation().IsSome() {
		t.Fatal("WithXAuthLocation(zero) must leave slot unset")
	}

	layer, err := ParseOptionLayer(
		"ForwardX11 yes",
		"ForwardX11Trusted yes",
		"ForwardX11Timeout 15m",
		"XAuthLocation /opt/X11/bin/xauth",
	)
	if err != nil {
		t.Fatalf("ParseOptionLayer(x11): %v", err)
	}
	raw, err := jsonv2.Marshal(layer, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Marshal OptionLayer: %v", err)
	}
	var round OptionLayer
	if err := jsonv2.Unmarshal(raw, &round); err != nil || !round.Equal(layer) {
		t.Fatalf("OptionLayer JSON round-trip failed: err=%v", err)
	}

	for _, badJSON := range []string{
		`{"forward_x11_timeout":"-1s"}`,
		`{"forward_x11_timeout":"500ms"}`,
		`{"forward_x11_timeout":"597h"}`,
		`{"xauth_location":"../bad"}`,
	} {
		var bad OptionLayer
		if err := jsonv2.Unmarshal([]byte(badJSON), &bad); !errors.Is(err, ErrInvalidOption) {
			t.Fatalf("Unmarshal OptionLayer(%s) expected ErrInvalidOption, got %v", badJSON, err)
		}
	}
}

func assertForwardX11ClearAllAndIntermediateStrip(t *testing.T, ep netaddr.Endpoint) {
	t.Helper()
	cliLayer, err := ParseOptionLayer(
		"ForwardX11 yes",
		"ForwardX11Trusted yes",
		"ForwardX11Timeout 0",
		"XAuthLocation /usr/local/bin/xauth",
		"LocalForward 8080 127.0.0.1:80",
		"ClearAllForwardings yes",
	)
	if err != nil {
		t.Fatalf("ParseOptionLayer: %v", err)
	}
	pol, err := ResolveEffectivePolicy(OriginManaged, ep, cliLayer, UnsetOptionLayer(), UnsetOptionLayer(), UnsetOptionLayer())
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	if !pol.LocalForwards().IsUnset() {
		t.Fatal("ClearAllForwardings=yes must clear LocalForwards")
	}
	gotXAuth, hasXAuth := pol.XAuthLocation().Get()
	if !pol.ForwardX11() || !pol.ForwardX11Trusted() || pol.ForwardX11Timeout().Std() != 0 || !hasXAuth || gotXAuth.String() != "/usr/local/bin/xauth" {
		t.Fatalf("ClearAllForwardings=yes must NOT clear ForwardX11 options: fx11=%v tr=%v to=%v xauth=(%v,%q)",
			pol.ForwardX11(), pol.ForwardX11Trusted(), pol.ForwardX11Timeout(), hasXAuth, gotXAuth.String())
	}

	strippedLayer := cliLayer.StripIntermediateHopOptions()
	if strippedLayer.ForwardX11().IsSome() || strippedLayer.ForwardX11Trusted().IsSome() ||
		strippedLayer.ForwardX11Timeout().IsSome() || strippedLayer.XAuthLocation().IsSome() {
		t.Fatal("StripIntermediateHopOptions must strip all 4 X11 options")
	}

	interPol := pol.ForIntermediateHop()
	if interPol.ForwardX11() || interPol.ForwardX11Trusted() ||
		interPol.ForwardX11Timeout().Std() != DefaultForwardX11Timeout || interPol.XAuthLocation().IsSome() {
		t.Fatalf("ForIntermediateHop must strip all 4 X11 options: fx11=%v tr=%v to=%v xauth=%v",
			interPol.ForwardX11(), interPol.ForwardX11Trusted(), interPol.ForwardX11Timeout(), interPol.XAuthLocation())
	}
}
