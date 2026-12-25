package option

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
)

func TestMatchASCIIWildcardStarBeforeLiteral(t *testing.T) {
	cases := []struct {
		text, pattern string
		want          bool
	}{
		{"*a", "*", true},
		{"*ab", "*b", true},
		{"**", "*?", true},
		{"*", "*", true},
		{"*a*b*", "*a*b*", true},
		{"*a", "*b", false},
		{"?", "?", true},
		{"?a", "*a", true},
	}
	for _, tc := range cases {
		if got := matchASCIIWildcard(tc.text, tc.pattern); got != tc.want {
			t.Fatalf("matchASCIIWildcard(%q, %q) = %v, want %v", tc.text, tc.pattern, got, tc.want)
		}
	}
}

func TestEnvFilterWildcardSubtractionAndOrderSemantics(t *testing.T) {
	// Bug 1: SendEnv LC_* + SendEnv -LC_CTYPE must exclude LC_CTYPE while keeping LC_ALL.
	lcSub := mustEnvFilter(t, "-LC_CTYPE").Compose(mustEnvFilter(t, "LC_*"))
	if lcSub.Match("LC_CTYPE") || !lcSub.Match("LC_ALL") || !lcSub.Match("LC_TIME") {
		t.Fatalf("LC_* + -LC_CTYPE Match broken: ctype=%v all=%v time=%v", lcSub.Match("LC_CTYPE"), lcSub.Match("LC_ALL"), lcSub.Match("LC_TIME"))
	}
	lcSubInline := mustEnvFilter(t, "LC_* -LC_CTYPE")
	if lcSubInline.Match("LC_CTYPE") || !lcSubInline.Match("LC_ALL") {
		t.Fatalf("inline LC_* -LC_CTYPE Match broken: ctype=%v all=%v", lcSubInline.Match("LC_CTYPE"), lcSubInline.Match("LC_ALL"))
	}

	// Higher +PAT re-adds over lower -PAT.
	lcReAdd := mustEnvFilter(t, "LC_CTYPE").Compose(lcSub)
	if !lcReAdd.Match("LC_CTYPE") || !lcReAdd.Match("LC_ALL") {
		t.Fatalf("higher +LC_CTYPE over lower -LC_CTYPE must match: ctype=%v all=%v", lcReAdd.Match("LC_CTYPE"), lcReAdd.Match("LC_ALL"))
	}

	// Bug 2: SendEnv * + SendEnv -? must NOT wipe "*" for multi-char names.
	starMinusQ := mustEnvFilter(t, "-?").Compose(mustEnvFilter(t, "*"))
	if !starMinusQ.Match("FOO") || !starMinusQ.Match("AB") || starMinusQ.Match("A") {
		t.Fatalf("* + -? Match broken: FOO=%v AB=%v A=%v", starMinusQ.Match("FOO"), starMinusQ.Match("AB"), starMinusQ.Match("A"))
	}
	starMinusQInline := mustEnvFilter(t, "* -?")
	if !starMinusQInline.Match("FOO") || starMinusQInline.Match("A") {
		t.Fatalf("inline * -? Match broken: FOO=%v A=%v", starMinusQInline.Match("FOO"), starMinusQInline.Match("A"))
	}

	// Incomparable overlapping wildcards must preserve relative order.
	abNeg := mustEnvFilter(t, "-*B").Compose(mustEnvFilter(t, "A*"))
	abPos := mustEnvFilter(t, "A*").Compose(mustEnvFilter(t, "-*B"))
	if abNeg.Match("AB") || !abNeg.Match("AX") || abNeg.Match("XB") {
		t.Fatalf("A* then -*B Match broken")
	}
	if !abPos.Match("AB") || !abPos.Match("AX") || abPos.Match("XB") {
		t.Fatalf("-*B then A* Match broken")
	}
	if abNeg.Equal(abPos) {
		t.Fatalf("opposite-order EnvFilters must not be Equal")
	}

	// JSON wire round-trip must preserve order semantics and still decode legacy clear/added.
	raw, err := jsonv2.Marshal(lcSub, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Marshal(lcSub): %v", err)
	}
	var dec EnvFilter
	if err := jsonv2.Unmarshal(raw, &dec); err != nil || !dec.Equal(lcSub) || dec.Match("LC_CTYPE") || !dec.Match("LC_ALL") {
		t.Fatalf("JSON round-trip lost order semantics: err=%v eq=%v ctype=%v all=%v raw=%s", err, dec.Equal(lcSub), dec.Match("LC_CTYPE"), dec.Match("LC_ALL"), raw)
	}
	var legacy EnvFilter
	if err := jsonv2.Unmarshal([]byte(`{"clear":["LC_CTYPE"],"added":["LANG","LC_*"]}`), &legacy); err != nil || !legacy.Match("LANG") || !legacy.Match("LC_CTYPE") {
		t.Fatalf("legacy EnvFilter JSON decode failed: err=%v", err)
	}
	var mixed EnvFilter
	if err := jsonv2.Unmarshal([]byte(`{"rules":["LANG"],"added":["LANG"]}`), &mixed); !errors.Is(err, ErrInvalidEnvFilter) {
		t.Fatalf("mixed rules+added EnvFilter JSON must fail with ErrInvalidEnvFilter, got %v", err)
	}
	if !slices.Equal(lcSub.Tokens(), []string{"LC_*", "-LC_CTYPE"}) {
		t.Fatalf("lcSub.Tokens() = %v, want [LC_* -LC_CTYPE]", lcSub.Tokens())
	}

	// Monoid associativity & identity on extended universe.
	universe := []EnvFilter{
		UnsetEnvFilter(),
		mustEnvFilter(t, "LC_*"),
		mustEnvFilter(t, "-LC_CTYPE"),
		mustEnvFilter(t, "LC_* -LC_CTYPE"),
		mustEnvFilter(t, "-LC_CTYPE LC_*"),
		mustEnvFilter(t, "* -?"),
		mustEnvFilter(t, "A* -*B"),
		mustEnvFilter(t, "-*B A*"),
		mustEnvFilter(t, "-*"),
	}
	assertMonoidLaws(t, "EnvFilter(Extended)", UnsetEnvFilter(), universe, EnvFilter.Compose, EnvFilter.Equal)
}

func TestProxyRouteInvalidStateNeverLaunders(t *testing.T) {
	j1 := mustProxyJump(t, "bastion.example.com")
	badHopNE, err := algebraic.NonEmptyFromSlice([]HopTarget{{}})
	if err != nil {
		t.Fatalf("NonEmptyFromSlice: %v", err)
	}
	validHopNE, err := algebraic.NonEmptyFromSlice([]HopTarget{mustHop(t, "bastion.example.com")})
	if err != nil {
		t.Fatalf("NonEmptyFromSlice(valid): %v", err)
	}
	badRoutes := []ProxyRoute{
		(*ProxyDisabled)(nil),
		&ProxyDisabled{scope: 99},
		(*ProxyJumpChain)(nil),
		&ProxyJumpChain{},
		&ProxyJumpChain{hops: badHopNE},
		&ProxyJumpChain{hops: validHopNE, cmdSlot: 99},
		(*ProxyCommandSpec)(nil),
		&ProxyCommandSpec{},
	}
	optUser, err := ParseOption("User alice")
	if err != nil {
		t.Fatalf("ParseOption: %v", err)
	}
	for i, bad := range badRoutes {
		if err := ValidateProxyRoute(bad); !errors.Is(err, ErrInvalidProxyRoute) {
			t.Fatalf("[%d] ValidateProxyRoute(bad) = %v, want ErrInvalidProxyRoute", i, err)
		}
		for name, composed := range map[string]ProxyRoute{
			"Compose(bad,Unset)": ComposeProxyRoute(bad, NewProxyUnset()),
			"Compose(Unset,bad)": ComposeProxyRoute(NewProxyUnset(), bad),
			"Compose(bad,nil)":   ComposeProxyRoute(bad, nil),
			"Compose(j1,bad)":    ComposeProxyRoute(j1, bad),
			"Compose(bad,j1)":    ComposeProxyRoute(bad, j1),
			"Fold(bad)":          FoldProxyRoutes(bad),
			"Fold(j1,bad)":       FoldProxyRoutes(j1, bad),
		} {
			if err := ValidateProxyRoute(composed); !errors.Is(err, ErrInvalidProxyRoute) {
				t.Fatalf("[%d] %s laundered invalid ProxyRoute into valid %T (%#v)", i, name, composed, composed)
			}
			var buf bytes.Buffer
			if err := MarshalProxyRouteTo(jsontext.NewEncoder(&buf), composed); !errors.Is(err, ErrInvalidProxyRoute) {
				t.Fatalf("[%d] MarshalProxyRouteTo(%s) = %v, want ErrInvalidProxyRoute", i, name, err)
			}
		}
		badLayer := UnsetOptionLayer().WithProxyRoute(bad)
		for name, derived := range map[string]OptionLayer{
			"clone":                       badLayer.clone(),
			"Compose(Unset)":              badLayer.Compose(UnsetOptionLayer()),
			"Unset.Compose(bad)":          UnsetOptionLayer().Compose(badLayer),
			"FoldOptionLayers":            FoldOptionLayers(badLayer),
			"ApplyParsedOption":           badLayer.ApplyParsedOption(optUser),
			"StripIntermediateHopOptions": badLayer.StripIntermediateHopOptions(),
		} {
			if err := derived.Validate(); !errors.Is(err, ErrInvalidProxyRoute) {
				t.Fatalf("[%d] OptionLayer.%s laundered invalid ProxyRoute: err=%v proxy=%#v", i, name, err, derived.Proxy())
			}
		}
		if _, _, err := RewriteProxyJumpHops(bad, func(h string) (string, bool) { return h, false }); !errors.Is(err, ErrInvalidProxyRoute) {
			t.Fatalf("[%d] RewriteProxyJumpHops(bad) = %v, want ErrInvalidProxyRoute", i, err)
		}
		if _, err := formatActiveJumpForPercentC(bad); !errors.Is(err, ErrInvalidProxyRoute) {
			t.Fatalf("[%d] formatActiveJumpForPercentC(bad) = %v, want ErrInvalidProxyRoute", i, err)
		}
	}
}

func TestZeroAndInvalidEffectivePolicyFailClosed(t *testing.T) {
	rich := buildTestRichLayer(t)
	ep := mustEndpoint(t, "app.internal:22")
	orig := mustCanonicalHost(t, "app.internal")
	origSpec, _ := OriginalHostFromCanonical(orig)
	policies := []struct {
		name string
		pol  EffectivePolicy
	}{
		{"zero", EffectivePolicy{}},
		{"crafted_invalid", EffectivePolicy{
			origin: OriginManaged, endpoint: ep, originalHost: origSpec, o: rich,
			ciphers: DefaultCiphers(), macs: DefaultMACs(), kexAlgorithms: DefaultKexAlgorithms(), hostKeyAlgos: DefaultHostKeyAlgorithms(),
			v: false,
		}},
	}
	for _, tc := range policies {
		p := tc.pol
		if p.IsValid() || p.Origin() != OriginInvalid || p.Endpoint().IsValid() || p.OriginalHost().IsValid() ||
			!p.Options().IsUnset() || p.User().IsSome() || !EqualProxyRoute(p.Proxy(), NewProxyUnset()) ||
			!p.Control().IsUnset() || p.AddressFamily() != AddressFamilyUnset || p.ConnectTimeout().IsSome() ||
			p.ServerAliveInterval().Std() != 0 || p.ServerAliveCountMax() != 0 || p.TCPKeepAlive() ||
			p.Ciphers() != nil || p.MACs() != nil || p.KexAlgorithms() != nil || p.HostKeyAlgorithms() != nil ||
			!p.IdentityFiles().IsUnset() || !p.CertificateFiles().IsUnset() || p.IdentityAgent().IsSome() ||
			p.PubkeyAuthentication() || p.PasswordAuthentication() || p.KbdInteractiveAuthentication() ||
			p.IdentitiesOnly() || p.PreferredAuthentications().IsSome() || p.BatchMode() ||
			p.StrictHostKeyChecking() != StrictHostKeyCheckingUnset ||
			!p.UserKnownHostsFiles().IsUnset() || !p.GlobalKnownHostsFiles().IsUnset() ||
			p.HashKnownHosts() || p.VerifyHostKeyDNS() != VerifyHostKeyDNSUnset ||
			p.ForwardAgent() || p.ForwardAgentSpec().IsValid() ||
			p.ForwardX11() || p.ForwardX11Trusted() || p.ForwardX11Timeout().Std() != 0 || p.XAuthLocation().IsSome() ||
			!p.LocalForwards().IsUnset() || !p.RemoteForwards().IsUnset() || !p.DynamicForwards().IsUnset() ||
			p.GatewayPorts() != GatewayPortsUnset || p.ExitOnForwardFailure() || p.ClearAllForwardings() ||
			p.StreamLocalBindUnlink() || p.StreamLocalBindMask().IsValid() ||
			p.Tunnel() != TunnelUnset || p.TunnelDevice().IsValid() || p.RequestTTY() != RequestTTYUnset ||
			!p.SendEnv().IsUnset() || !p.SetEnv().IsUnset() || p.RemoteCommand().IsSome() ||
			p.EscapeChar().IsValid() || p.SessionType() != SessionTypeUnset ||
			p.StdinNull() || p.ForkAfterAuthentication() || p.PermitLocalCommand() || p.LocalCommand().IsSome() {
			t.Fatalf("%s EffectivePolicy failed open: shk=%v origin=%v batch=%v plc=%v",
				tc.name, p.StrictHostKeyChecking(), p.Origin(), p.BatchMode(), p.PermitLocalCommand())
		}
		if inter := p.ForIntermediateHop(); inter.IsValid() || inter.StrictHostKeyChecking() != StrictHostKeyCheckingUnset {
			t.Fatalf("%s ForIntermediateHop failed open", tc.name)
		}
	}
}

func TestCommandTemplateStage1ValidatesBraceEnvSyntax(t *testing.T) {
	badTemplates := []string{
		"echo ${}",
		"echo ${1BAD}",
		"echo ${BAD-NAME}",
		"echo ${UNCLOSED",
		`echo "${BAD-NAME}"`,
		`echo "prefix-${}-suffix"`,
	}
	for _, raw := range badTemplates {
		pc, err := NewProxySanitizedCmd(raw)
		if err != nil {
			t.Fatalf("NewProxySanitizedCmd(%q): %v", raw, err)
		}
		if _, err := ParseProxyCommandTemplate(pc); !errors.Is(err, ErrInvalidProxyRoute) {
			t.Fatalf("ParseProxyCommandTemplate(%q) must reject malformed ${...} at Stage 1, got %v", raw, err)
		}
		lc, err := NewLocalSanitizedCmd(raw)
		if err != nil {
			t.Fatalf("NewLocalSanitizedCmd(%q): %v", raw, err)
		}
		if _, err := ParseLocalCommandTemplate(lc); !errors.Is(err, ErrInvalidOption) {
			t.Fatalf("ParseLocalCommandTemplate(%q) must reject malformed ${...} at Stage 1, got %v", raw, err)
		}
	}

	// Single-quoted and escaped ${BAD-NAME} remain literal and must still pass Stage 1 & Stage 2.
	ctx := TokenContext{TargetHost: "db01.internal", Port: 22, LocalUser: "alice", HomeDir: "/home/alice"}
	for _, tc := range []struct {
		raw  string
		want []string
	}{
		{`echo '${BAD-NAME}'`, []string{"echo", "${BAD-NAME}"}},
		{`echo \${BAD-NAME}`, []string{"echo", "${BAD-NAME}"}},
		{`echo "\${BAD-NAME}"`, []string{"echo", "${BAD-NAME}"}},
	} {
		pc, err := NewProxySanitizedCmd(tc.raw)
		if err != nil {
			t.Fatalf("NewProxySanitizedCmd(%q): %v", tc.raw, err)
		}
		got, err := ExpandProxyCommand(pc, ctx, nil)
		if err != nil || !slices.Equal(got, tc.want) {
			t.Fatalf("ExpandProxyCommand(%q) = (%q, %v), want %q", tc.raw, got, err, tc.want)
		}
	}
}

func TestExpandPathTokensHomeDirTraversalAndWindowsDrivePrefix(t *testing.T) {
	base := TokenContext{
		LocalHost: "devbox.local", TargetHost: "app.internal", Port: 22,
		RemoteUser: "ops", OriginalHost: "app", LocalUser: "alice", LocalUID: "1000",
		HomeDir: "/home/alice", JumpHost: "bastion.internal",
	}

	// %d must reject '..' traversal segments when pathSafe==true.
	for _, badHome := range []string{"..", "../etc", "../../etc", "/home/alice/../root", `C:\Users\..\Admin`, `/home/alice/..`} {
		c := base
		c.HomeDir = badHome
		if _, err := ExpandPathTokens("%d/.ssh/id", c); !errors.Is(err, ErrInvalidPercentInput) {
			t.Fatalf("ExpandPathTokens(%%d) with HomeDir=%q must fail with ErrInvalidPercentInput, got %v", badHome, err)
		}
	}
	// Legitimate HomeDir values including conf..d and Windows C:\Users\dev must succeed.
	for _, okHome := range []string{"/home/alice", "/tmp/conf..d", `C:\Users\dev`} {
		c := base
		c.HomeDir = okHome
		if got, err := ExpandPathTokens("%d/.ssh/id", c); err != nil || got != okHome+"/.ssh/id" {
			t.Fatalf("ExpandPathTokens(%%d) with valid HomeDir=%q failed: got=%q err=%v", okHome, got, err)
		}
	}

	// Non-host tokens reject ':' (including Windows drive prefix C:evil); host tokens reject C:evil while allowing valid IPv6 (e.g. a::1).
	driveCases := []struct {
		tpl    string
		mutate func(*TokenContext)
	}{
		{"%r.sock", func(c *TokenContext) { c.RemoteUser = "C:evil" }},
		{"%r.sock", func(c *TokenContext) { c.RemoteUser = "user:alt" }},
		{"%u.sock", func(c *TokenContext) { c.LocalUser = "C:evil" }},
		{"%i.sock", func(c *TokenContext) { c.LocalUID = "C:1000" }},
		{"%l.sock", func(c *TokenContext) { c.LocalHost = "C:evil" }},
		{"%L.sock", func(c *TokenContext) { c.LocalHost = "C:evil.local" }},
		{"%h.sock", func(c *TokenContext) { c.TargetHost = "C:evil" }},
		{"%n.sock", func(c *TokenContext) { c.OriginalHost = "C:evil" }},
		{"%j.sock", func(c *TokenContext) { c.JumpHost = "C:evil" }},
	}
	for _, tc := range driveCases {
		c := base
		tc.mutate(&c)
		if _, err := ExpandPathTokens(tc.tpl, c); !errors.Is(err, ErrInvalidPercentInput) {
			t.Fatalf("ExpandPathTokens(%q) with drive/colon input must fail with ErrInvalidPercentInput, got %v", tc.tpl, err)
		}
	}
	for _, v6 := range []string{"a::1", "c::1", "2001:db8::1", "fe80::1%eth0"} {
		c := base
		c.TargetHost, c.OriginalHost, c.JumpHost = v6, v6, v6
		if got, err := ExpandPathTokens("cm-%h-%n-%j.sock", c); err != nil || got != "cm-"+v6+"-"+v6+"-"+v6+".sock" {
			t.Fatalf("ExpandPathTokens with valid IPv6 %q must succeed: got=%q err=%v", v6, got, err)
		}
	}
	var dst EnvFilter
	if err := dst.UnmarshalJSONFrom(nil); !errors.Is(err, ErrNilReceiver) {
		t.Fatalf("expected ErrNilReceiver, got %v", err)
	}
}
