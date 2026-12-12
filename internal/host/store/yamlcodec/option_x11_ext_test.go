package yamlcodec_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"go.uber.org/goleak"
	"go.yaml.in/yaml/v3"
)

func TestForwardX11OptionsYAMLRoundTrip(t *testing.T) {
	defer goleak.VerifyNone(t)

	raw := []byte(`version: 2
options:
  forward_x11: true
  forward_x11_trusted: false
  forward_x11_timeout: 20m0s
  xauth_location: /opt/X11/bin/xauth
inventory:
  profiles:
    gui:
      options:
        forward_x11: true
        forward_x11_trusted: true
        forward_x11_timeout: 0s
        xauth_location: ~/bin/xauth
  hosts:
    h1:
      address: 192.0.2.10
  identities:
    i1:
      user: ops
      auth:
        kind: agent
  nodes:
    n1:
      host: h1
      identity: i1
      options:
        forward_x11: true
        forward_x11_timeout: 596h0m0s
        xauth_location: xauth
`)
	doc, g := assertIdempotentYAMLDocument(t, raw)

	topLayer, err := yamlcodec.DecodeOptionLayerDTO(doc.Options)
	if err != nil {
		t.Fatalf("DecodeOptionLayerDTO(top): %v", err)
	}
	if got, ok := topLayer.ForwardX11().Get(); !ok || !got {
		t.Fatalf("top forward_x11 = (%v, %v), want (true, true)", got, ok)
	}
	if got, ok := topLayer.ForwardX11Trusted().Get(); !ok || got {
		t.Fatalf("top forward_x11_trusted = (%v, %v), want (false, true)", got, ok)
	}
	if got, ok := topLayer.ForwardX11Timeout().Get(); !ok || got.Std() != 20*time.Minute {
		t.Fatalf("top forward_x11_timeout = (%v, %v), want 20m", got, ok)
	}
	if got, ok := topLayer.XAuthLocation().Get(); !ok || got.String() != "/opt/X11/bin/xauth" {
		t.Fatalf("top xauth_location = (%v, %v), want /opt/X11/bin/xauth", got, ok)
	}

	encDTO, err := yamlcodec.EncodeOptionLayerDTO(topLayer)
	if err != nil {
		t.Fatalf("EncodeOptionLayerDTO(top): %v", err)
	}
	decAgain, err := yamlcodec.DecodeOptionLayerDTO(encDTO)
	if err != nil || !decAgain.Equal(topLayer) {
		t.Fatalf("OptionLayerDTO encode/decode mismatch: err=%v equal=%v", err, decAgain.Equal(topLayer))
	}

	// Verify profile and node layers decoded into inventory.Graph retain all X11 fields.
	assertGraphProfileAndNodeX11(t, g.Profiles(), g.Nodes())

	// Verify explicit null / omitted X11 fields decode as Unset and round-trip cleanly.
	assertNullX11YAMLUnset(t)
}

func assertGraphProfileAndNodeX11(t *testing.T, profiles []inventory.Profile, nodes []inventory.Node) {
	t.Helper()
	if len(profiles) != 1 {
		t.Fatalf("expected 1 profile, got %d", len(profiles))
	}
	pOpts := profiles[0].Options()
	if got, ok := pOpts.ForwardX11Trusted().Get(); !ok || !got {
		t.Fatalf("profile forward_x11_trusted = (%v, %v), want true", got, ok)
	}
	if got, ok := pOpts.ForwardX11Timeout().Get(); !ok || got.Std() != 0 {
		t.Fatalf("profile forward_x11_timeout = (%v, %v), want 0s", got, ok)
	}
	if got, ok := pOpts.XAuthLocation().Get(); !ok || got.String() != "~/bin/xauth" {
		t.Fatalf("profile xauth_location = (%v, %v), want ~/bin/xauth", got, ok)
	}

	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}
	nOpts := nodes[0].Options()
	if got, ok := nOpts.ForwardX11Timeout().Get(); !ok || got.Std() != option.MaxForwardX11Timeout {
		t.Fatalf("node forward_x11_timeout = (%v, %v), want %v", got, ok, option.MaxForwardX11Timeout)
	}
	if got, ok := nOpts.XAuthLocation().Get(); !ok || got.String() != "xauth" {
		t.Fatalf("node xauth_location = (%v, %v), want xauth", got, ok)
	}
}

func assertNullX11YAMLUnset(t *testing.T) {
	t.Helper()
	nullDoc, _, err := yamlcodec.DecodeConfigDocumentYAML([]byte("version: 2\noptions:\n  forward_x11: null\n  forward_x11_trusted: null\n  forward_x11_timeout: null\ninventory: {}\n"))
	if err != nil {
		t.Fatalf("null X11 YAML decode failed: %v", err)
	}
	nullLayer, err := yamlcodec.DecodeOptionLayerDTO(nullDoc.Options)
	if err != nil {
		t.Fatalf("DecodeOptionLayerDTO(null): %v", err)
	}
	if nullLayer.ForwardX11().IsSome() || nullLayer.ForwardX11Trusted().IsSome() ||
		nullLayer.ForwardX11Timeout().IsSome() || nullLayer.XAuthLocation().IsSome() {
		t.Fatalf("null X11 options must stay Unset: %+v", nullLayer)
	}
}

func TestForwardX11OptionsYAMLInvalidInputsFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name string
		raw  string
	}{
		{"negative_timeout", "version: 2\noptions:\n  forward_x11_timeout: -5s\ninventory: {}\n"},
		{"subsecond_timeout", "version: 2\noptions:\n  forward_x11_timeout: 1500ms\ninventory: {}\n"},
		{"exceeds_max_timeout", "version: 2\noptions:\n  forward_x11_timeout: 597h\ninventory: {}\n"},
		{"exceeds_max_by_1s", "version: 2\noptions:\n  forward_x11_timeout: 2145601s\ninventory: {}\n"},
		{"xauth_none_keyword", "version: 2\noptions:\n  xauth_location: none\ninventory: {}\n"},
		{"xauth_percent_token", "version: 2\noptions:\n  xauth_location: /opt/%h/xauth\ninventory: {}\n"},
		{"xauth_dotdot_traversal", "version: 2\noptions:\n  xauth_location: /usr/../bin/xauth\ninventory: {}\n"},
		{"xauth_leading_dash", "version: 2\noptions:\n  xauth_location: -evil\ninventory: {}\n"},
		{"xauth_whitespace_only", "version: 2\noptions:\n  xauth_location: \"   \"\ninventory: {}\n"},
		{"xauth_control_char", "version: 2\noptions:\n  xauth_location: \"/usr/bin/xauth\\n\"\ninventory: {}\n"},
		{"forward_x11_bad_type", "version: 2\noptions:\n  forward_x11: notabool\ninventory: {}\n"},
		{"forward_x11_trusted_bad_type", "version: 2\noptions:\n  forward_x11_trusted: 123\ninventory: {}\n"},
		{"timeout_bool_type", "version: 2\noptions:\n  forward_x11_timeout: true\ninventory: {}\n"},
		{"timeout_int_type", "version: 2\noptions:\n  forward_x11_timeout: 1200\ninventory: {}\n"},
		{"timeout_seq_type", "version: 2\noptions:\n  forward_x11_timeout: [20m]\ninventory: {}\n"},
	}
	assertDecodeFailClosedBilingual(t, cases)

	// Direct constructor & zero-value ForwardX11TimeoutYAML must fail closed.
	for _, d := range []time.Duration{-time.Second, 500 * time.Millisecond, option.MaxForwardX11Timeout + time.Second} {
		dur := algebraic.FromStdDuration(d)
		if _, err := yamlcodec.NewForwardX11TimeoutYAML(dur); !errors.Is(err, option.ErrInvalidOption) {
			t.Fatalf("NewForwardX11TimeoutYAML(%v) = %v, want ErrInvalidOption", d, err)
		}
	}
	var zeroTimeout yamlcodec.ForwardX11TimeoutYAML
	if zeroTimeout.IsValid() {
		t.Fatal("zero ForwardX11TimeoutYAML.IsValid() must be false")
	}
	if _, err := yaml.Marshal(zeroTimeout); !errors.Is(err, option.ErrInvalidOption) {
		t.Fatalf("yaml.Marshal(zero ForwardX11TimeoutYAML) = %v, want ErrInvalidOption", err)
	}
	if _, err := yamlcodec.DecodeOptionLayerDTO(&yamlcodec.OptionLayerDTO{ForwardX11Timeout: &zeroTimeout}); !errors.Is(err, option.ErrInvalidOption) {
		t.Fatalf("DecodeOptionLayerDTO(zero ForwardX11TimeoutYAML) = %v, want ErrInvalidOption", err)
	}
	if _, err := yamlcodec.DecodeOptionLayerDTO(&yamlcodec.OptionLayerDTO{XAuthLocation: "none"}); !errors.Is(err, option.ErrInvalidOption) {
		t.Fatalf("DecodeOptionLayerDTO(xauth_location=none) = %v, want ErrInvalidOption", err)
	}

	// Verify OpenSSH "none" keyword decodes as 0s and canonicalizes to "0s" idempotently.
	noneDoc, _ := assertIdempotentYAMLDocument(t, []byte("version: 2\noptions:\n  forward_x11_timeout: none\ninventory: {}\n"))
	noneLayer, err := yamlcodec.DecodeOptionLayerDTO(noneDoc.Options)
	if err != nil {
		t.Fatalf("DecodeOptionLayerDTO(none timeout): %v", err)
	}
	if d, ok := noneLayer.ForwardX11Timeout().Get(); !ok || d.Std() != 0 {
		t.Fatalf("forward_x11_timeout: none = (%v, %v), want (0s, true)", d, ok)
	}

	// Verify encoded YAML contains canonical snake_case keys.
	loc, err := option.ParseXAuthLocation("/usr/bin/xauth")
	if err != nil {
		t.Fatal(err)
	}
	layer := option.UnsetOptionLayer().
		WithForwardX11(true).
		WithForwardX11Trusted(true).
		WithForwardX11Timeout(algebraic.FromStdDuration(15 * time.Minute)).
		WithXAuthLocation(loc)
	dto, err := yamlcodec.EncodeOptionLayerDTO(layer)
	if err != nil {
		t.Fatal(err)
	}
	out, err := yamlcodec.EncodeConfigDocumentYAML(yamlcodec.ConfigDocument{
		Version: yamlcodec.SchemaVersionV2,
		Options: dto,
	})
	if err != nil {
		t.Fatal(err)
	}
	yamlText := string(out)
	for _, want := range []string{
		"forward_x11: true",
		"forward_x11_trusted: true",
		"forward_x11_timeout: 15m0s",
		"xauth_location: /usr/bin/xauth",
	} {
		if !strings.Contains(yamlText, want) {
			t.Fatalf("encoded YAML missing %q:\n%s", want, yamlText)
		}
	}
}
