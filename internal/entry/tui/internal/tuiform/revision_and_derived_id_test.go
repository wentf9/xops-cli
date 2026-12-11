package tuiform_test

import (
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
)

func TestParseOptionalRevision_FailClosedDelegatesToEngine(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, empty := range []string{"", "   ", "\t"} {
		opt, err := tuiform.ParseOptionalRevision(empty)
		if err != nil || opt.IsSome() {
			t.Fatalf("ParseOptionalRevision(%q) = (%v, %v), want (None, nil)", empty, opt, err)
		}
	}

	opt, err := tuiform.ParseOptionalRevision("v2-7-abcdef01")
	if err != nil {
		t.Fatalf("ParseOptionalRevision(valid): %v", err)
	}
	rev, ok := opt.Get()
	if !ok || rev.String() != "v2-7-abcdef01" {
		t.Fatalf("ParseOptionalRevision(valid) = (%v, %v), want Some(v2-7-abcdef01)", rev, ok)
	}

	for _, bad := range []string{"rev with space", "rev\n1", strings.Repeat("a", 300)} {
		opt, err := tuiform.ParseOptionalRevision(bad)
		if err == nil || opt.IsSome() || !errors.Is(err, engine.ErrInvalidRequest) {
			t.Fatalf("ParseOptionalRevision(%q) = (%v, %v), want (None, ErrInvalidRequest)", bad, opt, err)
		}
	}
}

func TestBuildBundle_DerivedIDMatchesCanonicalInventoryFormatter(t *testing.T) {
	defer goleak.VerifyNone(t)

	longNodeID := "n-" + strings.Repeat("z", 126)
	b := buildCreateFormBundle(t, longNodeID, "10.80.0.1:22", "deploy")
	wantHost := inventory.FormatBoundedDerivedID("host-", longNodeID)
	wantIdent := inventory.FormatBoundedDerivedID("id-", longNodeID)
	if b.Host.ID().String() != wantHost {
		t.Fatalf("派生 HostID 失配: got=%q want=%q", b.Host.ID(), wantHost)
	}
	ident, ok := b.Identity.Get()
	if !ok || ident.ID().String() != wantIdent {
		t.Fatalf("派生 IdentityID 失配: ok=%v got=%q want=%q", ok, ident.ID(), wantIdent)
	}
}
