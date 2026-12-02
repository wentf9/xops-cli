package assetresolve_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
)

type stubHostLookup struct {
	clikit.SessionRunner
	err error
}

func (s stubHostLookup) LookupNode(context.Context, string, engine.InventoryQueryRequest) (n inventory.Node, rev engine.Revision, err error) {
	return n, rev, s.err
}
func (s stubHostLookup) LookupHost(context.Context, string, engine.InventoryQueryRequest) (h inventory.Host, rev engine.Revision, err error) {
	return h, rev, s.err
}
func (s stubHostLookup) RenameNode(context.Context, engine.RenameNodeRequest) (res engine.RenameNodeResult, err error) {
	return res, s.err
}

func TestAssetResolve_InlineOverrideFilterAndAllowNotFound(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"root@web-1", true},
		{"managed:root@web-1", true},
		{"web-1:2222", true},
		{"managed:web-1:2222", true},
		{"[::1]:2222", true},
		{"root@[::1]", true},
		{"web-1", false},
		{"managed:web-1", false},
		{"fe80::1", false},
		{"[::1]", false},
		{"", false},
	} {
		if got := assetresolve.HasInlineTargetOverride(tc.raw); got != tc.want {
			t.Fatalf("HasInlineTargetOverride(%q)=%v, want %v", tc.raw, got, tc.want)
		}
	}

	aCanon, _ := inventory.ParseAlias("host-1")
	aKeep, _ := inventory.ParseAlias("h-alias")
	filtered := assetresolve.FilterCanonicalAlias([]inventory.Alias{aCanon, aKeep}, "host-1", true)
	if !slices.Equal(filtered, []inventory.Alias{aKeep}) {
		t.Fatalf("FilterCanonicalAlias(resolvedFromAlias=true) 失配: %v", filtered)
	}
	unfiltered := assetresolve.FilterCanonicalAlias([]inventory.Alias{aCanon, aKeep}, "host-1", false)
	if !slices.Equal(unfiltered, []inventory.Alias{aCanon, aKeep}) {
		t.Fatalf("FilterCanonicalAlias(resolvedFromAlias=false) 不得剔除显式自引用: %v", unfiltered)
	}

	rawID, _ := inventory.ParseHostID("host-brand-new")
	gotID, matched, err := assetresolve.ResolveCanonicalHostID(context.Background(), stubHostLookup{err: engine.ErrNotFound}, rawID, true)
	if err != nil || matched || !gotID.Equal(rawID) {
		t.Fatalf("allowNotFound=true 应原样回退至 rawID: id=%s matched=%v err=%v", gotID, matched, err)
	}
	if _, _, err := assetresolve.ResolveCanonicalHostID(context.Background(), stubHostLookup{err: engine.ErrNotFound}, rawID, false); !errors.Is(err, engine.ErrNotFound) {
		t.Fatalf("allowNotFound=false 应传播 ErrNotFound，实际=%v", err)
	}
}
