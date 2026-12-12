package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
	"go.uber.org/goleak"
)

func TestOpenSSHImporterForwardX11OptionsAndStoreRoundTrip(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	defUser, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatal(err)
	}
	imp, err := store.NewOpenSSHImporter(store.OpenSSHImporterSpec{
		DefaultUser: algebraic.Some(defUser),
	})
	if err != nil {
		t.Fatal(err)
	}

	rawCfg := `
Host workstation-x
  HostName 192.0.2.21
  User alice
  ForwardX11 yes
  ForwardX11Trusted no
  ForwardX11Timeout 25m
  XAuthLocation /opt/X11/bin/xauth

Host workstation-y
  HostName 192.0.2.22
  User bob
  ForwardX11 yes
  ForwardX11Trusted yes
  ForwardX11Timeout none
  XAuthLocation xauth
`
	bundle, err := imp.Import(ctx, "~/.ssh/config", strings.NewReader(rawCfg))
	if err != nil {
		t.Fatalf("OpenSSH Import(x11) failed: %v", err)
	}
	if len(bundle.Nodes()) != 2 {
		t.Fatalf("expected 2 imported nodes, got %d", len(bundle.Nodes()))
	}

	// Persist imported graph to YAMLInventoryStore and reload to verify full YAML persistence
	// (especially ForwardX11Timeout none -> 0s surviving Save + Load!).
	rootDir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	invStore, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: osfs.NewScopedRootFS(),
		RootDir:  rootDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := invStore.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := inventory.ComputeImportPlan(snap.Graph(), bundle, inventory.ImportPlanOptions{
		SyncMode: inventory.ImportSyncAddOnly,
	})
	if err != nil || plan.Report.HasConflicts() {
		t.Fatalf("ComputeImportPlan failed: rep=%+v err=%v", plan.Report, err)
	}
	nextGraph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:      plan.Hosts,
		Identities: plan.Identities,
		Nodes:      plan.Nodes,
	})
	if err != nil {
		t.Fatalf("NewGraph failed: %v", err)
	}
	if _, err := invStore.CommitCAS(ctx, snap.Revision(), nextGraph); err != nil {
		t.Fatalf("CommitCAS imported graph: %v", err)
	}

	reloaded, err := invStore.Load(ctx)
	if err != nil {
		t.Fatalf("Reload store: %v", err)
	}
	nodesByID := make(map[string]inventory.Node, len(reloaded.Graph().Nodes()))
	for _, n := range reloaded.Graph().Nodes() {
		nodesByID[n.ID().String()] = n
	}
	assertImportedNodeX11(t, nodesByID, "workstation-x", true, false, 25*time.Minute, "/opt/X11/bin/xauth")
	assertImportedNodeX11(t, nodesByID, "workstation-y", true, true, 0, "xauth")
}

func assertImportedNodeX11(
	t *testing.T,
	nodesByID map[string]inventory.Node,
	id string,
	wantX11, wantTrusted bool,
	wantTimeout time.Duration,
	wantXAuth string,
) {
	t.Helper()
	node, ok := nodesByID[id]
	if !ok {
		t.Fatalf("reloaded node %q missing", id)
	}
	opts := node.Options()
	if got, ok := opts.ForwardX11().Get(); !ok || got != wantX11 {
		t.Fatalf("%s ForwardX11 = (%v, %v), want %v", id, got, ok, wantX11)
	}
	if got, ok := opts.ForwardX11Trusted().Get(); !ok || got != wantTrusted {
		t.Fatalf("%s ForwardX11Trusted = (%v, %v), want %v", id, got, ok, wantTrusted)
	}
	if got, ok := opts.ForwardX11Timeout().Get(); !ok || got.Std() != wantTimeout {
		t.Fatalf("%s ForwardX11Timeout = (%v, %v), want %v", id, got, ok, wantTimeout)
	}
	if got, ok := opts.XAuthLocation().Get(); !ok || got.String() != wantXAuth {
		t.Fatalf("%s XAuthLocation = (%v, %v), want %q", id, got, ok, wantXAuth)
	}
}

func TestOpenSSHImporterRejectsInvalidForwardX11FailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	defUser, _ := option.ParseUsername("ops")
	imp, err := store.NewOpenSSHImporter(store.OpenSSHImporterSpec{
		DefaultUser: algebraic.Some(defUser),
	})
	if err != nil {
		t.Fatal(err)
	}

	badConfigs := []struct {
		name string
		raw  string
	}{
		{"invalid_forward_x11", "Host h1\n  HostName 192.0.2.1\n  ForwardX11 maybe\n"},
		{"invalid_timeout_overflow", "Host h1\n  HostName 192.0.2.1\n  ForwardX11Timeout 597h\n"},
		{"invalid_xauth_location", "Host h1\n  HostName 192.0.2.1\n  XAuthLocation /bad/%r/xauth\n"},
	}
	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := imp.Import(ctx, "~/.ssh/config", strings.NewReader(tc.raw)); !errors.Is(err, ports.ErrCorruptData) {
				t.Fatalf("%s expected ErrCorruptData, got %v", tc.name, err)
			}
		})
	}
}
