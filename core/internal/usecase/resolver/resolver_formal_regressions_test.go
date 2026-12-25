package resolver_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestSynthID_InjectivityAndNoSilentTargetDrop(t *testing.T) {
	ctx := context.Background()

	// 1. Cross-form & delimiter collision witness: a-b@c.example.com vs a@b-c.example.com vs a-b-c.example.com:22
	p1 := makeStubPlan(t, "c.example.com", "a-b", "c.example.com:22", option.OriginAdHoc)
	p2 := makeStubPlan(t, "b-c.example.com", "a", "b-c.example.com:22", option.OriginAdHoc)
	p3 := makeStubPlan(t, "a-b-c.example.com:22", "ops", "a-b-c.example.com:22", option.OriginAdHoc)

	id1, err := resolver.SynthesizeTargetNodeIDWithUser("c.example.com", option.OriginAdHoc, p1, true)
	if err != nil {
		t.Fatalf("SynthesizeTargetNodeIDWithUser(a-b@c.example.com): %v", err)
	}
	id2, err := resolver.SynthesizeTargetNodeIDWithUser("b-c.example.com", option.OriginAdHoc, p2, true)
	if err != nil {
		t.Fatalf("SynthesizeTargetNodeIDWithUser(a@b-c.example.com): %v", err)
	}
	id3, err := resolver.SynthesizeTargetNodeID("a-b-c.example.com:22", option.OriginAdHoc, p3)
	if err != nil {
		t.Fatalf("SynthesizeTargetNodeID(a-b-c.example.com:22): %v", err)
	}
	if id1.Equal(id2) || id1.Equal(id3) || id2.Equal(id3) {
		t.Fatalf("synthetic NodeID collision: id1=%q id2=%q id3=%q", id1, id2, id3)
	}

	// 2. Port-22 rawID starting with "adhoc-" must not collide with synthetic ad-hoc IP ID.
	pRawAdhoc := makeStubPlan(t, "adhoc-10.88.0.1-22", "ops", "10.88.0.9:22", option.OriginAdHoc)
	pIP := makeStubPlan(t, "10.88.0.1", "ops", "10.88.0.1:22", option.OriginAdHoc)
	idRawAdhoc, err := resolver.SynthesizeTargetNodeID("adhoc-10.88.0.1-22", option.OriginAdHoc, pRawAdhoc)
	if err != nil {
		t.Fatalf("SynthesizeTargetNodeID(adhoc-10.88.0.1-22): %v", err)
	}
	idIP, err := resolver.SynthesizeTargetNodeID("10.88.0.1", option.OriginAdHoc, pIP)
	if err != nil {
		t.Fatalf("SynthesizeTargetNodeID(10.88.0.1): %v", err)
	}
	if idRawAdhoc.Equal(idIP) {
		t.Fatalf("adhoc- rawID pass-through collided with IP synthID: %q", idRawAdhoc)
	}
	// Also test when rawID and endpoint host are both an adhoc-prefixed DNS hostname.
	pRawAdhocDNS := makeStubPlan(t, "adhoc-a-b.example.com", "ops", "adhoc-a-b.example.com:22", option.OriginAdHoc)
	idRawAdhocDNS, err := resolver.SynthesizeTargetNodeID("adhoc-a-b.example.com", option.OriginAdHoc, pRawAdhocDNS)
	if err != nil || idRawAdhocDNS.String() == "adhoc-a-b.example.com" {
		t.Fatalf("adhoc- prefixed hostname must not pass through raw: got=%q err=%v", idRawAdhocDNS, err)
	}

	// 3. ResolveSelection must keep all 5 distinct targets without silent drop.
	var emptyGraph inventory.Graph
	stub5 := func(_ context.Context, spec string, _ option.OptionLayer, _, _ bool) (resolver.ResolvedTargetSummary, error) {
		switch spec {
		case "a-b@c.example.com":
			return resolver.ResolvedTargetSummary{NodeLabel: "c.example.com", OriginKind: option.OriginAdHoc, Plan: p1}, nil
		case "x@c.example.com":
			return resolver.ResolvedTargetSummary{
				NodeLabel: "c.example.com", OriginKind: option.OriginAdHoc,
				Plan: makeStubPlan(t, "c.example.com", "x", "c.example.com:22", option.OriginAdHoc),
			}, nil
		case "a@b-c.example.com":
			return resolver.ResolvedTargetSummary{NodeLabel: "b-c.example.com", OriginKind: option.OriginAdHoc, Plan: p2}, nil
		case "y@b-c.example.com":
			return resolver.ResolvedTargetSummary{
				NodeLabel: "b-c.example.com", OriginKind: option.OriginAdHoc,
				Plan: makeStubPlan(t, "b-c.example.com", "y", "b-c.example.com:22", option.OriginAdHoc),
			}, nil
		case "a-b-c.example.com:22":
			return resolver.ResolvedTargetSummary{NodeLabel: "a-b-c.example.com:22", OriginKind: option.OriginAdHoc, Plan: p3}, nil
		default:
			return resolver.ResolvedTargetSummary{}, resolver.ErrInvalidTarget
		}
	}
	res5, err := resolver.ResolveSelection(ctx, emptyGraph, resolver.SelectionRequest{
		Targets: []string{"a-b@c.example.com", "x@c.example.com", "a@b-c.example.com", "y@b-c.example.com", "a-b-c.example.com:22"},
	}, stub5)
	if err != nil || len(res5.Items()) != 5 {
		t.Fatalf("expected 5 distinct items without silent drop, got len=%d items=%+v err=%v", len(res5.Items()), res5.Items(), err)
	}
}

func TestSynthID_ManagedCollisionDisambiguation(t *testing.T) {
	ctx := context.Background()

	// Managed node named "adhoc-10.88.0.1-2222" + ad-hoc 10.88.0.1:2222 must NOT collide (in either order).
	hID, _ := inventory.ParseHostID("h-col")
	ep, _ := netaddr.ParseEndpoint("10.88.0.9:22")
	hostCol, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idOps, identOps := mustIdentity(t, "id-ops", "ops", auth)
	managedAdhocName := mustManagedNode(t, inventory.NodeSpec{
		ID: mustNodeID(t, "adhoc-10.88.0.1-2222"), HostRef: hID, IdentityRef: algebraic.Some(idOps), Origin: inventory.NewOriginManaged(),
	})
	gCol, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hostCol}, Identities: []inventory.Identity{identOps}, Nodes: []inventory.Node{managedAdhocName},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	stubCol := func(_ context.Context, spec string, _ option.OptionLayer, _, _ bool) (resolver.ResolvedTargetSummary, error) {
		switch spec {
		case "adhoc-10.88.0.1-2222":
			return resolver.ResolvedTargetSummary{
				NodeLabel: "adhoc-10.88.0.1-2222", OriginKind: option.OriginManaged,
				Plan: makeStubPlan(t, "adhoc-10.88.0.1-2222", "ops", "10.88.0.9:22", option.OriginManaged),
			}, nil
		case "10.88.0.1:2222":
			return resolver.ResolvedTargetSummary{
				NodeLabel: "10.88.0.1:2222", OriginKind: option.OriginAdHoc,
				Plan: makeStubPlan(t, "10.88.0.1:2222", "ops", "10.88.0.1:2222", option.OriginAdHoc),
			}, nil
		default:
			return resolver.ResolvedTargetSummary{}, resolver.ErrInvalidTarget
		}
	}
	for _, targets := range [][]string{
		{"adhoc-10.88.0.1-2222", "10.88.0.1:2222"},
		{"10.88.0.1:2222", "adhoc-10.88.0.1-2222"},
	} {
		resCol, err := resolver.ResolveSelection(ctx, gCol, resolver.SelectionRequest{Targets: targets}, stubCol)
		if err != nil || len(resCol.Items()) != 2 {
			t.Fatalf("managed/adhoc collision for %v: len=%d err=%v", targets, len(resCol.Items()), err)
		}
		foundManaged := false
		for _, it := range resCol.Items() {
			if it.Summary.OriginKind.IsPersistedInventory() && it.NodeID.String() == "adhoc-10.88.0.1-2222" {
				foundManaged = true
			}
		}
		if !foundManaged {
			t.Fatalf("managed node must retain canonical ID adhoc-10.88.0.1-2222: %+v", resCol.Items())
		}
	}

	// 5. Adversarial double managed collision: managed nodes occupy both base and first hashed ID -> salted rehash must succeed <= 128 bytes.
	assertDoubleManagedSaltedDisambiguation(t, ctx, gCol, hostCol, identOps, managedAdhocName, hID, idOps, stubCol)
}

func assertDoubleManagedSaltedDisambiguation(
	t *testing.T,
	ctx context.Context,
	gCol inventory.Graph,
	hostCol inventory.Host,
	identOps inventory.Identity,
	managedAdhocName inventory.Node,
	hID inventory.HostID,
	idOps inventory.IdentityID,
	stubCol resolver.TargetResolveFunc,
) {
	t.Helper()
	firstHashedAdHoc := ""
	resOne, err := resolver.ResolveSelection(ctx, gCol, resolver.SelectionRequest{
		Targets: []string{"adhoc-10.88.0.1-2222", "10.88.0.1:2222"},
	}, stubCol)
	if err != nil || len(resOne.Items()) != 2 {
		t.Fatalf("setup double collision failed: err=%v", err)
	}
	for _, it := range resOne.Items() {
		if !it.Summary.OriginKind.IsPersistedInventory() {
			firstHashedAdHoc = it.NodeID.String()
		}
	}
	managedSecond := mustManagedNode(t, inventory.NodeSpec{
		ID: mustNodeID(t, firstHashedAdHoc), HostRef: hID, IdentityRef: algebraic.Some(idOps), Origin: inventory.NewOriginManaged(),
	})
	gCol2, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hostCol}, Identities: []inventory.Identity{identOps}, Nodes: []inventory.Node{managedAdhocName, managedSecond},
	})
	if err != nil {
		t.Fatalf("NewGraph(gCol2): %v", err)
	}
	stubCol2 := func(c context.Context, spec string, cli option.OptionLayer, d, a bool) (resolver.ResolvedTargetSummary, error) {
		if spec == firstHashedAdHoc {
			return resolver.ResolvedTargetSummary{
				NodeLabel: firstHashedAdHoc, OriginKind: option.OriginManaged,
				Plan: makeStubPlan(t, firstHashedAdHoc, "ops", "10.88.0.9:22", option.OriginManaged),
			}, nil
		}
		return stubCol(c, spec, cli, d, a)
	}
	resSalt, err := resolver.ResolveSelection(ctx, gCol2, resolver.SelectionRequest{
		Targets: []string{"adhoc-10.88.0.1-2222", firstHashedAdHoc, "10.88.0.1:2222"},
	}, stubCol2)
	if err != nil || len(resSalt.Items()) != 3 {
		t.Fatalf("salted disambiguation expected 3 items, got len=%d err=%v", len(resSalt.Items()), err)
	}
	for _, it := range resSalt.Items() {
		if len(it.NodeID.String()) > 128 {
			t.Fatalf("synthesized NodeID exceeded 128 bytes: len=%d id=%q", len(it.NodeID.String()), it.NodeID)
		}
	}
}

func TestResolveSelection_ExclusionMonotonicity(t *testing.T) {
	ctx := context.Background()
	var emptyGraph inventory.Graph
	stub := func(_ context.Context, spec string, _ option.OptionLayer, _, _ bool) (resolver.ResolvedTargetSummary, error) {
		switch spec {
		case "alice@app.internal":
			return resolver.ResolvedTargetSummary{
				NodeLabel: "app.internal", OriginKind: option.OriginAdHoc,
				Plan: makeStubPlan(t, "app.internal", "alice", "app.internal:22", option.OriginAdHoc),
			}, nil
		case "bob@app.internal":
			return resolver.ResolvedTargetSummary{
				NodeLabel: "app.internal", OriginKind: option.OriginAdHoc,
				Plan: makeStubPlan(t, "app.internal", "bob", "app.internal:22", option.OriginAdHoc),
			}, nil
		default:
			return resolver.ResolvedTargetSummary{}, resolver.ErrInvalidTarget
		}
	}

	baseRes, err := resolver.ResolveSelection(ctx, emptyGraph, resolver.SelectionRequest{
		Targets: []string{"alice@app.internal"},
	}, stub)
	if err != nil || len(baseRes.Items()) != 1 {
		t.Fatalf("Resolve(A, ∅) failed: items=%+v err=%v", baseRes.Items(), err)
	}
	exRes, err := resolver.ResolveSelection(ctx, emptyGraph, resolver.SelectionRequest{
		Targets:      []string{"alice@app.internal", "bob@app.internal"},
		ExcludeNodes: []string{"bob@app.internal"},
	}, stub)
	if err != nil || len(exRes.Items()) != 1 {
		t.Fatalf("Resolve(A ∪ B, ex=B) failed: items=%+v err=%v", exRes.Items(), err)
	}
	if !baseRes.Items()[0].NodeID.Equal(exRes.Items()[0].NodeID) ||
		!slices.Equal(baseRes.Items()[0].PolicySubjects, exRes.Items()[0].PolicySubjects) {
		t.Fatalf("exclusion monotonicity violated:\n  base: id=%q subjects=%v\n  excl: id=%q subjects=%v",
			baseRes.Items()[0].NodeID, baseRes.Items()[0].PolicySubjects,
			exRes.Items()[0].NodeID, exRes.Items()[0].PolicySubjects)
	}
}

func TestExclude_StaticVsEffectiveParity_RawInputLeak_AndMalformedBracketedIPv6(t *testing.T) {
	ctx := context.Background()
	g := buildTestGraph(t) // web-1 has static user "ops", port 22, host 10.0.0.2

	stub := func(_ context.Context, spec string, cli option.OptionLayer, _, _ bool) (resolver.ResolvedTargetSummary, error) {
		effUser := "ops"
		effEP := "10.0.0.2:22"
		switch spec {
		case "root@web-1":
			effUser = "root"
		case "web-1:2222":
			effEP = "10.0.0.2:2222"
		case "web-1":
		case "db-root":
			return resolver.ResolvedTargetSummary{NodeLabel: "db-root", OriginKind: option.OriginManaged, Plan: makeStubPlan(t, "db-root", "root", "10.0.0.1:22", option.OriginManaged)}, nil
		case "db-ops":
			return resolver.ResolvedTargetSummary{NodeLabel: "db-ops", OriginKind: option.OriginManaged, Plan: makeStubPlan(t, "db-ops", "ops", "10.0.0.1:22", option.OriginManaged)}, nil
		default:
			return resolver.ResolvedTargetSummary{}, resolver.ErrInvalidTarget
		}
		if u, ok := cli.User().Get(); ok {
			effUser = u.String()
		}
		if p, ok := cli.Port().Get(); ok && p == 2222 {
			effEP = "10.0.0.2:2222"
		}
		return resolver.ResolvedTargetSummary{
			NodeLabel: "web-1", OriginKind: option.OriginManaged,
			Plan: makeStubPlan(t, "web-1", effUser, effEP, option.OriginManaged),
		}, nil
	}

	// (a1) Exclude static ops@web-1 must NOT exclude effective root@web-1 (parity with FilterExplicitSummaries).
	resUserOverride, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
		Targets:      []string{"root@web-1"},
		ExcludeNodes: []string{"ops@web-1"},
	}, stub)
	if err != nil || len(resUserOverride.Items()) != 1 || resUserOverride.Items()[0].NodeID.String() != "web-1" {
		t.Fatalf("ops@web-1 must not exclude root@web-1: items=%+v err=%v", resUserOverride.Items(), err)
	}
	explicitOut, err := resolver.FilterExplicitSummaries(ctx, []resolver.ExplicitTargetSummary{
		{NodeID: mustNodeID(t, "web-1"), Plan: makeStubPlan(t, "web-1", "root", "10.0.0.2:22", option.OriginManaged)},
	}, []string{"ops@web-1"}, nil)
	if err != nil || len(explicitOut) != len(resUserOverride.Items()) {
		t.Fatalf("ResolveSelection vs FilterExplicitSummaries parity mismatch: sel=%d explicit=%d err=%v", len(resUserOverride.Items()), len(explicitOut), err)
	}
	// Parity check with All:true + CLI -l root + ExcludeNodes: ["ops@web-1"]
	uRoot, _ := option.ParseUsername("root")
	resAllCLIUser, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
		Tags:         []inventory.Tag{mustTag(t, "web")},
		CLIOptions:   option.UnsetOptionLayer().WithUser(uRoot),
		ExcludeNodes: []string{"ops@web-1"},
	}, stub)
	if err != nil || len(resAllCLIUser.Items()) != 1 || resAllCLIUser.Items()[0].NodeID.String() != "web-1" {
		t.Fatalf("ops@web-1 must not exclude web-1 under CLI -l root: items=%+v err=%v", resAllCLIUser.Items(), err)
	}
	// (a2) Exclude static web-1:22 must NOT exclude effective web-1:2222.
	resPortOverride, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
		Tags:         []inventory.Tag{mustTag(t, "web")},
		CLIOptions:   option.UnsetOptionLayer().WithPort(2222),
		ExcludeNodes: []string{"web-1:22"},
	}, stub)
	if err != nil || len(resPortOverride.Items()) != 1 || resPortOverride.Items()[0].NodeID.String() != "web-1" {
		t.Fatalf("web-1:22 must not exclude web-1 under CLI -p 2222: items=%+v err=%v", resPortOverride.Items(), err)
	}

	// (b) RawInput leak + matchGlobWithOptionalUser fallthrough:
	// Targets=["root@web-1"] with CLI -l admin (effUser="admin") must NOT be excluded by "root@web*" or "root*".
	uAdmin, _ := option.ParseUsername("admin")
	for _, exGlob := range []string{"root@web*", "root*"} {
		resGlob, gErr := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
			Targets:      []string{"root@web-1"},
			CLIOptions:   option.UnsetOptionLayer().WithUser(uAdmin),
			ExcludeNodes: []string{exGlob},
		}, stub)
		if gErr != nil || len(resGlob.Items()) != 1 || resGlob.Items()[0].NodeID.String() != "web-1" {
			t.Fatalf("glob %q wrongly excluded root@web-1 under CLI -l admin: items=%+v err=%v", exGlob, resGlob.Items(), gErr)
		}
	}

	// (c) Malformed bracketed IPv6 / host:port expressions must fail closed with ErrInvalidTarget.
	malformed := []string{
		"[::1]:99999",
		"[::gggg]",
		"root@[::1]:99999",
		"[2001:db8::1]:0",
		"[2001:db8::1]:abc",
		"[::1]extra",
		"[127.0.0.1]:22",
		"[127.0.0.1]",
		"[::1]:*",
		"web-[12]:99999",
		"a@b@[12]",
	}
	for _, expr := range malformed {
		if _, mErr := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
			Targets:      []string{"web-1"},
			ExcludeNodes: []string{expr},
		}, stub); !errors.Is(mErr, resolver.ErrInvalidTarget) {
			t.Fatalf("malformed exclude %q expected ErrInvalidTarget, got %v", expr, mErr)
		}
	}
}

func TestResolveSelection_WhitespacePlaybookFallbackAndManagedConflict(t *testing.T) {
	ctx := context.Background()
	g := buildTestGraph(t)
	stub := func(_ context.Context, spec string, _ option.OptionLayer, _, _ bool) (resolver.ResolvedTargetSummary, error) {
		switch spec {
		case "web-1", "web-alias":
			return resolver.ResolvedTargetSummary{NodeLabel: "web-1", OriginKind: option.OriginManaged, Plan: makeStubPlan(t, "web-1", "ops", "10.0.0.2:22", option.OriginManaged)}, nil
		case "root@web-1":
			return resolver.ResolvedTargetSummary{NodeLabel: "web-1", OriginKind: option.OriginManaged, Plan: makeStubPlan(t, "web-1", "root", "10.0.0.2:22", option.OriginManaged)}, nil
		case "ubuntu@web-1":
			return resolver.ResolvedTargetSummary{NodeLabel: "web-1", OriginKind: option.OriginManaged, Plan: makeStubPlan(t, "web-1", "ubuntu", "10.0.0.2:22", option.OriginManaged)}, nil
		case "db-root":
			return resolver.ResolvedTargetSummary{NodeLabel: "db-root", OriginKind: option.OriginManaged, Plan: makeStubPlan(t, "db-root", "root", "10.0.0.1:22", option.OriginManaged)}, nil
		case "db-ops":
			return resolver.ResolvedTargetSummary{NodeLabel: "db-ops", OriginKind: option.OriginManaged, Plan: makeStubPlan(t, "db-ops", "ops", "10.0.0.1:22", option.OriginManaged)}, nil
		default:
			return resolver.ResolvedTargetSummary{}, resolver.ErrInvalidTarget
		}
	}

	// Whitespace-only Nodes/Targets must NOT disable PlaybookSelector fallback.
	pbSel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Tags: []inventory.Tag{mustTag(t, "web")}})
	resFB, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
		Nodes:            []string{"   ", "\t"},
		Targets:          []string{" "},
		PlaybookSelector: algebraic.Some(pbSel),
	}, stub)
	if err != nil || len(resFB.Items()) != 1 || resFB.Items()[0].NodeID.String() != "web-1" {
		t.Fatalf("whitespace-only Nodes/Targets must fall back to PlaybookSelector: items=%+v err=%v", resFB.Items(), err)
	}

	// Excluding root@web-1 from ["root@web-1", "ubuntu@web-1"] must keep ubuntu@web-1 (not drop before exclusion).
	resKeepUbuntu, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
		Targets:      []string{"root@web-1", "ubuntu@web-1"},
		ExcludeNodes: []string{"root@web-1"},
	}, stub)
	if err != nil || len(resKeepUbuntu.Items()) != 1 {
		t.Fatalf("expected ubuntu@web-1 to survive when root@web-1 is excluded: items=%+v err=%v", resKeepUbuntu.Items(), err)
	}
	if hops := resKeepUbuntu.Items()[0].Summary.Plan.Hops().Slice(); len(hops) != 1 || hops[0].Username().String() != "ubuntu" {
		t.Fatalf("surviving target expected user ubuntu, got %+v", hops)
	}

	// Two surviving conflicting effective views of the same managed node must fail closed instead of silent drop.
	if _, cErr := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
		Targets: []string{"root@web-1", "ubuntu@web-1"},
	}, stub); !errors.Is(cErr, resolver.ErrInvalidRequest) {
		t.Fatalf("conflicting surviving managed candidates expected ErrInvalidRequest, got %v", cErr)
	}

	// Same managed node via ID + alias with identical effective (user, endpoint) must still deduplicate cleanly.
	resDedup, err := resolver.ResolveSelection(ctx, g, resolver.SelectionRequest{
		Targets: []string{"web-1", "web-alias"},
	}, stub)
	if err != nil || len(resDedup.Items()) != 1 || resDedup.Items()[0].NodeID.String() != "web-1" {
		t.Fatalf("identical managed ID+alias should deduplicate to 1 item: items=%+v err=%v", resDedup.Items(), err)
	}
}

type steppingTestTimer struct {
	ch chan time.Time
}

func (t *steppingTestTimer) C() <-chan time.Time        { return t.ch }
func (t *steppingTestTimer) Stop() bool                 { return true }
func (t *steppingTestTimer) Reset(d time.Duration) bool { return true }

type manualTestClock struct {
	mu           sync.Mutex
	now          time.Time
	lastTimerDur time.Duration
	lastTimer    *steppingTestTimer
}

func (c *manualTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *manualTestClock) Since(t time.Time) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now.Sub(t)
}

func (c *manualTestClock) NewTimer(d time.Duration) ports.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastTimerDur = d
	tm := &steppingTestTimer{ch: make(chan time.Time, 1)}
	c.lastTimer = tm
	return tm
}

func (c *manualTestClock) Sleep(ctx context.Context, d time.Duration) error {
	return nil
}

func (c *manualTestClock) fireTimer() {
	c.mu.Lock()
	tm := c.lastTimer
	now := c.now
	c.mu.Unlock()
	if tm != nil {
		select {
		case tm.ch <- now:
		default:
		}
	}
}

type funcDNSResolver struct {
	lookupIP    func(ctx context.Context, host string, family option.AddressFamily) (ports.DNSIPResult, error)
	lookupCNAME func(ctx context.Context, host string) (ports.DNSCNAMEResult, error)
}

func (f funcDNSResolver) LookupIP(ctx context.Context, host string, family option.AddressFamily) (ports.DNSIPResult, error) {
	return f.lookupIP(ctx, host, family)
}

func (f funcDNSResolver) LookupCNAME(ctx context.Context, host string) (z ports.DNSCNAMEResult, err error) {
	if f.lookupCNAME != nil {
		return f.lookupCNAME(ctx, host)
	}
	return z, ports.ErrNotFound
}

func (f funcDNSResolver) LookupSSHFP(context.Context, netaddr.CanonicalHost) (z ports.DNSSSHFPResult, err error) {
	return z, ports.ErrNotFound
}

func TestDNSBudget_ContextIsolation_ErrorPreservation_NegativeClock_NilAndRace(t *testing.T) {
	// 1. Nil receiver must fail closed without panic.
	var nilBudget *resolver.DNSBudget
	if _, err := nilBudget.LookupIP(context.Background(), resolver.NewDNSAdapter(nil), "example.com", option.AddressFamilyAny); !errors.Is(err, resolver.ErrInvalidRequest) {
		t.Fatalf("nil DNSBudget.LookupIP expected ErrInvalidRequest, got %v", err)
	}

	// 2. Context pinning (clock == nil): canceling ctx1 must NOT poison ctx2; canceling ctx2 must cancel call 2.
	wallBudget := resolver.NewDNSBudget(nil, 2*time.Second)
	defer wallBudget.Close()
	ctx1, cancel1 := context.WithCancel(context.Background())
	adapterOK := resolver.NewDNSAdapter(funcDNSResolver{
		lookupIP: func(callCtx context.Context, _ string, _ option.AddressFamily) (z ports.DNSIPResult, err error) {
			return z, ports.ErrNotFound
		},
	})
	_, _ = wallBudget.LookupIP(ctx1, adapterOK, "a.example", option.AddressFamilyAny)
	cancel1()

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	if _, err := wallBudget.LookupIP(ctx2, adapterOK, "b.example", option.AddressFamilyAny); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("canceling ctx1 poisoned subsequent call with live ctx2: got %v, want ErrNotFound", err)
	}

	ctxLive1, cancelLive1 := context.WithCancel(context.Background())
	defer cancelLive1()
	wallBudget2 := resolver.NewDNSBudget(nil, 5*time.Second)
	defer wallBudget2.Close()
	_, _ = wallBudget2.LookupIP(ctxLive1, adapterOK, "a.example", option.AddressFamilyAny)

	ctxCancel2, cancelCall2 := context.WithCancel(context.Background())
	adapterWait := resolver.NewDNSAdapter(funcDNSResolver{
		lookupIP: func(callCtx context.Context, _ string, _ option.AddressFamily) (z ports.DNSIPResult, err error) {
			cancelCall2()
			select {
			case <-callCtx.Done():
				return z, callCtx.Err()
			case <-time.After(500 * time.Millisecond):
				return z, errors.New("ctx2 cancellation ignored")
			}
		},
	})
	if _, err := wallBudget2.LookupIP(ctxCancel2, adapterWait, "b.example", option.AddressFamilyAny); !errors.Is(err, context.Canceled) {
		t.Fatalf("call 2 did not observe ctx2 cancellation: got %v, want context.Canceled", err)
	}

	// 3. Timeout error misattribution: non-context DNS error (ErrNXDOMAIN) must NOT be overwritten when timer races.
	errNXDOMAIN := errors.New("nxdomain")
	clk := &manualTestClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	clkBudget := resolver.NewDNSBudget(clk, time.Second)
	defer clkBudget.Close()
	adapterRaceErr := resolver.NewDNSAdapter(funcDNSResolver{
		lookupIP: func(callCtx context.Context, _ string, _ option.AddressFamily) (z ports.DNSIPResult, err error) {
			clk.fireTimer()
			<-callCtx.Done()
			return z, errNXDOMAIN
		},
	})
	if _, err := clkBudget.LookupIP(context.Background(), adapterRaceErr, "missing.example", option.AddressFamilyAny); !errors.Is(err, errNXDOMAIN) {
		t.Fatalf("non-timeout DNS error overwritten by racing timer: got %v, want %v", err, errNXDOMAIN)
	}

	// 4. Negative elapsed clock jump must NOT inflate remaining budget beyond total.
	clkBack := &manualTestClock{now: time.Date(2026, 6, 1, 0, 1, 0, 0, time.UTC)}
	backBudget := resolver.NewDNSBudget(clkBack, time.Second)
	defer backBudget.Close()
	_, _ = backBudget.LookupIP(context.Background(), adapterOK, "first.example", option.AddressFamilyAny)
	clkBack.mu.Lock()
	clkBack.now = clkBack.now.Add(-10 * time.Second)
	clkBack.mu.Unlock()
	_, _ = backBudget.LookupIP(context.Background(), adapterOK, "second.example", option.AddressFamilyAny)
	clkBack.mu.Lock()
	gotDur := clkBack.lastTimerDur
	clkBack.mu.Unlock()
	if gotDur > time.Second {
		t.Fatalf("negative elapsed inflated budget timer to %v (> 1s)", gotDur)
	}

	// 5. Concurrent calls under -race must be race-free.
	raceBudget := resolver.NewDNSBudget(nil, 2*time.Second)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, _ = raceBudget.LookupIP(context.Background(), adapterOK, "race.example", option.AddressFamilyAny)
		})
	}
	wg.Wait()
	raceBudget.Close()

	// 6. Closed budget must reject subsequent calls with context.Canceled and cancel in-flight calls.
	if _, err := raceBudget.LookupIP(context.Background(), adapterOK, "after-close.example", option.AddressFamilyAny); !errors.Is(err, context.Canceled) {
		t.Fatalf("closed DNSBudget expected context.Canceled, got %v", err)
	}
	inflightBudget := resolver.NewDNSBudget(nil, 5*time.Second)
	entered := make(chan struct{})
	adapterBlock := resolver.NewDNSAdapter(funcDNSResolver{
		lookupIP: func(callCtx context.Context, _ string, _ option.AddressFamily) (z ports.DNSIPResult, err error) {
			close(entered)
			<-callCtx.Done()
			return z, callCtx.Err()
		},
	})
	errCh := make(chan error, 1)
	var closeWG sync.WaitGroup
	closeWG.Go(func() {
		_, lErr := inflightBudget.LookupIP(context.Background(), adapterBlock, "block.example", option.AddressFamilyAny)
		errCh <- lErr
	})
	<-entered
	inflightBudget.Close()
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("Close() must cancel in-flight call with context.Canceled, got %v", err)
	}
	closeWG.Wait()

	// 7. Genuine clock budget expiration when fn returns callCtx.Err() must map to context.DeadlineExceeded.
	clkExp := &manualTestClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	expBudget := resolver.NewDNSBudget(clkExp, time.Second)
	defer expBudget.Close()
	adapterTimeout := resolver.NewDNSAdapter(funcDNSResolver{
		lookupIP: func(callCtx context.Context, _ string, _ option.AddressFamily) (z ports.DNSIPResult, err error) {
			clkExp.fireTimer()
			<-callCtx.Done()
			return z, callCtx.Err()
		},
	})
	if _, err := expBudget.LookupIP(context.Background(), adapterTimeout, "slow.example", option.AddressFamilyAny); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("genuine budget expiration expected context.DeadlineExceeded, got %v", err)
	}
}

func TestResolveTargetAuthSubjectsWithOptions_CLIPortOverrideAndASCIIFolding(t *testing.T) {
	g := buildAuthSubjectsTestGraph(t)

	// Without CLI -p, 10.0.0.1 defaults to port 22 -> db-ops, db-root.
	resDefault := resolver.ResolveTargetAuthSubjectsWithOptions(g, "10.0.0.1", option.UnsetOptionLayer())
	if resDefault.Kind() != resolver.TargetAuthSubjectManagedMultiple || !slices.Equal(resDefault.Subjects(), []string{"db-ops", "db-root"}) {
		t.Fatalf("default port expected db-ops/db-root, got kind=%s subjects=%v", resDefault.Kind(), resDefault.Subjects())
	}

	// With CLI -p 2222, 10.0.0.1 overrides default port 22 -> app-2222.
	resCLIPort := resolver.ResolveTargetAuthSubjectsWithOptions(g, "10.0.0.1", option.UnsetOptionLayer().WithPort(2222))
	if resCLIPort.Kind() != resolver.TargetAuthSubjectManagedSingle || resCLIPort.PrimaryID() != "app-2222" {
		t.Fatalf("CLI -p 2222 expected app-2222, got kind=%s primary=%q subjects=%v", resCLIPort.Kind(), resCLIPort.PrimaryID(), resCLIPort.Subjects())
	}

	// CLI -p 2222 overrides inline :22 (matching CLIOptions.Compose(InlineLayer)).
	resOverrideInline := resolver.ResolveTargetAuthSubjectsWithOptions(g, "10.0.0.1:22", option.UnsetOptionLayer().WithPort(2222))
	if resOverrideInline.Kind() != resolver.TargetAuthSubjectManagedSingle || resOverrideInline.PrimaryID() != "app-2222" {
		t.Fatalf("CLI -p 2222 over inline :22 expected app-2222, got kind=%s primary=%q", resOverrideInline.Kind(), resOverrideInline.PrimaryID())
	}

	// Non-ASCII Unicode case-fold lookalikes ('İ' U+0130, 'K' U+212A) must NOT fold to ASCII 'i'/'k'.
	var emptyGraph inventory.Graph
	resLookalike := resolver.ResolveTargetAuthSubjectsWithOptions(emptyGraph, "\u212a8s.local", option.UnsetOptionLayer())
	if slices.Contains(resLookalike.Subjects(), "k8s.local") {
		t.Fatalf("non-ASCII Kelvin sign must not fold into ASCII k8s.local: %v", resLookalike.Subjects())
	}
}

func TestNewResolvedTarget_OptionalFieldValidation(t *testing.T) {
	ep, _ := netaddr.ParseEndpoint("10.30.0.5:22")
	unset := option.UnsetOptionLayer()
	pol, _ := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	cp := makeStubPlan(t, "web-1", "ops", "10.30.0.5:22", option.OriginManaged)
	base := func() resolver.ResolvedTargetSpec {
		return resolver.ResolvedTargetSpec{
			NodeID: "web-1",
			Origin: inventory.NewOriginManaged(),
			Policy: pol,
			Plan:   cp,
		}
	}

	var zeroHostID inventory.HostID
	var zeroLaunch execution.LaunchProfile
	var zeroPriv inventory.PrivilegePolicy
	var zeroRef secret.Ref
	var zeroAlias inventory.Alias
	var zeroTag inventory.Tag

	cases := []struct {
		name   string
		mutate func(*resolver.ResolvedTargetSpec)
	}{
		{"invalid_host_id", func(s *resolver.ResolvedTargetSpec) { s.HostID = algebraic.Some(zeroHostID) }},
		{"invalid_node_execution", func(s *resolver.ResolvedTargetSpec) { s.NodeExecution = algebraic.Some(zeroLaunch) }},
		{"invalid_global_execution", func(s *resolver.ResolvedTargetSpec) { s.GlobalExecution = algebraic.Some(zeroLaunch) }},
		{"invalid_privilege", func(s *resolver.ResolvedTargetSpec) { s.Privilege = algebraic.Some(zeroPriv) }},
		{"invalid_priv_password_ref", func(s *resolver.ResolvedTargetSpec) { s.PrivilegePasswordRef = algebraic.Some(zeroRef) }},
		{"invalid_alias", func(s *resolver.ResolvedTargetSpec) { s.Aliases = []inventory.Alias{zeroAlias} }},
		{"invalid_host_alias", func(s *resolver.ResolvedTargetSpec) { s.HostAliases = []inventory.Alias{zeroAlias} }},
		{"invalid_tag", func(s *resolver.ResolvedTargetSpec) { s.Tags = []inventory.Tag{zeroTag} }},
		{"invalid_profile_tag", func(s *resolver.ResolvedTargetSpec) { s.ProfileTags = []inventory.Tag{zeroTag} }},
		{"invalid_host_tag", func(s *resolver.ResolvedTargetSpec) { s.HostTags = []inventory.Tag{zeroTag} }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := base()
			tc.mutate(&spec)
			rt := resolver.NewResolvedTarget(spec)
			if rt.IsValid() {
				t.Fatalf("NewResolvedTarget(%s) must fail closed, got valid target", tc.name)
			}
		})
	}
}

func mustTag(t *testing.T, raw string) inventory.Tag {
	t.Helper()
	tg, err := inventory.ParseTag(raw)
	if err != nil {
		t.Fatalf("ParseTag(%q): %v", raw, err)
	}
	return tg
}
