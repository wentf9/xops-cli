package inventory_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

func TestResolveTarget_CanonicalPlanDigestParityAndTier2Precedence(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	h := newInvHarness(t, nil)
	refPass, err := secret.NewRef(testStoreName, "vm39-root-pass")
	if err != nil {
		t.Fatalf("NewRef: %v", err)
	}
	authPass, err := inventory.NewAuthPassword(refPass)
	if err != nil {
		t.Fatalf("NewAuthPassword: %v", err)
	}
	hostJump := mustHostWithAliases(t, "h-jump", "10.0.0.254", 22)
	hostVM39 := mustHostWithAliases(t, "h-vm39", "10.0.0.1", 10039, "vm39-host")
	hostVM22 := mustHostWithAliases(t, "h-vm22", "10.0.0.1", 22)
	hostV6 := mustHostWithAliases(t, "h-v6", "2001:db8::39", 2222)
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idRoot := mustIdentWithAuth(t, "id-root-pass", "root", authPass)
	idJump := mustIdentWithAuth(t, "id-jump", "jumpuser", agentAuth)
	for _, host := range []inventory.Host{hostJump, hostVM39, hostVM22, hostV6} {
		mustCreateHost(t, h.svc, host)
	}
	mustCreateIdentity(t, h.svc, idJump)
	mustCreateIdentity(t, h.svc, idRoot)

	jumpNode := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "bastion"), HostRef: hostJump.ID(), IdentityRef: algebraic.Some(idJump.ID()), Origin: inventory.NewOriginManaged(),
	})
	vm39Alias, _ := inventory.ParseAlias("vm39-alias")
	jumpRoute, _ := option.ParseProxyJump("bastion")
	vm39Node := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-vm39"), HostRef: hostVM39.ID(), IdentityRef: algebraic.Some(idRoot.ID()),
		Aliases: []inventory.Alias{vm39Alias}, Proxy: jumpRoute, Origin: inventory.NewOriginManaged(),
	})
	vm22Node := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-vm22"), HostRef: hostVM22.ID(), IdentityRef: algebraic.Some(idRoot.ID()), Origin: inventory.NewOriginManaged(),
	})
	v6Node := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod-v6"), HostRef: hostV6.ID(), IdentityRef: algebraic.Some(idRoot.ID()), Origin: inventory.NewOriginManaged(),
	})
	for _, n := range []inventory.Node{jumpNode, vm39Node, vm22Node, v6Node} {
		mustCreateNode(t, h.svc, n)
	}

	rootUser, _ := option.ParseUsername("root")
	assertProdVM39DigestParityAndTier2Port(t, ctx, h, rootUser, refPass)
}

func assertProdVM39DigestParityAndTier2Port(t *testing.T, ctx context.Context, h *invTestHarness, rootUser option.Username, refPass secret.Ref) {
	t.Helper()
	base, err := h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "prod-vm39"})
	if err != nil {
		t.Fatalf("baseline ResolveTarget(prod-vm39): %v", err)
	}
	assertMatchedProdVM39(t, "baseline", base, refPass)
	wantDigest := base.Plan().PlanDigest()

	variants := []struct {
		name string
		req  ucinv.ResolveTargetRequest
	}{
		{"node_alias", ucinv.ResolveTargetRequest{Target: "vm39-alias"}},
		{"user_host_port", ucinv.ResolveTargetRequest{Target: "root@10.0.0.1:10039"}},
		{"user_host_cli_port", ucinv.ResolveTargetRequest{Target: "root@10.0.0.1", CLIOptions: option.UnsetOptionLayer().WithPort(10039)}},
		{"host_port_cli_user", ucinv.ResolveTargetRequest{Target: "10.0.0.1:10039", CLIOptions: option.UnsetOptionLayer().WithUser(rootUser)}},
		{"host_cli_user_and_port", ucinv.ResolveTargetRequest{Target: "10.0.0.1", CLIOptions: option.UnsetOptionLayer().WithUser(rootUser).WithPort(10039)}},
		{"host_port_omitted_user", ucinv.ResolveTargetRequest{Target: "10.0.0.1:10039"}},
		{"host_alias", ucinv.ResolveTargetRequest{Target: "root@vm39-host"}},
		{"host_id", ucinv.ResolveTargetRequest{Target: "root@h-vm39"}},
	}
	for _, tc := range variants {
		rt, rErr := h.svc.ResolveTarget(ctx, tc.req)
		if rErr != nil {
			t.Fatalf("%s: ResolveTarget 失败: %v", tc.name, rErr)
		}
		assertMatchedProdVM39(t, tc.name, rt, refPass)
		if !rt.Plan().PlanDigest().Equal(wantDigest) {
			t.Fatalf("%s: PlanDigest 与规范 NodeID 不一致 (got=%s want=%s)", tc.name, rt.Plan().PlanDigest(), wantDigest)
		}
		if rt.Policy().OriginalHost().String() != "prod-vm39" {
			t.Fatalf("%s: OriginalHost = %q, want prod-vm39", tc.name, rt.Policy().OriginalHost())
		}
	}

	rtV6, err := h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "root@[2001:db8:0:0::39]:2222"})
	if err != nil || rtV6.NodeID() != "prod-v6" {
		t.Fatalf("IPv6 端点应命中 prod-v6: node=%q err=%v", rtV6.NodeID(), err)
	}

	svcGlobalPort, err := ucinv.NewService(ucinv.ServiceConfig{
		Store:         h.store,
		GlobalOptions: option.UnsetOptionLayer().WithPort(10039),
	})
	if err != nil {
		t.Fatalf("NewService(globalPort): %v", err)
	}
	rtGP, err := svcGlobalPort.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "root@10.0.0.1"})
	if err != nil || rtGP.NodeID() != "prod-vm22" {
		t.Fatalf("Tier-3 globalOptions.Port 不得倒置 Tier-2 匹配：root@10.0.0.1 期望 prod-vm22，实际 node=%q err=%v", rtGP.NodeID(), err)
	}
}

func assertMatchedProdVM39(t *testing.T, label string, rt ucinv.ResolvedTarget, wantRef secret.Ref) {
	t.Helper()
	if rt.NodeID() != "prod-vm39" || rt.OriginKind() != option.OriginManaged {
		t.Fatalf("%s: 期望 managed/prod-vm39，实际 origin=%s node=%q", label, rt.OriginKind(), rt.NodeID())
	}
	hops := rt.Plan().Hops().Slice()
	if len(hops) != 2 || hops[0].NodeID() != "bastion" || hops[1].NodeID() != "prod-vm39" {
		t.Fatalf("%s: 跳板拓扑异常: %+v", label, hops)
	}
	if hops[1].Endpoint().String() != "10.0.0.1:10039" || hops[1].Username().String() != "root" {
		t.Fatalf("%s: 终点失配: ep=%s user=%s", label, hops[1].Endpoint(), hops[1].Username())
	}
	assertPasswordRefEqual(t, label, hops[1].Auth(), wantRef)
}

func TestResolveTarget_SiblingHostAliasDeferralAndDisambiguation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	h := newInvHarness(t, nil)
	refRoot, _ := secret.NewRef(testStoreName, "root-pw")
	refOps, _ := secret.NewRef(testStoreName, "ops-pw")
	authRoot, _ := inventory.NewAuthPassword(refRoot)
	authOps, _ := inventory.NewAuthPassword(refOps)

	hostShared := mustHostWithAliases(t, "h-shared", "10.0.0.10", 22, "vm")
	hostFQDN22 := mustHostWithAliases(t, "h-fqdn22", "web.example.com", 22)
	hostFQDN10039 := mustHostWithAliases(t, "h-fqdn10039", "web.example.com", 10039)
	hostDup := mustHostWithAliases(t, "h-dup", "10.0.0.20", 22)
	idRoot := mustIdentWithAuth(t, "id-root", "root", authRoot)
	idOps := mustIdentWithAuth(t, "id-ops", "ops", authOps)
	for _, host := range []inventory.Host{hostShared, hostFQDN22, hostFQDN10039, hostDup} {
		mustCreateHost(t, h.svc, host)
	}
	mustCreateIdentity(t, h.svc, idRoot)
	mustCreateIdentity(t, h.svc, idOps)

	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "vm"), HostRef: hostShared.ID(), IdentityRef: algebraic.Some(idRoot.ID()), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "vm-ops"), HostRef: hostShared.ID(), IdentityRef: algebraic.Some(idOps.ID()), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "web.example.com"), HostRef: hostFQDN22.ID(), IdentityRef: algebraic.Some(idOps.ID()), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "web-root"), HostRef: hostFQDN10039.ID(), IdentityRef: algebraic.Some(idRoot.ID()), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "dup-b"), HostRef: hostDup.ID(), IdentityRef: algebraic.Some(idRoot.ID()), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "dup-a"), HostRef: hostDup.ID(), IdentityRef: algebraic.Some(idOps.ID()), Origin: inventory.NewOriginManaged(),
	}))

	rtVMOps, err := h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "ops@vm"})
	if err != nil || rtVMOps.NodeID() != "vm-ops" {
		t.Fatalf("ops@vm 期望命中 vm-ops，实际 node=%q err=%v", rtVMOps.NodeID(), err)
	}
	leafOps, _ := rtVMOps.Plan().Target()
	assertPasswordRefEqual(t, "ops@vm", leafOps.Auth(), refOps)

	rtWebRoot, err := h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "root@web.example.com:10039"})
	if err != nil || rtWebRoot.NodeID() != "web-root" {
		t.Fatalf("root@web.example.com:10039 期望命中 web-root，实际 node=%q err=%v", rtWebRoot.NodeID(), err)
	}
	rtAdHoc, err := h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "admin@web.example.com:10039"})
	if err != nil || rtAdHoc.OriginKind() != option.OriginAdHoc {
		t.Fatalf("admin@web.example.com:10039 期望回退 AdHoc，实际 origin=%s err=%v", rtAdHoc.OriginKind(), err)
	}

	_, err = h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "10.0.0.20:22"})
	if !errors.Is(err, ucinv.ErrAmbiguousTarget) || !strings.Contains(err.Error(), "dup-a, dup-b") {
		t.Fatalf("10.0.0.20:22 期望 ErrAmbiguousTarget(dup-a, dup-b)，实际=%v", err)
	}
	rtResolved, err := h.svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "ops@10.0.0.20:22"})
	if err != nil || rtResolved.NodeID() != "dup-a" {
		t.Fatalf("ops@10.0.0.20:22 期望命中 dup-a，实际 node=%q err=%v", rtResolved.NodeID(), err)
	}
}

func assertPasswordRefEqual(t *testing.T, label string, auth inventory.AuthMethod, want secret.Ref) {
	t.Helper()
	switch v := auth.(type) {
	case *inventory.AuthPassword:
		got, ok := v.PasswordRef().Get()
		if !ok || !got.Equal(want) {
			t.Fatalf("%s: AuthPassword ref = (%v, %v), want %s", label, got, ok, want)
		}
	case *inventory.AuthPrivateKey, *inventory.AuthAgent, *inventory.AuthKeyboardInteractive, *inventory.AuthComposite:
		t.Fatalf("%s: 期望 *AuthPassword(%s)，实际=%T", label, want, auth)
	default:
		t.Fatalf("%s: 未知认证类型=%T", label, auth)
	}
}

func mustIdentWithAuth(t *testing.T, id, user string, auth inventory.AuthMethod) inventory.Identity {
	t.Helper()
	iid, err := inventory.ParseIdentityID(id)
	if err != nil {
		t.Fatalf("ParseIdentityID(%q): %v", id, err)
	}
	u, err := option.ParseUsername(user)
	if err != nil {
		t.Fatalf("ParseUsername(%q): %v", user, err)
	}
	out, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: u, Auth: auth})
	if err != nil {
		t.Fatalf("NewIdentity(%q): %v", id, err)
	}
	return out
}
