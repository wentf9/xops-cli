package inventory_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

func TestResolveTarget_ProxyJumpRightToLeftOverrideCycleAndDepth(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertCommaChainCycleRejected(t)
	assertDiamondCrossCycleRejected(t)
	assertCommaChainOverrideAndPercentJ(t)
	assertCommaChainEnforcesMaxJumpDepth(t)
}

func assertCommaChainCycleRejected(t *testing.T) {
	t.Helper()
	svc, err := ucinv.NewService(ucinv.ServiceConfig{Env: mustLocalEnv(t, nil)})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	cli := option.UnsetOptionLayer().WithProxyRoute(mustProxyJump(t, "198.51.100.1,198.51.100.2,198.51.100.1"))
	if _, err := svc.ResolveTarget(context.Background(), ucinv.ResolveTargetRequest{
		Target:     "ops@198.51.100.9",
		CLIOptions: cli,
	}); !errors.Is(err, ucinv.ErrProxyJumpCycle) || !errors.Is(err, inventory.ErrProxyJumpCycle) {
		t.Fatalf("-J j1,j2,j1 环路期望 ErrProxyJumpCycle，实际=%v", err)
	}
}

func assertDiamondCrossCycleRejected(t *testing.T) {
	t.Helper()
	h := newInvHarness(t, nil)
	h1 := mustTestHost(t, "h-c1", "198.51.100.1", 22)
	h2 := mustTestHost(t, "h-c2", "198.51.100.2", 22)
	h3 := mustTestHost(t, "h-c3", "198.51.100.3", 22)
	idU := mustTestIdentity(t, "id-c", "u1", mustAgentAuth(t))
	for _, host := range []inventory.Host{h1, h2, h3} {
		mustCreateHost(t, h.svc, host)
	}
	mustCreateIdentity(t, h.svc, idU)
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "jump2"), HostRef: h2.ID(), IdentityRef: algebraic.Some(idU.ID()), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "jump1"), HostRef: h1.ID(), IdentityRef: algebraic.Some(idU.ID()),
		Proxy: mustProxyJump(t, "jump2"), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "app"), HostRef: h3.ID(), IdentityRef: algebraic.Some(idU.ID()), Origin: inventory.NewOriginManaged(),
	}))
	if _, err := h.svc.ResolveTarget(context.Background(), ucinv.ResolveTargetRequest{
		Target:     "app",
		CLIOptions: option.UnsetOptionLayer().WithProxyRoute(mustProxyJump(t, "jump1,jump2")),
	}); !errors.Is(err, ucinv.ErrProxyJumpCycle) {
		t.Fatalf("交叉环路 jump1->jump2 + app->jump1,jump2 期望 ErrProxyJumpCycle，实际=%v", err)
	}
}

func assertCommaChainOverrideAndPercentJ(t *testing.T) {
	t.Helper()
	h := newInvHarness(t, nil)
	hOld := mustTestHost(t, "h-old", "198.51.100.99", 22)
	hNew := mustTestHost(t, "h-new", "198.51.100.10", 22)
	hJ2 := mustTestHost(t, "h-j2", "198.51.100.20", 22)
	kpJ2, err := inventory.ParseKeyPathSpec("/keys/j2_id")
	if err != nil {
		t.Fatalf("ParseKeyPathSpec: %v", err)
	}
	certPctJ, err := option.ParsePathListEntries([]string{"/keys/%j_cert.pub"})
	if err != nil {
		t.Fatalf("ParsePathListEntries: %v", err)
	}
	pkJ2, err := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kpJ2), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	if err != nil {
		t.Fatalf("NewAuthPrivateKey: %v", err)
	}
	idOld := mustTestIdentity(t, "id-old", "old", mustAgentAuth(t))
	idNew := mustTestIdentity(t, "id-new", "new", mustAgentAuth(t))
	idJ2 := mustTestIdentity(t, "id-j2", "mid", pkJ2)
	for _, host := range []inventory.Host{hOld, hNew, hJ2} {
		mustCreateHost(t, h.svc, host)
	}
	for _, ident := range []inventory.Identity{idOld, idNew, idJ2} {
		mustCreateIdentity(t, h.svc, ident)
	}
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "old-bastion"), HostRef: hOld.ID(), IdentityRef: algebraic.Some(idOld.ID()), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "new-bastion"), HostRef: hNew.ID(), IdentityRef: algebraic.Some(idNew.ID()), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "j2"), HostRef: hJ2.ID(), IdentityRef: algebraic.Some(idJ2.ID()),
		Proxy:   mustProxyJump(t, "old-bastion"),
		Options: option.UnsetOptionLayer().WithCertificateFiles(certPctJ).WithIdentitiesOnly(true).WithBatchMode(true),
		Origin:  inventory.NewOriginManaged(),
	}))
	res, err := h.svc.ResolveTarget(context.Background(), ucinv.ResolveTargetRequest{
		Target:     "ops@198.51.100.30",
		CLIOptions: option.UnsetOptionLayer().WithProxyRoute(mustProxyJump(t, "new-bastion,j2")),
	})
	if err != nil {
		t.Fatalf("ResolveTarget(-J new-bastion,j2): %v", err)
	}
	hops := res.Plan().HopSlice()
	if len(hops) != 3 || hops[0].Endpoint().Host().String() != "198.51.100.10" || hops[1].Endpoint().Host().String() != "198.51.100.20" {
		t.Fatalf("期望 [new-bastion, j2, target]（覆盖 old-bastion），实际=%d 跳 %+v", len(hops), hops)
	}
	pk, okPK := hops[1].Auth().(*inventory.AuthPrivateKey)
	if !okPK || len(pk.CertPaths()) != 1 || pk.CertPaths()[0].String() != "/keys/new-bastion_cert.pub" {
		t.Fatalf("中间跳 %%j 展开失配，期望 /keys/new-bastion_cert.pub，实际=%#v", hops[1].Auth())
	}
}

func assertCommaChainEnforcesMaxJumpDepth(t *testing.T) {
	t.Helper()
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Env:          mustLocalEnv(t, nil),
		MaxJumpDepth: 2,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	cli := option.UnsetOptionLayer().WithProxyRoute(mustProxyJump(t, "198.51.100.1,198.51.100.2,198.51.100.3"))
	if _, err := svc.ResolveTarget(context.Background(), ucinv.ResolveTargetRequest{
		Target:     "ops@198.51.100.9",
		CLIOptions: cli,
	}); !errors.Is(err, ucinv.ErrProxyJumpDepthExceeded) {
		t.Fatalf("逗号链深度超限期望 ErrProxyJumpDepthExceeded，实际=%v", err)
	}
}

func TestResolveTarget_INVD3ManagedBastionAndPercentBoundary(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertManagedBastionInheritsPolicyNotLeafKeys(t)
	assertPercentExpansionSingleBoundaryRejectsPercent(t)
}

func assertManagedBastionInheritsPolicyNotLeafKeys(t *testing.T) {
	t.Helper()
	bastionKP, _ := inventory.ParseKeyPathSpec("/keys/bastion_id")
	bastionPK, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(bastionKP), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	leafKey, _ := option.ParsePathListEntries([]string{"/keys/leaf_id"})

	h := newInvHarness(t, nil)
	hBast := mustTestHost(t, "h-bast", "198.51.100.10", 22)
	idBast := mustTestIdentity(t, "id-bast", "jump", bastionPK)
	mustCreateHost(t, h.svc, hBast)
	mustCreateIdentity(t, h.svc, idBast)
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "bastion"), HostRef: hBast.ID(), IdentityRef: algebraic.Some(idBast.ID()),
		Options: option.UnsetOptionLayer().
			WithIdentitiesOnly(true).
			WithBatchMode(false).
			WithStrictHostKeyChecking(option.StrictHostKeyCheckingNo),
		Origin: inventory.NewOriginManaged(),
	}))
	cli := option.UnsetOptionLayer().
		WithProxyRoute(mustProxyJump(t, "bastion")).
		WithBatchMode(true).
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
		WithIdentityFiles(leafKey).
		WithIdentitiesOnly(true)
	res, err := h.svc.ResolveTarget(context.Background(), ucinv.ResolveTargetRequest{
		Target:     "ops@198.51.100.20",
		CLIOptions: cli,
	})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	hop0, _ := res.Plan().HopAt(0)
	if !hop0.Transport().BatchMode() || hop0.Transport().StrictHostKeyChecking() != option.StrictHostKeyCheckingYes {
		t.Fatalf("INV-D3 失配：托管跳板必须继承 CLI BatchMode/StrictHostKeyChecking")
	}
	pk, okPK := hop0.Auth().(*inventory.AuthPrivateKey)
	if !okPK || pk.KeyPaths().Slice()[0].String() != "/keys/bastion_id" {
		t.Fatalf("托管跳板不应被叶节点 -i 覆盖，期望 /keys/bastion_id，实际=%#v", hop0.Auth())
	}
}

func assertPercentExpansionSingleBoundaryRejectsPercent(t *testing.T) {
	t.Helper()
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Env: mustLocalEnv(t, map[string]string{"BAD_PCT": "bad%hval"}),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	for _, rawPath := range []string{"/keys/my%%h_key", "/keys/${BAD_PCT}_key"} {
		pl, pErr := option.ParsePathListEntries([]string{rawPath})
		if pErr != nil {
			t.Fatalf("ParsePathListEntries(%q): %v", rawPath, pErr)
		}
		_, rErr := svc.ResolveTarget(context.Background(), ucinv.ResolveTargetRequest{
			Target:     "ops@198.51.100.1",
			CLIOptions: option.UnsetOptionLayer().WithIdentityFiles(pl).WithIdentitiesOnly(true).WithBatchMode(true),
		})
		if !errors.Is(rErr, ucinv.ErrInvalidTarget) {
			t.Fatalf("含残留 %% 路径 %q 必须单边界失败关闭返回 ErrInvalidTarget，实际=%v", rawPath, rErr)
		}
	}
}
