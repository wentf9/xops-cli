package inventory_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustLocalEnv(t *testing.T, extra map[string]string) *sim.SimEnvPort {
	t.Helper()
	id, err := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "workstation.local",
		LocalUser: "localops",
		LocalUID:  "1000",
		HomeDir:   "/home/localops",
	})
	if err != nil {
		t.Fatalf("NewLocalIdentityInfo: %v", err)
	}
	return sim.NewSimEnvPort(extra, id)
}

func mustProxyJump(t *testing.T, raw string) option.ProxyRoute {
	t.Helper()
	r, err := option.ParseProxyJump(raw)
	if err != nil {
		t.Fatalf("ParseProxyJump(%q): %v", raw, err)
	}
	return r
}

func TestResolveTarget_AdHocAndTierPrecedence(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	env := mustLocalEnv(t, nil)

	t3 := option.UnsetOptionLayer().WithServerAliveInterval(algebraic.FromStdDuration(30 * time.Second))
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Env:           env,
		GlobalOptions: t3,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// 测试 1：临时 user@ipv4:port 目标，t1 端口优先于内联端口、无 -l 时取内联用户。
	cli := option.UnsetOptionLayer().WithBatchMode(true).WithIdentitiesOnly(false)
	res, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target:     "alice@198.51.100.10:2222",
		CLIOptions: cli,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(ad-hoc): %v", err)
	}
	if !res.IsValid() || res.OriginKind() != option.OriginAdHoc {
		t.Fatalf("期望有效 OriginAdHoc，实际 valid=%v origin=%s", res.IsValid(), res.OriginKind())
	}
	hop, ok := res.Plan().Target()
	if !ok || hop.Endpoint().String() != "198.51.100.10:2222" || hop.Username().String() != "alice" {
		t.Fatalf("末跳解析结果失配: ep=%s user=%s", hop.Endpoint(), hop.Username())
	}
	if hop.Transport().ServerAliveInterval().Std() != 30*time.Second || !hop.Transport().BatchMode() {
		t.Fatalf("四层选项合并结果失配: alive=%v batch=%v", hop.Transport().ServerAliveInterval(), hop.Transport().BatchMode())
	}

	// 测试 2：省略用户名时回退本机身份用户名，支持方括号 IPv6 与裸 IPv6。
	for _, tc := range []struct {
		target string
		wantEP string
	}{
		{"[2001:db8::1]:2200", "[2001:db8::1]:2200"},
		{"2001:db8::2", "[2001:db8::2]:22"},
	} {
		r, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: tc.target})
		if err != nil {
			t.Fatalf("ResolveTarget(%q): %v", tc.target, err)
		}
		targetHop, _ := r.Plan().Target()
		if targetHop.Endpoint().String() != tc.wantEP || targetHop.Username().String() != "localops" {
			t.Fatalf("目标 %q 期望 ep=%s user=localops，实际 ep=%s user=%s", tc.target, tc.wantEP, targetHop.Endpoint(), targetHop.Username())
		}
	}
}

func TestResolveTarget_ManagedRecursiveProxyJumpAndTokenExpand(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	env := mustLocalEnv(t, map[string]string{"KEY_TAG": "prod"})
	svc := mustNewDiamondJumpService(t, env)

	idTpl, err := option.ParsePathListEntries([]string{"/keys/%r_${KEY_TAG}_ed25519"})
	if err != nil {
		t.Fatalf("ParsePathListEntries: %v", err)
	}
	res, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target:     "prod_db",
		CLIOptions: option.UnsetOptionLayer().WithIdentityFiles(idTpl),
	})
	if err != nil {
		t.Fatalf("ResolveTarget(prod_db): %v", err)
	}
	if res.OriginKind() != option.OriginManaged {
		t.Fatalf("期望 OriginManaged，实际=%s", res.OriginKind())
	}
	hops := res.Plan().HopSlice()
	if len(hops) != 3 {
		t.Fatalf("期望 3 跳计划 [jump1, jump2, prod_db]，实际=%d 跳", len(hops))
	}
	wantEPs := [3]string{"198.51.100.1:2201", "198.51.100.2:2202", "198.51.100.3:2203"}
	wantUsers := [3]string{"j1", "j2", "deploy"}
	for i := range 3 {
		if hops[i].HopIndex() != uint32(i) || hops[i].Endpoint().String() != wantEPs[i] || hops[i].Username().String() != wantUsers[i] {
			t.Fatalf("hop[%d] 失配: idx=%d ep=%s user=%s", i, hops[i].HopIndex(), hops[i].Endpoint(), hops[i].Username())
		}
	}
	assertExpandedPrivateKeyAuth(t, hops[2])
}

func mustNewDiamondJumpService(t *testing.T, env ports.EnvPort) *ucinv.Service {
	t.Helper()
	certTpl, err := option.ParsePathListEntries([]string{"/keys/%r_${KEY_TAG}_ed25519-cert.pub"})
	if err != nil {
		t.Fatalf("ParsePathListEntries(cert): %v", err)
	}
	sendEnv, err := option.ParseEnvFilter("LANG LC_*")
	if err != nil {
		t.Fatalf("ParseEnvFilter: %v", err)
	}
	h := newInvHarness(t, nil)
	h1 := mustTestHost(t, "h-j1", "198.51.100.1", 2201)
	h2 := mustTestHost(t, "h-j2", "198.51.100.2", 2202)
	h3 := mustTestHost(t, "h-db", "198.51.100.3", 2203)
	id1 := mustTestIdentity(t, "id-j1", "j1", mustAgentAuth(t))
	id2 := mustTestIdentity(t, "id-j2", "j2", mustAgentAuth(t))
	id3 := mustTestIdentity(t, "id-db", "deploy", mustAgentAuth(t))
	for _, host := range []inventory.Host{h1, h2, h3} {
		mustCreateHost(t, h.svc, host)
	}
	for _, ident := range []inventory.Identity{id1, id2, id3} {
		mustCreateIdentity(t, h.svc, ident)
	}
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "jump1"), HostRef: h1.ID(), IdentityRef: algebraic.Some(id1.ID()), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "jump2"), HostRef: h2.ID(), IdentityRef: algebraic.Some(id2.ID()),
		Proxy: mustProxyJump(t, "jump1"), Origin: inventory.NewOriginManaged(),
	}))
	appLayer := option.UnsetOptionLayer().
		WithCertificateFiles(certTpl).
		WithIdentitiesOnly(true).
		WithBatchMode(true).
		WithSendEnv(sendEnv)
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "prod_db"), HostRef: h3.ID(), IdentityRef: algebraic.Some(id3.ID()),
		Proxy: mustProxyJump(t, "jump1,jump2"), Options: appLayer, Origin: inventory.NewOriginManaged(),
	}))
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: h.store,
		Env:   env,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

func assertExpandedPrivateKeyAuth(t *testing.T, hop plan.HopSpec) {
	t.Helper()
	comp, ok := hop.Auth().(*inventory.AuthComposite)
	if !ok || len(comp.Methods()) != 2 {
		t.Fatalf("期望末跳认证为 2 项 *AuthComposite([PrivateKey, Agent(identitiesOnly)])，实际=%T (%#v)", hop.Auth(), hop.Auth())
	}
	pk, okPK := comp.Methods()[0].(*inventory.AuthPrivateKey)
	ag, okAG := comp.Methods()[1].(*inventory.AuthAgent)
	if !okPK || !okAG || !ag.IdentitiesOnly() {
		t.Fatalf("期望 [AuthPrivateKey, AuthAgent(identitiesOnly=true)]，实际=%#v", comp.Methods())
	}
	if got := pk.KeyPaths().Slice()[0].String(); got != "/keys/deploy_prod_ed25519" {
		t.Fatalf("期望展开后私钥路径 /keys/deploy_prod_ed25519，实际=%q", got)
	}
	if certs := pk.CertPaths(); len(certs) != 1 || certs[0].String() != "/keys/deploy_prod_ed25519-cert.pub" {
		t.Fatalf("证书路径展开失配: %v", certs)
	}
	if !hop.Transport().SendEnv().Match("LC_ALL") || hop.Transport().SendEnv().Match("SECRET_TOKEN") {
		t.Fatalf("SendEnv 规则未正确保留在末跳策略中")
	}
}

func TestResolveTarget_ProxyJumpCycleAndDepthGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	env := mustLocalEnv(t, nil)
	h := newInvHarness(t, nil)

	h0 := mustTestHost(t, "h-d0", "198.51.100.30", 22)
	h1 := mustTestHost(t, "h-d1", "198.51.100.31", 22)
	h2 := mustTestHost(t, "h-d2", "198.51.100.32", 22)
	h3 := mustTestHost(t, "h-d3", "198.51.100.33", 22)
	idU := mustTestIdentity(t, "id-u", "u", mustAgentAuth(t))
	for _, host := range []inventory.Host{h0, h1, h2, h3} {
		mustCreateHost(t, h.svc, host)
	}
	mustCreateIdentity(t, h.svc, idU)
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "h0"), HostRef: h0.ID(), IdentityRef: algebraic.Some(idU.ID()), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "h1"), HostRef: h1.ID(), IdentityRef: algebraic.Some(idU.ID()),
		Proxy: mustProxyJump(t, "h0"), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "h2"), HostRef: h2.ID(), IdentityRef: algebraic.Some(idU.ID()),
		Proxy: mustProxyJump(t, "h1"), Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, h.svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "h3"), HostRef: h3.ID(), IdentityRef: algebraic.Some(idU.ID()),
		Proxy: mustProxyJump(t, "h2"), Origin: inventory.NewOriginManaged(),
	}))

	deepSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store:        h.store,
		Env:          env,
		MaxJumpDepth: 2,
	})
	if err != nil {
		t.Fatalf("NewService(deep): %v", err)
	}
	// CLI -J h1 指向 h0（h1 -> h0）形成环路；CLI -J h0 指向 h0 形成自环。
	if _, err := deepSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target:     "h0",
		CLIOptions: option.UnsetOptionLayer().WithProxyRoute(mustProxyJump(t, "h1")),
	}); !errors.Is(err, ucinv.ErrProxyJumpCycle) {
		t.Fatalf("多跳环路期望 ErrProxyJumpCycle，实际=%v", err)
	}
	if _, err := deepSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target:     "h0",
		CLIOptions: option.UnsetOptionLayer().WithProxyRoute(mustProxyJump(t, "h0")),
	}); !errors.Is(err, ucinv.ErrProxyJumpCycle) {
		t.Fatalf("自环期望 ErrProxyJumpCycle，实际=%v", err)
	}
	// 深度超过 MaxJumpDepth=2：h3 -> h2 -> h1 -> h0（深度 3）。
	if _, err := deepSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "h3"}); !errors.Is(err, ucinv.ErrProxyJumpDepthExceeded) {
		t.Fatalf("深度超限期望 ErrProxyJumpDepthExceeded，实际=%v", err)
	}
}

func TestResolveTarget_AuthMatrixAndFailClosedGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	env := mustLocalEnv(t, nil)

	// 零值 Service 与零值 ResolvedTarget 严格失败关闭。
	var zeroSvc ucinv.Service
	if _, err := zeroSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "198.51.100.1"}); !errors.Is(err, ucinv.ErrServiceNotInitialized) {
		t.Fatalf("零值 Service 期望 ErrServiceNotInitialized，实际=%v", err)
	}
	var zeroRes ucinv.ResolvedTarget
	if zeroRes.IsValid() || !zeroRes.IsZero() || zeroRes.OriginKind() != option.OriginInvalid {
		t.Fatalf("零值 ResolvedTarget 必须失败关闭")
	}

	svc, err := ucinv.NewService(ucinv.ServiceConfig{Env: env})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	// IdentityFile=none + IdentitiesOnly=true + BatchMode=true -> 无可用认证方式（fail-closed）。
	noAuthCLI := option.UnsetOptionLayer().
		WithIdentityFiles(option.DisabledPathList()).
		WithIdentitiesOnly(true).
		WithBatchMode(true)
	if _, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target:     "alice@198.51.100.1",
		CLIOptions: noAuthCLI,
	}); !errors.Is(err, ucinv.ErrNoAuthMethod) {
		t.Fatalf("无可用认证期望 ErrNoAuthMethod，实际=%v", err)
	}

	// IdentityFile=none + IdentitiesOnly=false + BatchMode=true -> 单一 *AuthAgent（绝不回退默认私钥）。
	agentOnlyCLI := option.UnsetOptionLayer().
		WithIdentityFiles(option.DisabledPathList()).
		WithIdentitiesOnly(false).
		WithBatchMode(true)
	resAgent, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target:     "alice@198.51.100.1",
		CLIOptions: agentOnlyCLI,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(agentOnly): %v", err)
	}
	targetHop, _ := resAgent.Plan().Target()
	if _, ok := targetHop.Auth().(*inventory.AuthAgent); !ok {
		t.Fatalf("期望单一 *AuthAgent，实际=%T", targetHop.Auth())
	}

	assertDefaultAndRestrictedAuthChains(t, ctx, svc)

	// 无效目标规格与缺失用户名均失败关闭。
	for _, bad := range []string{"", "   ", "a@b@c", "host:0", "host:022", "host:70000", "bad host", "[::1]extra", "user@"} {
		if _, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: bad}); !errors.Is(err, ucinv.ErrInvalidTarget) {
			t.Fatalf("非法目标 %q 期望 ErrInvalidTarget，实际=%v", bad, err)
		}
	}
	noEnvSvc, err := ucinv.NewService(ucinv.ServiceConfig{})
	if err != nil {
		t.Fatalf("NewService(noEnv): %v", err)
	}
	if _, err := noEnvSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "198.51.100.1"}); !errors.Is(err, ucinv.ErrMissingUsername) {
		t.Fatalf("缺失用户名期望 ErrMissingUsername，实际=%v", err)
	}
}

func assertDefaultAndRestrictedAuthChains(t *testing.T, ctx context.Context, svc *ucinv.Service) {
	t.Helper()
	// 默认组合认证（Agent + Default PrivateKey + Interactive KI + 尾部惰性 Password(None)）。
	resDef, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "alice@198.51.100.1"})
	if err != nil {
		t.Fatalf("ResolveTarget(default): %v", err)
	}
	defHop, _ := resDef.Plan().Target()
	comp, ok := defHop.Auth().(*inventory.AuthComposite)
	if !ok || len(comp.Methods()) != 4 {
		t.Fatalf("默认认证期望 4 项 AuthComposite，实际=%T (%#v)", defHop.Auth(), defHop.Auth())
	}
	methods := comp.Methods()
	_, okA := methods[0].(*inventory.AuthAgent)
	_, okK := methods[1].(*inventory.AuthPrivateKey)
	_, okKI := methods[2].(*inventory.AuthKeyboardInteractive)
	pw, okPW := methods[3].(*inventory.AuthPassword)
	if !okA || !okK || !okKI || !okPW || pw.PasswordRef().IsSome() {
		t.Fatalf("默认认证顺序失配，期望 [Agent, PrivateKey, KI, Password(None)]，实际=%#v", methods)
	}
	// PasswordAuthentication=no 仅编入 3 项（无尾部 Password）；BatchMode=yes 仅编入 2 项（无 KI 与 Password）。
	assertAuthMethodCount(t, ctx, svc, option.UnsetOptionLayer().WithPasswordAuthentication(false), 3, "PasswordAuthentication=no")
	assertAuthMethodCount(t, ctx, svc, option.UnsetOptionLayer().WithBatchMode(true), 2, "BatchMode=yes")
}

func assertAuthMethodCount(t *testing.T, ctx context.Context, svc *ucinv.Service, cliOpts option.OptionLayer, want int, label string) {
	t.Helper()
	res, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "alice@198.51.100.1", CLIOptions: cliOpts})
	if err != nil {
		t.Fatalf("ResolveTarget(%s): %v", label, err)
	}
	hop, _ := res.Plan().Target()
	if c, ok := hop.Auth().(*inventory.AuthComposite); !ok || len(c.Methods()) != want {
		t.Fatalf("%s 期望 %d 项 AuthComposite，实际=%#v", label, want, hop.Auth())
	}
}
