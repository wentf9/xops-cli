package inventory_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

// canonicalSpyOpenSSH 实现 ports.CanonicalOpenSSHConfigSource，用于观测 Pass-1 与 Pass-2（CanonicalPass=true）
// 的入参端点、调用序及 Match canonical / Match !canonical 双轮差异折叠。
type canonicalSpyOpenSSH struct {
	mu           sync.Mutex
	virtuals     []ports.OpenSSHVirtualHost
	pass1Layers  map[string]option.OptionLayer
	pass2Layers  map[string]option.OptionLayer
	calls        []tier4CallRecord
	pass2ByEPMap map[string]option.OptionLayer
}

type tier4CallRecord struct {
	target        string
	endpoint      string
	canonicalPass bool
}

func (s *canonicalSpyOpenSSH) ListVirtualHosts(context.Context) ([]ports.OpenSSHVirtualHost, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.virtuals), nil
}

func (s *canonicalSpyOpenSSH) ResolveTier4(ctx context.Context, target option.OriginalHostSpec, ep algebraic.Option[netaddr.Endpoint]) (option.OptionLayer, error) {
	return s.ResolveTier4WithOptions(ctx, target, ep, ports.Tier4ResolveOptions{})
}

func (s *canonicalSpyOpenSSH) ResolveTier4WithOptions(_ context.Context, target option.OriginalHostSpec, ep algebraic.Option[netaddr.Endpoint], opts ports.Tier4ResolveOptions) (option.OptionLayer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	epStr := ""
	if v, ok := ep.Get(); ok {
		epStr = v.String()
	}
	s.calls = append(s.calls, tier4CallRecord{target: target.String(), endpoint: epStr, canonicalPass: opts.CanonicalPass})
	if opts.CanonicalPass {
		if l, ok := s.pass2ByEPMap[epStr]; ok {
			return l, nil
		}
		if l, ok := s.pass2Layers[target.String()]; ok {
			return l, nil
		}
		return option.UnsetOptionLayer(), nil
	}
	if l, ok := s.pass1Layers[target.String()]; ok {
		return l, nil
	}
	return option.UnsetOptionLayer(), nil
}

func (s *canonicalSpyOpenSSH) snapshotCalls() []tier4CallRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

func mustCanonDomains(t *testing.T, domains ...string) option.CanonicalDomains {
	t.Helper()
	d, err := option.NewCanonicalDomains(domains...)
	if err != nil {
		t.Fatalf("NewCanonicalDomains(%v): %v", domains, err)
	}
	return d
}

func mustPermittedCNAMEs(t *testing.T, rules ...string) option.CanonicalizePermittedCNAMEs {
	t.Helper()
	c, err := option.ParseCanonicalizePermittedCNAMEs(rules)
	if err != nil {
		t.Fatalf("ParseCanonicalizePermittedCNAMEs(%v): %v", rules, err)
	}
	return c
}

// TestResolveTarget_E1_EligibilityZeroDNSCalls 验证所有不具资格路径均保证 0 次 DNS 调用：
// OriginManaged、MCP/默认 OriginAdHoc、离线 AllowDNSResolve=false、CanonicalizeNo/Unset、IP/localhost 及 Resolver=nil。
func TestResolveTarget_E1_EligibilityZeroDNSCalls(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	hostM := mustHostWithAliases(t, "h-managed", "web", 22)
	idM := mustParseIdentity(t, "id-managed", "ops", mustAgentAuth(t))
	nodeM := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "managed-web"), HostRef: hostM.ID(), IdentityRef: idM.ID(), Origin: inventory.NewOriginManaged(),
	})
	mustCreateHost(t, h.svc, hostM)
	mustCreateIdentity(t, h.svc, idM)
	mustCreateNode(t, h.svc, nodeM)

	vh := mustVirtualHost(t, "virt-web", "web", 22, "virtops", option.UnsetOptionLayer().
		WithCanonicalizeHostname(option.CanonicalizeYes).
		WithCanonicalDomains(mustCanonDomains(t, "corp.internal")))
	resolver := sim.NewSimDNSResolver(nil)
	resolver.SetHost("web.corp.internal", "10.10.1.10")
	resolver.SetHost("localhost.corp.internal", "10.10.1.11")
	resolver.SetHost("adhocweb.corp.internal", "10.10.1.12")
	diag := sim.NewSimDiagnosticSink()

	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		OpenSSH: sim.NewSimOpenSSHConfigSource(vh), Env: mustLocalEnv(t, nil),
		Store: h.store, Gate: h.gate, Vault: h.vault, Clock: h.clock, Entropy: h.rng.Fork(),
		DNSResolver: resolver, DiagnosticSink: diag,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	canonCLI := option.UnsetOptionLayer().
		WithCanonicalizeHostname(option.CanonicalizeYes).
		WithCanonicalDomains(mustCanonDomains(t, "corp.internal"))
	cases := []struct {
		name       string
		req        ucinv.ResolveTargetRequest
		wantOrigin option.OriginKind
	}{
		{"OriginManaged_ignores_DNS", ucinv.ResolveTargetRequest{Target: "managed-web", CLIOptions: canonCLI, AllowDNSResolve: true, AllowFullAdHocTier4: true}, option.OriginManaged},
		{"OriginManaged_via_endpoint_ignores_DNS", ucinv.ResolveTargetRequest{Target: "ops@web", CLIOptions: canonCLI, AllowDNSResolve: true, AllowFullAdHocTier4: true}, option.OriginManaged},
		{"MCP_OriginAdHoc_both_false", ucinv.ResolveTargetRequest{Target: "ops@adhocweb", CLIOptions: canonCLI, AllowDNSResolve: false, AllowFullAdHocTier4: false}, option.OriginAdHoc},
		{"MCP_OriginAdHoc_allowFull_false", ucinv.ResolveTargetRequest{Target: "ops@adhocweb", CLIOptions: canonCLI, AllowDNSResolve: true, AllowFullAdHocTier4: false}, option.OriginAdHoc},
		{"Offline_OpenSSHVirtual", ucinv.ResolveTargetRequest{Target: "virt-web", AllowDNSResolve: false, AllowFullAdHocTier4: true}, option.OriginOpenSSHVirtual},
		{"Mode_No", ucinv.ResolveTargetRequest{Target: "ops@adhocweb", CLIOptions: canonCLI.WithCanonicalizeHostname(option.CanonicalizeNo), AllowDNSResolve: true, AllowFullAdHocTier4: true}, option.OriginAdHoc},
		{"IPv4_literal", ucinv.ResolveTargetRequest{Target: "ops@198.51.100.10", CLIOptions: canonCLI, AllowDNSResolve: true, AllowFullAdHocTier4: true}, option.OriginAdHoc},
		{"IPv6_literal", ucinv.ResolveTargetRequest{Target: "ops@[2001:db8::1]:22", CLIOptions: canonCLI, AllowDNSResolve: true, AllowFullAdHocTier4: true}, option.OriginAdHoc},
		{"Localhost_bare", ucinv.ResolveTargetRequest{Target: "ops@localhost", CLIOptions: canonCLI, AllowDNSResolve: true, AllowFullAdHocTier4: true}, option.OriginAdHoc},
		{"Localhost_sub", ucinv.ResolveTargetRequest{Target: "ops@app.localhost", CLIOptions: canonCLI, AllowDNSResolve: true, AllowFullAdHocTier4: true}, option.OriginAdHoc},
	}
	for _, tc := range cases {
		rt, rErr := svc.ResolveTarget(ctx, tc.req)
		if rErr != nil {
			t.Fatalf("%s: ResolveTarget 失败: %v", tc.name, rErr)
		}
		if rt.OriginKind() != tc.wantOrigin {
			t.Fatalf("%s: OriginKind 失配: got=%s want=%s", tc.name, rt.OriginKind(), tc.wantOrigin)
		}
		hop, _ := rt.Plan().Target()
		if hop.CanonicalHost().IsSome() || hop.ResolvedEndpoint().IsSome() {
			t.Fatalf("%s: 不得冻结规范主机或解析终点: ch=%v re=%v", tc.name, hop.CanonicalHost(), hop.ResolvedEndpoint())
		}
	}
	if resolver.LookupCount() != 0 {
		t.Fatalf("非资格场景必须保证 0 次 DNS 调用，实际=%d queries=%v", resolver.LookupCount(), resolver.RecordedQueries())
	}

	// Resolver == nil 时安全降级不报错。
	noResSvc, err := ucinv.NewService(ucinv.ServiceConfig{Env: mustLocalEnv(t, nil)})
	if err != nil {
		t.Fatalf("NewService(noRes): %v", err)
	}
	if _, err := noResSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@web", CLIOptions: canonCLI, AllowDNSResolve: true, AllowFullAdHocTier4: true,
	}); err != nil {
		t.Fatalf("CanonicalResolver==nil 应安全跳过 DNS: %v", err)
	}
}

// TestResolveTarget_E1_ProxyModesAndMaxDots 验证 CanonicalizeYes 遇 ProxyJump/ProxyCommand 跳过 DNS、
// CanonicalizeAlways 在有代理时仍执行规范化，以及 CanonicalizeMaxDots 点数阈值控制。
func TestResolveTarget_E1_ProxyModesAndMaxDots(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	res := sim.NewSimDNSResolver(nil)
	res.SetHost("app.corp.internal", "10.20.1.5")
	res.SetHost("a.b.c.corp.internal", "10.20.1.6")
	diag := sim.NewSimDiagnosticSink()

	bastion := mustVirtualHost(t, "bastion", "198.51.100.1", 22, "jump", option.UnsetOptionLayer())
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		OpenSSH: sim.NewSimOpenSSHConfigSource(bastion), Env: mustLocalEnv(t, nil),
		DNSResolver: res, DiagnosticSink: diag,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// 1. CanonicalizeYes + ProxyJump -> 跳过目标跳 DNS（0 次调用）。
	yesProxy := option.UnsetOptionLayer().
		WithCanonicalizeHostname(option.CanonicalizeYes).
		WithCanonicalDomains(mustCanonDomains(t, "corp.internal")).
		WithProxyRoute(mustProxyJump(t, "bastion"))
	rtSkip, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@app", CLIOptions: yesProxy, AllowDNSResolve: true, AllowFullAdHocTier4: true,
	})
	if err != nil {
		t.Fatalf("CanonicalizeYes+ProxyJump: %v", err)
	}
	if tgt, _ := rtSkip.Plan().Target(); tgt.CanonicalHost().IsSome() || res.LookupCount() != 0 {
		t.Fatalf("CanonicalizeYes 遇 ProxyJump 必须跳过 DNS: count=%d ch=%v", res.LookupCount(), tgt.CanonicalHost())
	}

	// 2. CanonicalizeYes + ProxyCommand -> 同样跳过 DNS（0 次调用）。
	pcmd, err := option.ParseProxyCommand("nc %h %p")
	if err != nil {
		t.Fatalf("ParseProxyCommand: %v", err)
	}
	if _, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@app", CLIOptions: yesProxy.WithProxyRoute(pcmd), AllowDNSResolve: true, AllowFullAdHocTier4: true,
	}); err != nil || res.LookupCount() != 0 {
		t.Fatalf("CanonicalizeYes 遇 ProxyCommand 必须跳过 DNS: count=%d err=%v", res.LookupCount(), err)
	}

	// 3. CanonicalizeAlways + ProxyJump -> 必须执行 DNS 并冻结规范终点。
	rtAlways, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@app", CLIOptions: yesProxy.WithCanonicalizeHostname(option.CanonicalizeAlways),
		AllowDNSResolve: true, AllowFullAdHocTier4: true,
	})
	if err != nil {
		t.Fatalf("CanonicalizeAlways+ProxyJump: %v", err)
	}
	if tgt, _ := rtAlways.Plan().Target(); tgt.Endpoint().Host().String() != "app.corp.internal" || tgt.EffectiveDialEndpoint().String() != "10.20.1.5:22" {
		t.Fatalf("CanonicalizeAlways 期望规范化至 app.corp.internal (10.20.1.5:22)，实际 ep=%s dial=%s", tgt.Endpoint(), tgt.EffectiveDialEndpoint())
	}

	// 4. MaxDots 边界：默认 MaxDots=1 时 2 点主机 a.b.c 跳过后缀展开（0 次新增 DNS），MaxDots=2 时放行。
	assertMaxDotsBoundary(t, ctx, svc, res)
}

func assertMaxDotsBoundary(t *testing.T, ctx context.Context, svc *ucinv.Service, res *sim.SimDNSResolver) {
	t.Helper()
	before := res.LookupCount()
	dotCLI := option.UnsetOptionLayer().
		WithCanonicalizeHostname(option.CanonicalizeYes).
		WithCanonicalDomains(mustCanonDomains(t, "corp.internal"))
	rtDotSkip, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@a.b.c", CLIOptions: dotCLI, AllowDNSResolve: true, AllowFullAdHocTier4: true,
	})
	if err != nil || res.LookupCount() != before {
		t.Fatalf("点数 2 > MaxDots=1 不应发起后缀 DNS: before=%d after=%d err=%v", before, res.LookupCount(), err)
	}
	if tgt, _ := rtDotSkip.Plan().Target(); tgt.Endpoint().Host().String() != "a.b.c" {
		t.Fatalf("超 MaxDots 应保持原主机 a.b.c，实际=%s", tgt.Endpoint())
	}
	rtDotOK, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@a.b.c", CLIOptions: dotCLI.WithCanonicalizeMaxDots(2), AllowDNSResolve: true, AllowFullAdHocTier4: true,
	})
	if err != nil {
		t.Fatalf("MaxDots=2 解析失败: %v", err)
	}
	if tgt, _ := rtDotOK.Plan().Target(); tgt.Endpoint().Host().String() != "a.b.c.corp.internal" || tgt.EffectiveDialEndpoint().String() != "10.20.1.6:22" {
		t.Fatalf("MaxDots=2 期望 a.b.c.corp.internal (10.20.1.6:22)，实际 ep=%s dial=%s", tgt.Endpoint(), tgt.EffectiveDialEndpoint())
	}
}

// TestResolveTarget_E1_Pass2CanonicalRecomputeAndPlanDigestFreeze 验证：
//   - 多域顺序探活 + AddressFamily 选址；
//   - Pass-2 以 CanonicalPass=true 重算 Tier-4（Match canonical 生效、Match !canonical 不泄漏，Port 升级同步更新冻结终点端口）；
//   - 规范 FQDN 与解析 IP 冻结进 SealedConnectionPlan 与 PlanDigest（两步审批零漂移且支持 JSON v2 往返）。
func TestResolveTarget_E1_Pass2CanonicalRecomputeAndPlanDigestFreeze(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	uPass1, _ := option.ParseUsername("precanon")
	uPass2, _ := option.ParseUsername("canonops")
	spy := &canonicalSpyOpenSSH{
		pass1Layers: map[string]option.OptionLayer{
			"web": option.UnsetOptionLayer().
				WithCanonicalizeHostname(option.CanonicalizeYes).
				WithCanonicalDomains(mustCanonDomains(t, "miss.internal", "corp.internal")).
				WithUser(uPass1), // 模拟 Match !canonical 在 Pass-1 生效
		},
		pass2ByEPMap: map[string]option.OptionLayer{
			"web.corp.internal:22": option.UnsetOptionLayer().
				WithCanonicalizeHostname(option.CanonicalizeYes).
				WithCanonicalDomains(mustCanonDomains(t, "miss.internal", "corp.internal")).
				WithUser(uPass2).
				WithPort(2222).
				WithBatchMode(true).
				WithAddressFamily(option.AddressFamilyInet6),
		},
	}
	res := sim.NewSimDNSResolver(nil)
	res.SetHost("web.corp.internal", "10.30.1.8", "2001:db8::8")
	diag := sim.NewSimDiagnosticSink()

	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		OpenSSH: spy, Env: mustLocalEnv(t, nil), DNSResolver: res, DiagnosticSink: diag,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	rt1, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "web", AllowDNSResolve: true, AllowFullAdHocTier4: true,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(Pass2): %v", err)
	}
	assertPass2CallsAndFrozenPlan(t, spy, rt1)
	assertPlanDigestFreezeAndRoundTrip(t, ctx, svc, res, rt1)
	assertSimOpenSSHCanonicalHostsPass2(t, ctx)
}

func assertSimOpenSSHCanonicalHostsPass2(t *testing.T, ctx context.Context) {
	t.Helper()
	vhBase := mustVirtualHost(t, "app", "", 22, "baseops", option.UnsetOptionLayer().
		WithCanonicalizeHostname(option.CanonicalizeYes).
		WithCanonicalDomains(mustCanonDomains(t, "corp.internal")))
	vhCanon := mustVirtualHost(t, "app", "", 22, "", option.UnsetOptionLayer().WithBatchMode(true))
	src := sim.NewSimOpenSSHConfigSource(vhBase)
	src.SetCanonicalHosts(vhCanon)
	res := sim.NewSimDNSResolver(nil)
	res.SetHost("app.corp.internal", "10.31.0.5")

	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		OpenSSH: src, Env: mustLocalEnv(t, nil), DNSResolver: res,
	})
	if err != nil {
		t.Fatalf("NewService(SimOpenSSH): %v", err)
	}
	rt, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "app", AllowDNSResolve: true, AllowFullAdHocTier4: false,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(SimOpenSSH Pass2): %v", err)
	}
	hop, _ := rt.Plan().Target()
	if !src.LastResolveOptions().CanonicalPass || src.ResolveCount() != 2 || !hop.Transport().BatchMode() ||
		hop.Endpoint().String() != "app.corp.internal:22" || hop.EffectiveDialEndpoint().String() != "10.31.0.5:22" {
		t.Fatalf("SimOpenSSHConfigSource Pass-2 集成异常: lastOpts=%+v count=%d batch=%v ep=%s dial=%s",
			src.LastResolveOptions(), src.ResolveCount(), hop.Transport().BatchMode(), hop.Endpoint(), hop.EffectiveDialEndpoint())
	}
}

func assertPass2CallsAndFrozenPlan(t *testing.T, spy *canonicalSpyOpenSSH, rt ucinv.ResolvedTarget) {
	t.Helper()
	calls := spy.snapshotCalls()
	if len(calls) != 2 || calls[0].canonicalPass || !calls[1].canonicalPass || calls[1].endpoint != "web.corp.internal:22" {
		t.Fatalf("期望 Pass-1(false) + Pass-2(true, web.corp.internal:22)，实际=%+v", calls)
	}
	hop, ok := rt.Plan().Target()
	if !ok {
		t.Fatal("缺失目标跳")
	}
	if hop.OriginalHost().String() != "web" || hop.Endpoint().String() != "web.corp.internal:2222" {
		t.Fatalf("OriginalHost/Endpoint 失配: orig=%s ep=%s", hop.OriginalHost(), hop.Endpoint())
	}
	if hop.Username().String() != "canonops" || !hop.Transport().BatchMode() {
		t.Fatalf("Pass-2 Match canonical 选项未生效（或泄漏 Match !canonical）: user=%s batch=%v", hop.Username(), hop.Transport().BatchMode())
	}
	ch, hasCH := hop.CanonicalHost().Get()
	re, hasRE := hop.ResolvedEndpoint().Get()
	if !hasCH || ch.String() != "web.corp.internal" || !hasRE || re.String() != "[2001:db8::8]:2222" || hop.EffectiveDialEndpoint().String() != "[2001:db8::8]:2222" {
		t.Fatalf("冻结规范主机/IPv6+Pass2 端口失配: ch=(%s,%v) re=(%s,%v) dial=%s", ch, hasCH, re, hasRE, hop.EffectiveDialEndpoint())
	}
}

func assertPlanDigestFreezeAndRoundTrip(t *testing.T, ctx context.Context, svc *ucinv.Service, res *sim.SimDNSResolver, rt1 ucinv.ResolvedTarget) {
	t.Helper()
	raw, err := jsonv2.Marshal(rt1.Plan(), jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("jsonv2.Marshal(Plan): %v", err)
	}
	var decoded plan.SealedConnectionPlan
	if err := jsonv2.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("jsonv2.Unmarshal(Plan): %v", err)
	}
	if !decoded.PlanDigest().Equal(rt1.Plan().PlanDigest()) {
		t.Fatal("SealedConnectionPlan JSON 往返后 PlanDigest 漂移")
	}
	// 修改 DNS 记录后，已冻结的 rt1 绝不漂移且不重查 DNS；新解析产出不同 PlanDigest 证明冻结终点受 Merkle 绑定。
	res.SetHost("web.corp.internal", "10.30.1.99", "2001:db8::99")
	hop1, _ := rt1.Plan().Target()
	if hop1.EffectiveDialEndpoint().String() != "[2001:db8::8]:2222" {
		t.Fatalf("已冻结计划发生 DNS 漂移: %s", hop1.EffectiveDialEndpoint())
	}
	rt2, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "web", AllowDNSResolve: true, AllowFullAdHocTier4: true,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(updated DNS): %v", err)
	}
	if rt2.Plan().PlanDigest().Equal(rt1.Plan().PlanDigest()) {
		t.Fatal("解析 IP 变更后 PlanDigest 必须随之变化")
	}
}

// TestResolveTarget_E1_CNAMEChainLimitCycleAndFallbackLocal 验证：
//   - 8 跳合规 CNAME 成功、9 跳超限与 CNAME 环路拦截；
//   - 未放行 CNAME 不重写；后缀+CNAME 组合解析；
//   - CanonicalizeFallbackLocal true（回退+诊断）与 false（返回 ErrCanonicalizeFailed）。
func TestResolveTarget_E1_CNAMEChainLimitCycleAndFallbackLocal(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	res := sim.NewSimDNSResolver(nil)
	// 精确 8 跳链（h0 -> h1 -> ... -> h8）与 9 跳链（over0 -> ... -> over9）。
	chain8 := make([]string, 9)
	for i := range chain8 {
		chain8[i] = fmt.Sprintf("h%d.chain.internal", i)
	}
	res.SetCNAMEChain(chain8...)
	res.SetHost(chain8[8], "10.40.0.8")

	chain9 := make([]string, 10)
	for i := range chain9 {
		chain9[i] = fmt.Sprintf("over%d.chain.internal", i)
	}
	res.SetCNAMEChain(chain9...)
	res.SetHost(chain9[9], "10.40.0.9")

	res.SetCNAMELoop("loop-a.chain.internal", "loop-b.chain.internal")
	res.SetCNAME("unperm.chain.internal", "dest.external.example")
	res.SetHost("dest.external.example", "10.40.0.50")
	res.SetCNAME("svc.alias.internal", "svc-real.prod.internal")
	res.SetHost("svc-real.prod.internal", "10.40.0.77")

	diag := sim.NewSimDiagnosticSink()
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Env: mustLocalEnv(t, nil), DNSResolver: res, DiagnosticSink: diag,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	baseCLI := option.UnsetOptionLayer().
		WithCanonicalizeHostname(option.CanonicalizeYes).
		WithCanonicalizePermittedCNAMEs(mustPermittedCNAMEs(t, "*.chain.internal:*.chain.internal", "*.alias.internal:*.prod.internal"))

	// 1. 恰好 8 跳 CNAME 成功规范化。
	rt8, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@h0.chain.internal", CLIOptions: baseCLI.WithCanonicalizeFallbackLocal(false),
		AllowDNSResolve: true, AllowFullAdHocTier4: true,
	})
	if err != nil {
		t.Fatalf("8 跳 CNAME 应成功，实际=%v", err)
	}
	if tgt, _ := rt8.Plan().Target(); tgt.Endpoint().Host().String() != "h8.chain.internal" || tgt.EffectiveDialEndpoint().String() != "10.40.0.8:22" {
		t.Fatalf("8 跳 CNAME 规范化失配: ep=%s dial=%s", tgt.Endpoint(), tgt.EffectiveDialEndpoint())
	}

	// 2. 9 跳超限与 CNAME 环路：FallbackLocal=false 返回 ErrCanonicalizeFailed；true 回退原主机并记诊断。
	for _, target := range []string{"ops@over0.chain.internal", "ops@loop-a.chain.internal"} {
		assertCNAMEFailAndFallback(t, ctx, svc, diag, target, baseCLI)
	}

	// 3. 未放行 CNAME（unperm.chain.internal -> dest.external.example）保持原主机不重写。
	rtUnperm, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@unperm.chain.internal", CLIOptions: baseCLI.WithCanonicalizeFallbackLocal(false),
		AllowDNSResolve: true, AllowFullAdHocTier4: true,
	})
	if err != nil {
		t.Fatalf("未放行 CNAME 应保持原主机而不报错，实际=%v", err)
	}
	if tgt, _ := rtUnperm.Plan().Target(); tgt.Endpoint().Host().String() != "unperm.chain.internal" || tgt.CanonicalHost().IsSome() {
		t.Fatalf("未放行 CNAME 不应重写主机: ep=%s ch=%v", tgt.Endpoint(), tgt.CanonicalHost())
	}

	// 4. CanonicalDomains + PermittedCNAMEs 联合规范化：svc -> svc.alias.internal -> svc-real.prod.internal。
	comboCLI := baseCLI.WithCanonicalDomains(mustCanonDomains(t, "alias.internal")).WithCanonicalizeFallbackLocal(false)
	rtCombo, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@svc", CLIOptions: comboCLI, AllowDNSResolve: true, AllowFullAdHocTier4: true,
	})
	if err != nil {
		t.Fatalf("后缀+CNAME 联合规范化失败: %v", err)
	}
	if tgt, _ := rtCombo.Plan().Target(); tgt.Endpoint().Host().String() != "svc-real.prod.internal" || tgt.EffectiveDialEndpoint().String() != "10.40.0.77:22" {
		t.Fatalf("后缀+CNAME 失配: ep=%s dial=%s", tgt.Endpoint(), tgt.EffectiveDialEndpoint())
	}

	// 5. 后缀全 NXDOMAIN：FallbackLocal=false 返 ErrCanonicalizeFailed；true 保留原主机。
	assertCNAMEFailAndFallback(t, ctx, svc, diag, "ops@unknown-host", comboCLI)
}

func assertCNAMEFailAndFallback(t *testing.T, ctx context.Context, svc *ucinv.Service, diag *sim.SimDiagnosticSink, target string, baseCLI option.OptionLayer) {
	t.Helper()
	if _, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: target, CLIOptions: baseCLI.WithCanonicalizeFallbackLocal(false),
		AllowDNSResolve: true, AllowFullAdHocTier4: true,
	}); !errors.Is(err, ucinv.ErrCanonicalizeFailed) {
		t.Fatalf("%s FallbackLocal=false 期望 ErrCanonicalizeFailed，实际=%v", target, err)
	}
	diag.Reset()
	rtFB, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: target, CLIOptions: baseCLI.WithCanonicalizeFallbackLocal(true),
		AllowDNSResolve: true, AllowFullAdHocTier4: true,
	})
	if err != nil {
		t.Fatalf("%s FallbackLocal=true 应回退成功，实际=%v", target, err)
	}
	_, wantHost, _ := strings.Cut(target, "@")
	if tgt, _ := rtFB.Plan().Target(); tgt.Endpoint().Host().String() != wantHost || tgt.CanonicalHost().IsSome() {
		t.Fatalf("%s 回退应保留原主机 %s，实际 ep=%s ch=%v", target, wantHost, tgt.Endpoint(), tgt.CanonicalHost())
	}
	if diag.Count() == 0 {
		t.Fatalf("%s FallbackLocal=true 必须发射诊断记录", target)
	}
}

// TestResolveTarget_E1_SharedFiveSecondBudgetAcrossProxyJumps 验证整次 ResolveTarget 在多跳 ProxyJump 间
// 共享单一 5s DNS 总预算（基于 SimClock 确定性驱动，0 time.Sleep），且调用方 ctx 取消始终优先于 FallbackLocal=true。
func TestResolveTarget_E1_SharedFiveSecondBudgetAcrossProxyJumps(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	res := sim.NewSimDNSResolver(clk)
	res.SetHost("app.corp.internal", "10.50.0.1")
	res.SetHost("mid.corp.internal", "10.50.0.2")
	res.SetHost("edge.corp.internal", "10.50.0.3")
	res.SetLatency(3 * time.Second)

	doms := mustCanonDomains(t, "corp.internal")
	edgeVH := mustVirtualHost(t, "edge", "", 22, "u0", option.UnsetOptionLayer().
		WithCanonicalizeHostname(option.CanonicalizeAlways).WithCanonicalDomains(doms).WithCanonicalizeFallbackLocal(false))
	midVH := mustVirtualHost(t, "mid", "", 22, "u1", option.UnsetOptionLayer().
		WithProxyRoute(mustProxyJump(t, "edge")).
		WithCanonicalizeHostname(option.CanonicalizeAlways).WithCanonicalDomains(doms).WithCanonicalizeFallbackLocal(false))
	appVH := mustVirtualHost(t, "app", "", 22, "u2", option.UnsetOptionLayer().
		WithProxyRoute(mustProxyJump(t, "mid")).
		WithCanonicalizeHostname(option.CanonicalizeAlways).WithCanonicalDomains(doms).WithCanonicalizeFallbackLocal(false))

	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		OpenSSH: sim.NewSimOpenSSHConfigSource(edgeVH, midVH, appVH), Env: mustLocalEnv(t, nil),
		Clock: clk, DNSResolver: res, DiagnosticSink: sim.NewSimDiagnosticSink(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// app 跳消耗 3s（余 2s），mid 跳需 3s -> 在 t=5s 命中共享 5s 总预算中止，edge 跳 0 次 DNS 调用！
	var resolveErr error
	runErr := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			_, resolveErr = svc.ResolveTarget(c, ucinv.ResolveTargetRequest{
				Target: "app", AllowDNSResolve: true, AllowFullAdHocTier4: true,
			})
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error {
			// 等待第 1 跳（budget 5s + latency 3s 共 2 个定时器）并推进 3s 使第 1 跳完成。
			if wErr := clk.WaitPending(c, 2); wErr != nil {
				return wErr
			}
			clk.Advance(3 * time.Second)
			// 等待第 2 跳（剩余 budget 2s + latency 3s 共 2 个定时器）并推进 2s 触发总预算超时。
			if wErr := clk.WaitPending(c, 2); wErr != nil {
				return wErr
			}
			clk.Advance(2 * time.Second)
			return nil
		})
	})
	if runErr != nil {
		t.Fatalf("RunWait: %v", runErr)
	}
	if !errors.Is(resolveErr, ucinv.ErrCanonicalizeFailed) || !errors.Is(resolveErr, context.DeadlineExceeded) {
		t.Fatalf("跨跳共享 5s 预算超时期望 ErrCanonicalizeFailed+DeadlineExceeded，实际=%v", resolveErr)
	}
	if res.LookupCount() != 2 {
		t.Fatalf("第 3 跳 edge 不得发起任何 DNS 查询，期望总查询 2 次（app+mid），实际=%d queries=%v", res.LookupCount(), res.RecordedQueries())
	}

	// 调用方 ctx 取消时，即便 CanonicalizeFallbackLocal=true 也必须立即返回 context.Canceled。
	assertCallerCancelOverridesFallback(t, clk, res)
}

func assertCallerCancelOverridesFallback(t *testing.T, clk *sim.SimClock, res *sim.SimDNSResolver) {
	t.Helper()
	cCtx, cancel := context.WithCancel(context.Background())
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Env: mustLocalEnv(t, nil), Clock: clk, DNSResolver: res,
	})
	if err != nil {
		t.Fatalf("NewService(cancel): %v", err)
	}
	cli := option.UnsetOptionLayer().
		WithCanonicalizeHostname(option.CanonicalizeYes).
		WithCanonicalDomains(mustCanonDomains(t, "corp.internal")).
		WithCanonicalizeFallbackLocal(true)
	var rErr error
	wErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			_, rErr = svc.ResolveTarget(cCtx, ucinv.ResolveTargetRequest{
				Target: "ops@app", CLIOptions: cli, AllowDNSResolve: true, AllowFullAdHocTier4: true,
			})
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error {
			if err := clk.WaitPending(c, 2); err != nil {
				return err
			}
			cancel()
			return nil
		})
	})
	if wErr != nil || !errors.Is(rErr, context.Canceled) {
		t.Fatalf("调用方 ctx 取消不得被 FallbackLocal=true 吞掉: wErr=%v rErr=%v", wErr, rErr)
	}
}
