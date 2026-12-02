package inventory_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

func newS3CanonService(
	t *testing.T,
	openSSH ports.OpenSSHConfigSource,
	resolver ports.DNSResolverPort,
) *ucinv.Service {
	t.Helper()
	h := newInvHarness(t, nil)
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store:          h.store,
		Gate:           h.gate,
		Vault:          h.vault,
		OpenSSH:        openSSH,
		Env:            mustLocalEnv(t, nil),
		Clock:          h.clock,
		Entropy:        h.rng.Fork(),
		DNSResolver:    resolver,
		DiagnosticSink: sim.NewSimDiagnosticSink(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

func mustS3HostNameSpec(t *testing.T, raw string) option.HostNameSpec {
	t.Helper()
	hn, err := option.ParseHostNameSpec(raw)
	if err != nil {
		t.Fatalf("ParseHostNameSpec(%q): %v", raw, err)
	}
	return hn
}

type cnameErrOverrideResolver struct {
	inner     ports.DNSResolverPort
	cnameErrs map[string]error
}

func (r *cnameErrOverrideResolver) LookupIP(ctx context.Context, host string, family option.AddressFamily) (ports.DNSIPResult, error) {
	return r.inner.LookupIP(ctx, host, family)
}

func (r *cnameErrOverrideResolver) LookupCNAME(ctx context.Context, host string) (ports.DNSCNAMEResult, error) {
	if err, ok := r.cnameErrs[host]; ok {
		var zero ports.DNSCNAMEResult
		return zero, err
	}
	return r.inner.LookupCNAME(ctx, host)
}

func (r *cnameErrOverrideResolver) LookupSSHFP(ctx context.Context, host netaddr.CanonicalHost) (ports.DNSSSHFPResult, error) {
	return r.inner.LookupSSHFP(ctx, host)
}

func assertUnfrozenFallbackTarget(t *testing.T, rt ucinv.ResolvedTarget, wantHost string) {
	t.Helper()
	tgt, _ := rt.Plan().Target()
	if tgt.Endpoint().Host().String() != wantHost || tgt.CanonicalHost().IsSome() || tgt.ResolvedEndpoint().IsSome() {
		t.Fatalf("回退目标异常: gotEP=%s wantHost=%s ch=%v re=%v", tgt.Endpoint(), wantHost, tgt.CanonicalHost(), tgt.ResolvedEndpoint())
	}
}

func assertCanonFailAndFallback(t *testing.T, ctx context.Context, svc *ucinv.Service, target, wantHost string, baseCLI option.OptionLayer) {
	t.Helper()
	if _, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: target, AllowDNSResolve: true, AllowFullAdHocTier4: true,
		CLIOptions: baseCLI.WithCanonicalizeFallbackLocal(false),
	}); !errors.Is(err, ucinv.ErrCanonicalizeFailed) {
		t.Fatalf("%s(FallbackLocal=false) 期望 ErrCanonicalizeFailed，实际 %v", target, err)
	}
	rtFB, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: target, AllowDNSResolve: true, AllowFullAdHocTier4: true,
		CLIOptions: baseCLI.WithCanonicalizeFallbackLocal(true),
	})
	if err != nil {
		t.Fatalf("%s(FallbackLocal=true) 应回退，实际 %v", target, err)
	}
	assertUnfrozenFallbackTarget(t, rtFB, wantHost)
}

// TestCanonicalize_P1_2_CNAMEDanglingAndAddressFamilyFreeze 验证 Carbon P1-2：
//  1. 裸 CNAME 目标悬空（ErrNotFound）或与 AddressFamily 失配时，不得带着 ResolvedEndpoint=None 放行；
//  2. Pass-2 Match canonical 收紧 AddressFamily 致无匹配 IP 时，按 CanonicalizeFallbackLocal 失败或回退原主机，
//     严禁以 CanonicalHost=Some + ResolvedEndpoint=None 封入 PlanDigest（杜绝两步审批 DNS 重绑定）。
func TestCanonicalize_P1_2_CNAMEDanglingAndAddressFamilyFreeze(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("BareCNAMEDanglingAndAFMismatch", func(t *testing.T) {
		res := sim.NewSimDNSResolver(nil)
		res.SetCNAME("alias.a", "dead.b")
		res.SetCNAME("dead.b", "dead.b")
		res.SetCNAME("v6alias.a", "v6only.b")
		res.SetHost("v6only.b", "2001:db8::10")

		svc := newS3CanonService(t, nil, res)
		baseCLI := option.UnsetOptionLayer().
			WithCanonicalizeHostname(option.CanonicalizeYes).
			WithCanonicalizePermittedCNAMEs(mustPermittedCNAMEs(t, "*.a:*.b"))
		assertCanonFailAndFallback(t, ctx, svc, "ops@alias.a", "alias.a", baseCLI)
		assertCanonFailAndFallback(t, ctx, svc, "ops@v6alias.a", "v6alias.a", baseCLI.WithAddressFamily(option.AddressFamilyInet))
	})

	t.Run("Pass2TightensAddressFamilyToUnmatchedIP", func(t *testing.T) {
		res := sim.NewSimDNSResolver(nil)
		res.SetHost("web.corp.internal", "10.20.0.10")
		spy := &canonicalSpyOpenSSH{
			pass1Layers: map[string]option.OptionLayer{
				"web": option.UnsetOptionLayer().
					WithCanonicalizeHostname(option.CanonicalizeYes).
					WithCanonicalDomains(mustCanonDomains(t, "corp.internal")),
			},
			pass2ByEPMap: map[string]option.OptionLayer{
				"web.corp.internal:22": option.UnsetOptionLayer().WithAddressFamily(option.AddressFamilyInet6),
			},
		}
		assertCanonFailAndFallback(t, ctx, newS3CanonService(t, spy, res), "ops@web", "web", option.UnsetOptionLayer())
	})
}

// TestCanonicalize_P2_10_DanglingAndTransientCNAMEContinuesDomains 验证 Neon P2-#10：
//   - dom1 命中悬空 CNAME（hops>0 + ErrNotFound）或瞬态 LookupCNAME 错误（非预算/非环/非超跳）时，
//     searchCanonicalDomains 必须继续探测 dom2 并成功规范化；
//   - CNAME 环路、超跳与预算超时仍立即硬停止，不再探测后续域名后缀。
func TestCanonicalize_P2_10_DanglingAndTransientCNAMEContinuesDomains(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	doms := mustCanonDomains(t, "dom1.internal", "dom2.internal")
	perm := mustPermittedCNAMEs(t, "*.dom1.internal:*.dead.internal", "*.dom2.internal:*.dom2.internal")

	t.Run("DanglingCNAMEOnFirstDomainFallsThroughToSecond", func(t *testing.T) {
		res := sim.NewSimDNSResolver(nil)
		// app.dom1.internal -> ghost.dead.internal（ghost.dead.internal 不存在，hops=1 时 LookupCNAME 返 ErrNotFound）
		res.SetCNAME("app.dom1.internal", "ghost.dead.internal")
		// app.dom2.internal 存在正常 A 记录
		res.SetHost("app.dom2.internal", "10.20.0.22")

		svc := newS3CanonService(t, nil, res)
		rt, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
			Target: "ops@app", AllowDNSResolve: true, AllowFullAdHocTier4: true,
			CLIOptions: option.UnsetOptionLayer().
				WithCanonicalizeHostname(option.CanonicalizeYes).
				WithCanonicalDomains(doms).
				WithCanonicalizePermittedCNAMEs(perm).
				WithCanonicalizeFallbackLocal(false),
		})
		if err != nil {
			t.Fatalf("dom1 悬空 CNAME 应继续探测 dom2 并成功，实际 %v", err)
		}
		tgt, _ := rt.Plan().Target()
		if tgt.Endpoint().Host().String() != "app.dom2.internal" {
			t.Fatalf("期望规范化至 app.dom2.internal，实际 %s", tgt.Endpoint())
		}
		if re, ok := tgt.ResolvedEndpoint().Get(); !ok || re.Host().String() != "10.20.0.22" {
			t.Fatalf("期望冻结解析 IP 10.20.0.22，实际 %v", tgt.ResolvedEndpoint())
		}
	})

	t.Run("TransientCNAMEMissContinuesToSecondDomain", func(t *testing.T) {
		baseRes := sim.NewSimDNSResolver(nil)
		baseRes.SetHost("app.dom2.internal", "10.20.0.23")
		res := &cnameErrOverrideResolver{
			inner:     baseRes,
			cnameErrs: map[string]error{"app.dom1.internal": ports.ErrDialFailed},
		}

		svc := newS3CanonService(t, nil, res)
		rt, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
			Target: "ops@app", AllowDNSResolve: true, AllowFullAdHocTier4: true,
			CLIOptions: option.UnsetOptionLayer().
				WithCanonicalizeHostname(option.CanonicalizeYes).
				WithCanonicalDomains(doms).
				WithCanonicalizePermittedCNAMEs(perm).
				WithCanonicalizeFallbackLocal(false),
		})
		if err != nil {
			t.Fatalf("dom1 瞬态 CNAME 错误应继续探测 dom2 并成功，实际 %v", err)
		}
		if tgt, _ := rt.Plan().Target(); tgt.Endpoint().Host().String() != "app.dom2.internal" {
			t.Fatalf("期望规范化至 app.dom2.internal，实际 %s", tgt.Endpoint())
		}
	})

	t.Run("CycleHardStopsBeforeSecondDomain", func(t *testing.T) {
		res := sim.NewSimDNSResolver(nil)
		res.SetCNAME("app.dom1.internal", "loop.dom1.internal")
		res.SetCNAME("loop.dom1.internal", "app.dom1.internal")
		res.SetHost("app.dom2.internal", "10.20.0.24")

		svc := newS3CanonService(t, nil, res)
		if _, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
			Target: "ops@app", AllowDNSResolve: true, AllowFullAdHocTier4: true,
			CLIOptions: option.UnsetOptionLayer().
				WithCanonicalizeHostname(option.CanonicalizeYes).
				WithCanonicalDomains(doms).
				WithCanonicalizePermittedCNAMEs(perm).
				WithCanonicalizeFallbackLocal(false),
		}); !errors.Is(err, ucinv.ErrCanonicalizeFailed) {
			t.Fatalf("CNAME 环路必须立即硬停止并返回 ErrCanonicalizeFailed，实际 %v", err)
		}
	})
}

// TestCanonicalize_P2_1_Pass2MatchCanonicalHostNameOverride 验证 Carbon P2-1：
//   - 当 Tier-1..3 未显式钉住 HostName 时，Pass-2 `Match canonical` 规则在 t4Pass2 中新增或改写 HostName
//     必须生效（不被默认 canonHN 在 Tier-1 遮蔽），且 BuildFrozenCanonical 同步清空规范冻结；
//   - 当 t4Pass2 未改写 HostName（或 Tier-1 显式钉住 -o HostName）时，规范主机名仍正常生效。
func TestCanonicalize_P2_1_Pass2MatchCanonicalHostNameOverride(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	res := sim.NewSimDNSResolver(nil)
	res.SetHost("web.corp.internal", "10.1.2.3")

	t.Run("Pass2NewlySetsHostName", func(t *testing.T) { verifyPass2NewlySetsHostName(t, ctx, res) })
	t.Run("Pass2ChangesAliasHostNameWhileUnchangedAliasKeepsCanonical", func(t *testing.T) {
		verifyPass2AliasHostNameOverride(t, ctx, res)
	})
	t.Run("Tier1PinnedHostNameBeatsPass2Tier4", func(t *testing.T) { verifyTier1PinnedHostNameBeatsPass2(t, ctx, res) })
}

func verifyPass2NewlySetsHostName(t *testing.T, ctx context.Context, res *sim.SimDNSResolver) {
	t.Helper()
	spy := &canonicalSpyOpenSSH{
		pass1Layers: map[string]option.OptionLayer{
			"web": option.UnsetOptionLayer().
				WithCanonicalizeHostname(option.CanonicalizeYes).
				WithCanonicalDomains(mustCanonDomains(t, "corp.internal")),
		},
		pass2ByEPMap: map[string]option.OptionLayer{
			"web.corp.internal:22": option.UnsetOptionLayer().WithHostName(mustS3HostNameSpec(t, "10.99.0.10")),
		},
	}
	rt, err := newS3CanonService(t, spy, res).ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@web", AllowDNSResolve: true, AllowFullAdHocTier4: true,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(Pass2 HostName override): %v", err)
	}
	assertUnfrozenFallbackTarget(t, rt, "10.99.0.10")
}

func verifyPass2AliasHostNameOverride(t *testing.T, ctx context.Context, res *sim.SimDNSResolver) {
	t.Helper()
	p1 := option.UnsetOptionLayer().
		WithHostName(mustS3HostNameSpec(t, "web")).
		WithCanonicalizeHostname(option.CanonicalizeYes).
		WithCanonicalDomains(mustCanonDomains(t, "corp.internal"))
	spy := &canonicalSpyOpenSSH{
		pass1Layers: map[string]option.OptionLayer{"myalias": p1, "keepalias": p1},
		pass2Layers: map[string]option.OptionLayer{
			"myalias":   option.UnsetOptionLayer().WithHostName(mustS3HostNameSpec(t, "10.99.0.11")),
			"keepalias": option.UnsetOptionLayer().WithHostName(mustS3HostNameSpec(t, "web")).WithPort(2222),
		},
	}
	svc := newS3CanonService(t, spy, res)
	rtChanged, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@myalias", AllowDNSResolve: true, AllowFullAdHocTier4: true,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(myalias): %v", err)
	}
	assertUnfrozenFallbackTarget(t, rtChanged, "10.99.0.11")

	rtKeep, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@keepalias", AllowDNSResolve: true, AllowFullAdHocTier4: true,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(keepalias): %v", err)
	}
	tgtKeep, _ := rtKeep.Plan().Target()
	if tgtKeep.Endpoint().String() != "web.corp.internal:2222" {
		t.Fatalf("t4Pass2 未改写 HostName 时应保留规范主机与新端口，实际 %s", tgtKeep.Endpoint())
	}
	if re, ok := tgtKeep.ResolvedEndpoint().Get(); !ok || re.String() != "10.1.2.3:2222" {
		t.Fatalf("期望冻结解析终点 10.1.2.3:2222，实际 %v", tgtKeep.ResolvedEndpoint())
	}
}

func verifyTier1PinnedHostNameBeatsPass2(t *testing.T, ctx context.Context, res *sim.SimDNSResolver) {
	t.Helper()
	spy := &canonicalSpyOpenSSH{
		pass1Layers: map[string]option.OptionLayer{
			"web": option.UnsetOptionLayer().
				WithCanonicalizeHostname(option.CanonicalizeYes).
				WithCanonicalDomains(mustCanonDomains(t, "corp.internal")),
		},
		pass2ByEPMap: map[string]option.OptionLayer{
			"web.corp.internal:22": option.UnsetOptionLayer().WithHostName(mustS3HostNameSpec(t, "10.99.0.10")),
		},
	}
	rt, err := newS3CanonService(t, spy, res).ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@web", AllowDNSResolve: true, AllowFullAdHocTier4: true,
		CLIOptions: option.UnsetOptionLayer().WithHostName(mustS3HostNameSpec(t, "web")),
	})
	if err != nil {
		t.Fatalf("ResolveTarget(CLI pinned HostName): %v", err)
	}
	tgt, _ := rt.Plan().Target()
	if tgt.Endpoint().Host().String() != "web.corp.internal" {
		t.Fatalf("Tier-1 显式钉住 HostName 时应优先于 Tier-4 Pass-2，实际 %s", tgt.Endpoint())
	}
	if re, ok := tgt.ResolvedEndpoint().Get(); !ok || re.Host().String() != "10.1.2.3" {
		t.Fatalf("Tier-1 规范主机应冻结 10.1.2.3，实际 %v", tgt.ResolvedEndpoint())
	}
}
