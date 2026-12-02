package resolver_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestAssetKindProfile_AndAllowAdHocRulesFailClosed 验证 AssetKindProfile 全流程与 AllowAdHocRules 零值失败关闭。
func TestAssetKindProfile_AndAllowAdHocRulesFailClosed(t *testing.T) {
	fx := buildADR021Fixture(t)

	assertAssetKindCodec(t)
	assertResolveProfileAssetIsolation(t, fx)
	assertAllowAdHocRulesFailClosed(t, fx)
}

func assertAssetKindCodec(t *testing.T) {
	t.Helper()
	var zero resolver.AssetKind
	if zero.IsValid() || !zero.IsZero() || zero.String() != "invalid" {
		t.Fatalf("AssetKind 零值必须失败关闭: valid=%v zero=%v str=%q", zero.IsValid(), zero.IsZero(), zero.String())
	}
	if _, err := zero.MarshalText(); !errors.Is(err, resolver.ErrInvalidRequest) {
		t.Fatalf("无效 AssetKind MarshalText 期望 ErrInvalidRequest，实际=%v", err)
	}
	assertAssetKindRoundTrip(t, "node", resolver.AssetKindNode, "node")
	assertAssetKindRoundTrip(t, "host", resolver.AssetKindHost, "host")
	assertAssetKindRoundTrip(t, "identity", resolver.AssetKindIdentity, "identity")
	assertAssetKindRoundTrip(t, " PROFILE ", resolver.AssetKindProfile, "profile")
	for _, bad := range []string{"", "invalid", "openssh"} {
		if got, err := resolver.ParseAssetKind(bad); !errors.Is(err, resolver.ErrInvalidRequest) || got != resolver.AssetKindInvalid {
			t.Fatalf("ParseAssetKind(%q) 期望 ErrInvalidRequest+Invalid，实际=%v err=%v", bad, got, err)
		}
	}
	var nilKind *resolver.AssetKind
	if err := nilKind.UnmarshalText([]byte("profile")); !errors.Is(err, resolver.ErrInvalidRequest) {
		t.Fatalf("nil *AssetKind.UnmarshalText 期望 ErrInvalidRequest，实际=%v", err)
	}
}

func assertAssetKindRoundTrip(t *testing.T, raw string, want resolver.AssetKind, wantStr string) {
	t.Helper()
	got, err := resolver.ParseAssetKind(raw)
	if err != nil || got != want || !got.IsValid() || got.String() != wantStr {
		t.Fatalf("ParseAssetKind(%q): got=%v(%q) err=%v", raw, got, got.String(), err)
	}
	txt, mErr := got.MarshalText()
	if mErr != nil || string(txt) != wantStr {
		t.Fatalf("MarshalText(%v): txt=%q err=%v", got, txt, mErr)
	}
	var rt resolver.AssetKind
	if uErr := rt.UnmarshalText(txt); uErr != nil || rt != want {
		t.Fatalf("UnmarshalText(%q): got=%v err=%v", txt, rt, uErr)
	}
}

func assertResolveProfileAssetIsolation(t *testing.T, fx adr021Fixture) {
	t.Helper()
	got, err := resolver.ResolveAssetRef(fx.graph, resolver.AssetKindProfile, "prof-deploy")
	if err != nil || !got.IsValid() || got.Kind() != resolver.AssetKindProfile || got.CanonicalID() != "prof-deploy" {
		t.Fatalf("ResolveAssetRef(profile, prof-deploy) 失败: got=%+v err=%v", got, err)
	}
	p, hasP := got.Profile().Get()
	if !hasP || !p.ID().Equal(fx.profDeploy) || got.Node().IsSome() || got.Host().IsSome() || got.Identity().IsSome() {
		t.Fatalf("ResolvedAsset(profile) 载体异常: hasP=%v p=%+v", hasP, p)
	}
	// 严格命名空间隔离：Profile 不与 Node/Host/Identity 串查。
	for _, bad := range []struct {
		kind resolver.AssetKind
		key  string
	}{
		{resolver.AssetKindProfile, "node-prof"},
		{resolver.AssetKindProfile, "h-shared"},
		{resolver.AssetKindProfile, "shared-vip"},
		{resolver.AssetKindProfile, "id-deploy"},
		{resolver.AssetKindProfile, "prof-missing"},
		{resolver.AssetKindNode, "prof-deploy"},
		{resolver.AssetKindHost, "prof-deploy"},
		{resolver.AssetKindIdentity, "prof-deploy"},
	} {
		if _, rErr := resolver.ResolveAssetRef(fx.graph, bad.kind, bad.key); !errors.Is(rErr, resolver.ErrAssetNotFound) {
			t.Fatalf("ResolveAssetRef(%s, %q) 期望 ErrAssetNotFound，实际=%v", bad.kind, bad.key, rErr)
		}
	}
}

func assertAllowAdHocRulesFailClosed(t *testing.T, fx adr021Fixture) {
	t.Helper()
	var zeroTargetReq resolver.ResolveTargetRequest
	var zeroSelReq resolver.SelectionRequest
	if zeroTargetReq.AllowAdHocRules || zeroTargetReq.AllowDNSResolve {
		t.Fatal("ResolveTargetRequest 零值必须确保 AllowAdHocRules=false 且 AllowDNSResolve=false")
	}
	if zeroSelReq.AllowAdHocRules || zeroSelReq.AllowDNSResolve {
		t.Fatal("SelectionRequest 零值必须确保 AllowAdHocRules=false 且 AllowDNSResolve=false")
	}

	ctx := context.Background()
	var defaultFlags []bool
	if _, err := resolver.ResolveSelection(ctx, fx.graph, resolver.SelectionRequest{
		Tags: []inventory.Tag{fx.tagProfCorp}, Targets: []string{"node-explicit"},
	}, makeADR021ResolveStub(t, &defaultFlags)); err != nil {
		t.Fatalf("ResolveSelection(默认 AllowAdHocRules) 失败: %v", err)
	}
	if len(defaultFlags) != 2 || slices.Contains(defaultFlags, true) {
		t.Fatalf("未显式开启时 AllowAdHocRules 必须全量透传 false，实际=%v", defaultFlags)
	}

	var enabledFlags []bool
	if _, err := resolver.ResolveSelection(ctx, fx.graph, resolver.SelectionRequest{
		Tags: []inventory.Tag{fx.tagProfCorp}, Targets: []string{"node-explicit"}, AllowAdHocRules: true,
	}, makeADR021ResolveStub(t, &enabledFlags)); err != nil {
		t.Fatalf("ResolveSelection(AllowAdHocRules=true) 失败: %v", err)
	}
	if len(enabledFlags) != 2 || slices.Contains(enabledFlags, false) {
		t.Fatalf("显式开启 AllowAdHocRules=true 时必须透传 true，实际=%v", enabledFlags)
	}
}

type stubDNSResolver struct {
	ipRes ports.DNSIPResult
	ipErr error
}

func (s stubDNSResolver) LookupIP(_ context.Context, _ string, _ option.AddressFamily) (ports.DNSIPResult, error) {
	return s.ipRes, s.ipErr
}

func (s stubDNSResolver) LookupCNAME(_ context.Context, _ string) (z ports.DNSCNAMEResult, err error) {
	return z, ports.ErrNotFound
}

func (s stubDNSResolver) LookupSSHFP(_ context.Context, _ netaddr.CanonicalHost) (z ports.DNSSSHFPResult, err error) {
	return z, ports.ErrNotFound
}

// TestResolveTrace_AdHocRuleAndDNSProbe 验证 ResolutionTrace 适配 TierAdHocRule / MatchAdHocRule 及 ProbeDNSAddress。
func TestResolveTrace_AdHocRuleAndDNSProbe(t *testing.T) {
	ctx := context.Background()
	tr := domdns.EmptyResolutionTrace()
	// 1. 合法 TierAdHocRule + MatchAdHocRule 步骤追加成功；非法步骤被静默忽略不破坏原轨迹。
	tr = resolver.AppendTraceStep(tr, domdns.TraceStepSpec{
		Tier: domdns.TierAdHocRule, MatchKind: domdns.MatchAdHocRule,
		Input: "app.prod.internal", Resolved: "prof-deploy", Detail: "corp-vpc-net",
	})
	tr = resolver.AppendTraceStep(tr, domdns.TraceStepSpec{
		Tier: domdns.TierInvalid, MatchKind: domdns.MatchAdHocRule,
	})
	if len(tr.Steps()) != 1 || tr.PrimaryTier() != domdns.TierAdHocRule || tr.Steps()[0].MatchKind() != domdns.MatchAdHocRule {
		t.Fatalf("TierAdHocRule 轨迹异常: steps=%+v primary=%v", tr.Steps(), tr.PrimaryTier())
	}

	// 2. 自定义 DNS 只读探测追加 TierCustomDNS + MatchDNSAddress。
	meta, err := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{
		Source: domdns.DNSSourceCustom, Server: "10.10.0.53:53",
		CanonicalName: "app.prod.internal", MatchedRoute: "prod.internal",
	})
	if err != nil {
		t.Fatalf("NewDNSLookupMeta: %v", err)
	}
	ipRes, err := ports.NewDNSIPResult([]netip.Addr{netip.MustParseAddr("10.20.1.10")}, meta)
	if err != nil {
		t.Fatalf("NewDNSIPResult: %v", err)
	}
	dnsHost, _ := netaddr.ParseCanonicalHost("app.prod.internal")
	trProbed := resolver.ProbeDNSAddress(ctx, resolver.NewDNSAdapter(stubDNSResolver{ipRes: ipRes}), dnsHost, option.AddressFamilyAny, tr)
	view := trProbed.ToView()
	if view.PrimaryTier != "adhoc_rule" || view.FinalTier != "custom_dns" || len(view.Steps) != 2 {
		t.Fatalf("ResolutionTraceView 失配: %+v", view)
	}
	if view.Steps[1].MatchKind != "dns_address" || view.Steps[1].Server != "10.10.0.53:53" || !slices.Equal(view.Steps[1].Addrs, []string{"10.20.1.10"}) {
		t.Fatalf("DNS 探测步骤详情失配: %+v", view.Steps[1])
	}

	// 3. 探测失败记录非致命 ProbeError；字面量 IP 零网络探测记 MatchDNSLiteralIP。
	trErr := resolver.ProbeDNSAddress(ctx, resolver.NewDNSAdapter(stubDNSResolver{ipErr: ports.ErrNotFound}), dnsHost, option.AddressFamilyAny, tr)
	if trErr.ProbeError() == "" || len(trErr.Steps()) != 1 {
		t.Fatalf("DNS 探测失败应仅写非致命 ProbeError: err=%q steps=%d", trErr.ProbeError(), len(trErr.Steps()))
	}
	litIP, _ := netaddr.ParseCanonicalHost("10.20.1.10")
	trLit := resolver.ProbeDNSAddress(ctx, resolver.NewDNSAdapter(nil), litIP, option.AddressFamilyAny, tr)
	if len(trLit.Steps()) != 2 || trLit.Steps()[1].MatchKind() != domdns.MatchDNSLiteralIP || trLit.FinalTier() != domdns.TierSystemDNS {
		t.Fatalf("字面量 IP 探测轨迹异常: %+v", trLit.Steps())
	}

	// 4. SynthesizeTargetNodeIDWithUser 对 OriginAdHoc 永不使用 "ssh-" 前缀。
	nid, err := resolver.SynthesizeTargetNodeIDWithUser("jump", option.OriginAdHoc, makeStubPlan(t, "jump", "alice", "10.20.1.10:2222", option.OriginAdHoc), true)
	if err != nil || !strings.HasPrefix(nid.String(), "adhoc-alice-") || strings.HasPrefix(nid.String(), "ssh-") {
		t.Fatalf("SynthesizeTargetNodeIDWithUser 异常: nid=%q err=%v", nid, err)
	}
}
