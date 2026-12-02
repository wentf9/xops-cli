package dial_test

import (
	"context"
	"net"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial"
)

// TestDialer_UsesInjectedDNSResolverForHostnameDial 验证直连 TCP 拨号在注入统一 DNSResolverPort 时
// 通过自定义 DNS → 系统 DNS 解析域名并直连返回 IP，不再绕过自定义 DNS 直呼系统默认解析器。
func TestDialer_UsesInjectedDNSResolverForHostnameDial(t *testing.T) {
	defer goleak.VerifyNone(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	// 使用 sim.NewSimDNSResolver 将虚拟域名映射至 127.0.0.1。
	dnsRes := sim.NewSimDNSResolver(sim.NewSimClock(sim.DefaultBaseTime()))
	dnsRes.SetCustomHost("custom-only.corp.internal", "127.0.0.1")

	d, err := dial.NewDialer(dial.Config{
		HostTrust:   sim.NewSimHostTrust(),
		Interaction: sim.NewSimInteractionPort(true),
		DNSResolver: dnsRes,
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	ch, _ := netaddr.ParseCanonicalHost("custom-only.corp.internal")
	ep, _ := netaddr.NewEndpoint(ch, port)
	user, _ := option.ParseUsername("ops")
	auth := inventory.NewAuthPasswordPrompt()
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "n1", user, auth, pol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	cp, err := plan.NewSealedConnectionPlan(algebraic.NewNonEmpty(hop))
	if err != nil {
		t.Fatalf("NewSealedConnectionPlan: %v", err)
	}
	_, _ = d.DialHop(context.Background(), hop, cp.HopDigests()[0], nil)
	if dnsRes.IPLookups() != 1 {
		t.Fatalf("直连域名拨号必须调用注入的 DNSResolverPort.LookupIP 1 次，实际=%d", dnsRes.IPLookups())
	}
}
