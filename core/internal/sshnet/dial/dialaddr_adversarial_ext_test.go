package dial_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial"
	"github.com/wentf9/xops-cli/core/ports"
)

type fixedAddrDNSResolver struct {
	addrs []netip.Addr
}

func (f fixedAddrDNSResolver) LookupIP(_ context.Context, host string, _ option.AddressFamily) (z ports.DNSIPResult, err error) {
	meta, err := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{
		Source: domdns.DNSSourceCustom, Server: "127.0.0.1:53", CanonicalName: host,
	})
	if err != nil {
		return z, err
	}
	return ports.NewDNSIPResult(f.addrs, meta)
}

func (f fixedAddrDNSResolver) LookupCNAME(_ context.Context, _ string) (z ports.DNSCNAMEResult, err error) {
	return z, ports.ErrNotFound
}

func (f fixedAddrDNSResolver) LookupSSHFP(_ context.Context, _ netaddr.CanonicalHost) (z ports.DNSSSHFPResult, err error) {
	return z, ports.ErrNotFound
}

func buildTestDialHop(t *testing.T, rawHost string, port uint16, af option.AddressFamily) (plan.HopSpec, plan.HopDigest) {
	t.Helper()
	ch, err := netaddr.ParseCanonicalHost(rawHost)
	if err != nil {
		t.Fatalf("ParseCanonicalHost(%q): %v", rawHost, err)
	}
	ep, err := netaddr.NewEndpoint(ch, port)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	user, _ := option.ParseUsername("ops")
	auth := inventory.NewAuthPasswordPrompt()
	unset := option.UnsetOptionLayer()
	cliLayer := unset.WithAddressFamily(af)
	pol, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, cliLayer, unset, unset, unset)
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
	return hop, cp.HopDigests()[0]
}

// TestDialer_P2_3_4In6LiteralAndDNS_AddressFamilyMatrix 验证主跳 Dialer 在默认字面 IP 与 DNS 解析两条路径
// 均经 dialaddr.NormalizeAndFilter 归一化：
//   - [::ffff:127.0.0.1]:port（或 DNS 返回 ::ffff:127.0.0.1）在 Inet6 (-6) 与 Inet (-4) 下立即拒绝并返回 ErrNotFound，0 次建连 IPv4 监听器；
//   - 在 Any 下先 Unmap 为纯 IPv4 127.0.0.1 并以 "tcp4" 成功触及 IPv4 监听器。
func TestDialer_P2_3_4In6LiteralAndDNS_AddressFamilyMatrix(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen tcp4: %v", err)
	}
	defer func() { _ = ln.Close() }()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	var accepted atomic.Int32
	runErr := conc.RunScoped(ctx, func(sCtx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			for {
				c, aErr := ln.Accept()
				if aErr != nil {
					return nil
				}
				accepted.Add(1)
				_ = c.Close()
			}
		}); gErr != nil {
			return gErr
		}
		defer func() { _ = ln.Close() }()

		// 1. 默认字面 4-in-6 路径。
		dLit, err := dial.NewDialer(dial.Config{
			HostTrust:   sim.NewSimHostTrust(),
			Interaction: sim.NewSimInteractionPort(true),
		})
		if err != nil {
			return err
		}
		assertDialer4In6Matrix(t, sCtx, dLit, "::ffff:127.0.0.1", port, &accepted, "literal")

		// 2. DNSResolver 返回 4-in-6（含重复）路径。
		dDNS, err := dial.NewDialer(dial.Config{
			HostTrust:   sim.NewSimHostTrust(),
			Interaction: sim.NewSimInteractionPort(true),
			DNSResolver: fixedAddrDNSResolver{addrs: []netip.Addr{
				netip.MustParseAddr("::ffff:127.0.0.1"),
				netip.MustParseAddr("::ffff:127.0.0.1"),
			}},
		})
		if err != nil {
			return err
		}
		assertDialer4In6Matrix(t, sCtx, dDNS, "mapped-hop.corp.internal", port, &accepted, "dns")
		return nil
	})
	if runErr != nil {
		t.Fatalf("TestDialer_P2_3_4In6LiteralAndDNS_AddressFamilyMatrix: %v", runErr)
	}
}

func assertDialer4In6Matrix(
	t *testing.T,
	ctx context.Context,
	d *dial.Dialer,
	rawHost string,
	port uint16,
	accepted *atomic.Int32,
	label string,
) {
	t.Helper()
	// Inet6 (-6) 与 Inet (-4) 均必须拒绝 4-in-6，返回 ErrDialFailed+ErrNotFound，且 0 次触及 IPv4 监听器。
	for _, af := range []option.AddressFamily{option.AddressFamilyInet6, option.AddressFamilyInet} {
		before := accepted.Load()
		hop, digest := buildTestDialHop(t, rawHost, port, af)
		_, err := d.DialHop(ctx, hop, digest, nil)
		if !errors.Is(err, ports.ErrDialFailed) || !errors.Is(err, ports.ErrNotFound) {
			t.Fatalf("%s %s 拒绝 4-in-6 期望 ErrDialFailed+ErrNotFound，实际=%v", label, af, err)
		}
		if accepted.Load() != before {
			t.Fatalf("%s %s 不得建连 IPv4 监听器: before=%d after=%d", label, af, before, accepted.Load())
		}
	}

	// Any 必须 Unmap 为纯 IPv4 127.0.0.1 经 tcp4 建立 TCP 连接（桩监听器立即断开故 SSH 握手报错但 accepted+1）。
	before := accepted.Load()
	hopAny, digestAny := buildTestDialHop(t, rawHost, port, option.AddressFamilyAny)
	_, err := d.DialHop(ctx, hopAny, digestAny, nil)
	if err == nil {
		t.Fatalf("%s Any 桩监听器立即断开不应完成 SSH 握手", label)
	}
	if errors.Is(err, ports.ErrNotFound) || accepted.Load() != before+1 {
		t.Fatalf("%s Any 期望经 tcp4 触及 IPv4 监听器 1 次: err=%v acceptedDelta=%d",
			label, err, accepted.Load()-before)
	}
}
