package forward_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/forward"
	"github.com/wentf9/xops-cli/core/ports"
)

type recordingDNSResolver struct {
	inner      ports.DNSResolverPort
	mu         sync.Mutex
	lastHost   string
	lastFamily option.AddressFamily
	calls      int
}

func (r *recordingDNSResolver) LookupIP(ctx context.Context, host string, family option.AddressFamily) (ports.DNSIPResult, error) {
	r.mu.Lock()
	r.lastHost = host
	r.lastFamily = family
	r.calls++
	r.mu.Unlock()
	return r.inner.LookupIP(ctx, host, family)
}

func (r *recordingDNSResolver) LookupCNAME(ctx context.Context, host string) (ports.DNSCNAMEResult, error) {
	return r.inner.LookupCNAME(ctx, host)
}

func (r *recordingDNSResolver) LookupSSHFP(ctx context.Context, host netaddr.CanonicalHost) (ports.DNSSSHFPResult, error) {
	return r.inner.LookupSSHFP(ctx, host)
}

func (r *recordingDNSResolver) snapshot() (string, option.AddressFamily, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastHost, r.lastFamily, r.calls
}

// TestForwarder_StaticRemoteForward_AddressFamilyConsistent 验证静态 -R 反向转发在以下三条路径
// 一致遵守单次 ForwardBindOptions.AddressFamily（含 Config.AddressFamily 兜底）：
//  1. 字面 IP 与无 DNSResolver 的域名路径统一透传 tcp4/tcp6/tcp；
//  2. 默认本机拨号器对 IPv4 字面目标在 -4 下放行、在 -6 下因 tcp6 拒绝；
//  3. 注入 DNSResolver 的域名路径将 eff.addressFamily 传给 DNSResolver.LookupIP。
func TestForwarder_StaticRemoteForward_AddressFamilyConsistent(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertRemoteForwardDialNetwork(t, ctx)
	assertRemoteForwardDefaultDialerIPLiteral(t, ctx)
	assertRemoteForwardDNSResolverUsesEffectiveAF(t, ctx)
}

func assertRemoteForwardDialNetwork(t *testing.T, ctx context.Context) {
	t.Helper()
	type dialCase struct {
		name      string
		cfgAF     option.AddressFamily
		optsAF    option.AddressFamily
		target    string
		wantNet   string
		wantAddrs string
	}
	cases := []dialCase{
		{"ipv4 literal with per-call inet", option.AddressFamilyAny, option.AddressFamilyInet, "127.0.0.1:3000", "tcp4", "127.0.0.1:3000"},
		{"ipv6 literal with per-call inet6", option.AddressFamilyInet, option.AddressFamilyInet6, "[::1]:3000", "tcp6", "[::1]:3000"},
		{"dns without resolver inherits config inet", option.AddressFamilyInet, option.AddressFamilyUnset, "app.local:3001", "tcp4", "app.local:3001"},
		{"dns without resolver overrides to inet6", option.AddressFamilyInet, option.AddressFamilyInet6, "app.local:3002", "tcp6", "app.local:3002"},
		{"ipv4 literal with any uses tcp", option.AddressFamilyInet6, option.AddressFamilyAny, "127.0.0.1:3003", "tcp", "127.0.0.1:3003"},
	}
	for _, tc := range cases {
		var mu sync.Mutex
		var gotNet, gotAddr string
		fwd := forward.NewForwarder(forward.Config{
			AddressFamily: tc.cfgAF,
			LocalDialer: func(_ context.Context, network, addr string) (net.Conn, error) {
				mu.Lock()
				gotNet, gotAddr = network, addr
				mu.Unlock()
				return newEchoPipeConn(network+":"+addr, "OK|"), nil
			},
		})
		tr := newMemTunnelTransport()
		spec, err := ports.NewForwardSpec(ports.ForwardRemote, "127.0.0.1:0", tc.target)
		if err != nil {
			t.Fatalf("%s NewForwardSpec: %v", tc.name, err)
		}
		opts := ports.DefaultForwardBindOptions()
		if tc.optsAF.IsSet() {
			opts, err = ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{AddressFamily: tc.optsAF})
			if err != nil {
				t.Fatalf("%s NewForwardBindOptions: %v", tc.name, err)
			}
		}
		h, err := fwd.StartForward(ctx, tr, spec, opts)
		if err != nil {
			t.Fatalf("%s StartForward: %v", tc.name, err)
		}
		pushAndVerifyRemoteEcho(t, tr, "ping", "OK|ping")
		_ = h.Close()

		mu.Lock()
		netSeen, addrSeen := gotNet, gotAddr
		mu.Unlock()
		if netSeen != tc.wantNet || addrSeen != tc.wantAddrs {
			t.Fatalf("%s 拨号参数 = (%q, %q)，期望 (%q, %q)", tc.name, netSeen, addrSeen, tc.wantNet, tc.wantAddrs)
		}
	}
}

func assertRemoteForwardDefaultDialerIPLiteral(t *testing.T, ctx context.Context) {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen tcp4: %v", err)
	}
	defer func() { _ = ln.Close() }()

	var accepted atomic.Int32
	runErr := conc.RunScoped(ctx, func(sCtx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			for {
				c, aErr := ln.Accept()
				if aErr != nil {
					return nil
				}
				accepted.Add(1)
				_, _ = io.WriteString(c, "V4-OK")
				_ = c.Close()
			}
		}); gErr != nil {
			return gErr
		}
		defer func() { _ = ln.Close() }()

		fwd := forward.NewForwarder(forward.Config{})
		spec, sErr := ports.NewForwardSpec(ports.ForwardRemote, "127.0.0.1:0", ln.Addr().String())
		if sErr != nil {
			return sErr
		}

		// 1. AddressFamilyInet6 拨号 IPv4 字面量 127.0.0.1:<port> 时因网络为 tcp6 必须失败，不建立连接到 IPv4 监听器。
		assertDefaultDialerRemoteV6RejectsV4(t, sCtx, fwd, spec, &accepted)

		// 2. AddressFamilyInet 拨号同一 IPv4 字面量使用 tcp4 必须成功转发数据。
		assertDefaultDialerRemoteV4Connects(t, sCtx, fwd, spec, &accepted)
		return nil
	})
	if runErr != nil {
		t.Fatalf("assertRemoteForwardDefaultDialerIPLiteral: %v", runErr)
	}
}

func assertDefaultDialerRemoteV6RejectsV4(t *testing.T, ctx context.Context, fwd *forward.Forwarder, spec ports.ForwardSpec, accepted *atomic.Int32) {
	t.Helper()
	tr6 := newMemTunnelTransport()
	opts6, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{AddressFamily: option.AddressFamilyInet6})
	h6, err := fwd.StartForward(ctx, tr6, spec, opts6)
	if err != nil {
		t.Fatalf("StartForward(-6): %v", err)
	}
	defer func() { _ = h6.Close() }()
	cli6, srv6 := net.Pipe()
	tr6.mu.Lock()
	tr6.remoteLn.push(srv6)
	tr6.mu.Unlock()
	defer func() { _ = cli6.Close() }()
	_ = cli6.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if n, rErr := cli6.Read(buf); rErr == nil || n > 0 {
		t.Fatalf("-6 拨号 IPv4 字面目标应失败关闭，实际读取 %d 字节 err=%v", n, rErr)
	}
	if accepted.Load() != 0 {
		t.Fatalf("-6 不应向 IPv4 监听器发起连接，accepted=%d", accepted.Load())
	}
}

func assertDefaultDialerRemoteV4Connects(t *testing.T, ctx context.Context, fwd *forward.Forwarder, spec ports.ForwardSpec, accepted *atomic.Int32) {
	t.Helper()
	tr4 := newMemTunnelTransport()
	opts4, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{AddressFamily: option.AddressFamilyInet})
	h4, err := fwd.StartForward(ctx, tr4, spec, opts4)
	if err != nil {
		t.Fatalf("StartForward(-4): %v", err)
	}
	defer func() { _ = h4.Close() }()
	cli4, srv4 := net.Pipe()
	tr4.mu.Lock()
	tr4.remoteLn.push(srv4)
	tr4.mu.Unlock()
	defer func() { _ = cli4.Close() }()
	_ = cli4.SetDeadline(time.Now().Add(2 * time.Second))
	got, rErr := io.ReadAll(cli4)
	if rErr != nil || string(got) != "V4-OK" {
		t.Fatalf("-4 拨号 IPv4 字面目标期望收到 V4-OK，实际 (%q, %v)", string(got), rErr)
	}
	if accepted.Load() != 1 {
		t.Fatalf("-4 期望 IPv4 监听器接收 1 次连接，实际 %d", accepted.Load())
	}
}

func assertRemoteForwardDNSResolverUsesEffectiveAF(t *testing.T, ctx context.Context) {
	t.Helper()
	simDNS := sim.NewSimDNSResolver(sim.NewSimClock(sim.DefaultBaseTime()))
	simDNS.SetCustomHost("rev-target.corp.internal", "127.0.0.1")
	recDNS := &recordingDNSResolver{inner: simDNS}

	// Config 默认 inet，单次 ForwardBindOptions 覆写为 inet6，验证 LookupIP 收到的是单次 eff.addressFamily=inet6。
	fwd := forward.NewForwarder(forward.Config{
		AddressFamily: option.AddressFamilyInet,
		DNSResolver:   recDNS,
	})
	tr := newMemTunnelTransport()
	spec, err := ports.NewForwardSpec(ports.ForwardRemote, "127.0.0.1:0", "rev-target.corp.internal:1")
	if err != nil {
		t.Fatalf("NewForwardSpec: %v", err)
	}
	opts6, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{AddressFamily: option.AddressFamilyInet6})
	h, err := fwd.StartForward(ctx, tr, spec, opts6)
	if err != nil {
		t.Fatalf("StartForward(dns): %v", err)
	}
	cli, srv := net.Pipe()
	tr.mu.Lock()
	tr.remoteLn.push(srv)
	tr.mu.Unlock()
	_ = cli.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.ReadAll(cli)
	_ = cli.Close()
	_ = h.Close()

	gotHost, gotAF, calls := recDNS.snapshot()
	if calls != 1 || gotHost != "rev-target.corp.internal" || gotAF != option.AddressFamilyInet6 {
		t.Fatalf("DNSResolver.LookupIP 期望收到 (rev-target.corp.internal, inet6, calls=1)，实际 (%q, %s, calls=%d)",
			gotHost, gotAF, calls)
	}
}

func pushAndVerifyRemoteEcho(t *testing.T, tr *memTunnelTransport, payload, want string) {
	t.Helper()
	tr.mu.Lock()
	ln := tr.remoteLn
	tr.mu.Unlock()
	cli, srv := net.Pipe()
	if !ln.push(srv) {
		_ = cli.Close()
		_ = srv.Close()
		t.Fatal("push remote conn 失败")
	}
	defer func() { _ = cli.Close() }()
	_ = cli.SetDeadline(time.Now().Add(3 * time.Second))
	if err := verifyPipeEcho(cli, payload, want); err != nil {
		t.Fatalf("反向转发回显失败: %v", err)
	}
}

func filterStrictFamilyAddrs(network string, all []netip.Addr) []netip.Addr {
	var out []netip.Addr
	for _, ip := range all {
		if network == "ip" || (network == "ip4" && ip.Is4()) || (network == "ip6" && ip.Is6() && !ip.Is4In6()) {
			out = append(out, ip)
		}
	}
	return out
}

func assertReverseSOCKS5CasesForAF(
	t *testing.T,
	ctx context.Context,
	fwd *forward.Forwarder,
	spec ports.ForwardSpec,
	af option.AddressFamily,
	checks []struct {
		host string
		want byte
	},
) {
	t.Helper()
	tr := newMemTunnelTransport()
	opts, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{AddressFamily: af})
	if err != nil {
		t.Fatalf("NewForwardBindOptions(%s): %v", af, err)
	}
	h, err := fwd.StartForward(ctx, tr, spec, opts)
	if err != nil {
		t.Fatalf("StartForward(%s): %v", af, err)
	}
	defer func() { _ = h.Close() }()
	for _, c := range checks {
		if rep := runReverseSOCKS5Handshake(t, tr, buildSOCKS5DomainReq(c.host, 443)); rep != c.want {
			t.Fatalf("%s 下域名 %q 应返回 %#x，实际 %#x", af, c.host, c.want, rep)
		}
	}
}

// TestForwarder_ReverseSOCKS5_FallbackResolverQueriesAllFamilies 验证 -R 反向动态 SOCKS5 在未注入 DNSResolver
// 走本地回退解析器（localResolver）时，始终以 network="ip" 拉取全地址族：
//   - 即使指定 -4/-6，也能覆盖另一族中的回环/链路本地记录并触发 0x02 SSRF 拒绝；
//   - 仅另一族存在合法公网 IP 时统一返回 SOCKS5 0x08（AddressTypeNotSupported）而非 0x04（HostUnreachable）。
func TestForwarder_ReverseSOCKS5_FallbackResolverQueriesAllFamilies(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	records := map[string][]netip.Addr{
		"rebind-v6-loopback.example": {netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("::1")},
		"rebind-v4-loopback.example": {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("2001:db8::10")},
		"v6-only-public.example":     {netip.MustParseAddr("2001:db8::20")},
		"v4-only-public.example":     {netip.MustParseAddr("203.0.113.20")},
	}
	var mu sync.Mutex
	var seenNetworks []string
	var dialCalls atomic.Int32

	// 严格模拟 net.DefaultResolver.LookupNetIP 按 network 过滤行为：
	// 若被传入 "ip4"/"ip6" 会丢失另一族记录（导致 SSRF 漏网或误报 nxdomain 0x04）。
	strictFamilyResolver := func(_ context.Context, network, host string) ([]netip.Addr, error) {
		mu.Lock()
		seenNetworks = append(seenNetworks, network)
		mu.Unlock()
		out := filterStrictFamilyAddrs(network, records[host])
		if len(out) == 0 {
			return nil, errors.New("no such host")
		}
		return out, nil
	}

	fwd := forward.NewForwarder(forward.Config{
		LocalResolver: strictFamilyResolver,
		LocalDialer: func(_ context.Context, _, _ string) (net.Conn, error) {
			dialCalls.Add(1)
			return nil, errors.New("不得拨号")
		},
	})
	spec, _ := ports.NewForwardSpec(ports.ForwardRemote, ":19290", "")

	assertReverseSOCKS5CasesForAF(t, ctx, fwd, spec, option.AddressFamilyInet, []struct {
		host string
		want byte
	}{
		{"rebind-v6-loopback.example", 0x02},
		{"v6-only-public.example", 0x08},
	})
	assertReverseSOCKS5CasesForAF(t, ctx, fwd, spec, option.AddressFamilyInet6, []struct {
		host string
		want byte
	}{
		{"rebind-v4-loopback.example", 0x02},
		{"v4-only-public.example", 0x08},
	})

	if dialCalls.Load() != 0 {
		t.Fatalf("全部拒绝场景不得触发本机拨号，实际=%d", dialCalls.Load())
	}
	mu.Lock()
	nets := append([]string(nil), seenNetworks...)
	mu.Unlock()
	if len(nets) != 4 {
		t.Fatalf("期望 4 次解析调用，实际 %v", nets)
	}
	for i, n := range nets {
		if n != "ip" {
			t.Fatalf("第 %d 次回退解析 network=%q，期望恒为 \"ip\"", i, n)
		}
	}
}
