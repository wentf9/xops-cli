package forward_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/sshnet/forward"
	"github.com/wentf9/xops-cli/core/ports"
)

type staticAddrDNSResolver struct {
	addrs []netip.Addr
}

func (s staticAddrDNSResolver) LookupIP(_ context.Context, host string, _ option.AddressFamily) (z ports.DNSIPResult, err error) {
	meta, err := ports.NewDNSLookupMeta(ports.DNSLookupMetaSpec{
		Source: domdns.DNSSourceCustom, Server: "127.0.0.1:53", CanonicalName: host,
	})
	if err != nil {
		return z, err
	}
	return ports.NewDNSIPResult(s.addrs, meta)
}

func (s staticAddrDNSResolver) LookupCNAME(_ context.Context, _ string) (z ports.DNSCNAMEResult, err error) {
	return z, ports.ErrNotFound
}

func (s staticAddrDNSResolver) LookupSSHFP(_ context.Context, _ netaddr.CanonicalHost) (z ports.DNSSSHFPResult, err error) {
	return z, ports.ErrNotFound
}

// TestForwarder_P2_3_StaticRemoteForward_4In6Matrix 验证静态 -R 默认本机拨号在字面 4-in-6
// （[::ffff:127.0.0.1]:port）与 DNS 返回 4-in-6 两条路径上严格遵守 dialaddr 地址族矩阵：
//   - AddressFamilyInet6 (-6) 与 AddressFamilyInet (-4) 均拒绝 4-in-6，0 次建连 IPv4 监听器；
//   - AddressFamilyAny 经 Unmap() 归一化为纯 IPv4 127.0.0.1 + "tcp4" 成功转发数据。
func TestForwarder_P2_3_StaticRemoteForward_4In6Matrix(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen tcp4: %v", err)
	}
	defer func() { _ = ln.Close() }()
	portStr := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)

	var accepted atomic.Int32
	runErr := conc.RunScoped(ctx, func(sCtx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			for {
				c, aErr := ln.Accept()
				if aErr != nil {
					return nil
				}
				accepted.Add(1)
				_, _ = io.WriteString(c, "V4-4IN6-OK")
				_ = c.Close()
			}
		}); gErr != nil {
			return gErr
		}
		defer func() { _ = ln.Close() }()

		// 1. 字面 [::ffff:127.0.0.1]:port 路径。
		fwdLiteral := forward.NewForwarder(forward.Config{})
		specLiteral, sErr := ports.NewForwardSpec(ports.ForwardRemote, "127.0.0.1:0", "[::ffff:127.0.0.1]:"+portStr)
		if sErr != nil {
			return sErr
		}
		assertStaticRemote4In6Matrix(t, sCtx, fwdLiteral, specLiteral, &accepted, "literal")

		// 2. DNSResolver 返回 ::ffff:127.0.0.1 路径。
		fwdDNS := forward.NewForwarder(forward.Config{
			DNSResolver: staticAddrDNSResolver{addrs: []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1")}},
		})
		specDNS, sErr := ports.NewForwardSpec(ports.ForwardRemote, "127.0.0.1:0", "mapped.corp.internal:"+portStr)
		if sErr != nil {
			return sErr
		}
		assertStaticRemote4In6Matrix(t, sCtx, fwdDNS, specDNS, &accepted, "dns")
		return nil
	})
	if runErr != nil {
		t.Fatalf("TestForwarder_P2_3_StaticRemoteForward_4In6Matrix: %v", runErr)
	}
}

func assertStaticRemote4In6Matrix(
	t *testing.T,
	ctx context.Context,
	fwd *forward.Forwarder,
	spec ports.ForwardSpec,
	accepted *atomic.Int32,
	label string,
) {
	t.Helper()
	// -6 与 -4 均必须拒绝 4-in-6 且不增加 IPv4 监听器接入数。
	for _, af := range []option.AddressFamily{option.AddressFamilyInet6, option.AddressFamilyInet} {
		before := accepted.Load()
		tr := newMemTunnelTransport()
		opts, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{AddressFamily: af})
		h, err := fwd.StartForward(ctx, tr, spec, opts)
		if err != nil {
			t.Fatalf("%s StartForward(%s): %v", label, af, err)
		}
		cli, srv := net.Pipe()
		tr.mu.Lock()
		tr.remoteLn.push(srv)
		tr.mu.Unlock()
		_ = cli.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 32)
		if n, rErr := cli.Read(buf); rErr == nil || n > 0 {
			_ = cli.Close()
			_ = h.Close()
			t.Fatalf("%s %s 应拒绝 4-in-6，实际读取 %d 字节 err=%v", label, af, n, rErr)
		}
		_ = cli.Close()
		_ = h.Close()
		if accepted.Load() != before {
			t.Fatalf("%s %s 不得建连 IPv4 监听器: before=%d after=%d", label, af, before, accepted.Load())
		}
	}

	// Any 必须 Unmap 为纯 IPv4 并经 tcp4 成功连接。
	before := accepted.Load()
	trAny := newMemTunnelTransport()
	optsAny, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{AddressFamily: option.AddressFamilyAny})
	hAny, err := fwd.StartForward(ctx, trAny, spec, optsAny)
	if err != nil {
		t.Fatalf("%s StartForward(any): %v", label, err)
	}
	defer func() { _ = hAny.Close() }()
	cliAny, srvAny := net.Pipe()
	trAny.mu.Lock()
	trAny.remoteLn.push(srvAny)
	trAny.mu.Unlock()
	defer func() { _ = cliAny.Close() }()
	_ = cliAny.SetDeadline(time.Now().Add(2 * time.Second))
	got, rErr := io.ReadAll(cliAny)
	if rErr != nil || string(got) != "V4-4IN6-OK" || accepted.Load() != before+1 {
		t.Fatalf("%s Any 期望经 tcp4 收到 V4-4IN6-OK: got=%q err=%v acceptedDelta=%d",
			label, string(got), rErr, accepted.Load()-before)
	}
}

// TestForwarder_ReverseSOCKS5_LocalhostLocaldomainDenied 验证反向动态 SOCKS5 拒绝
// localhost.localdomain（大小写无关）并返回 0x02，绝不触发本机解析或拨号。
func TestForwarder_ReverseSOCKS5_LocalhostLocaldomainDenied(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	tr := newMemTunnelTransport()
	var resolveCalls, dialCalls atomic.Int32

	fwd := forward.NewForwarder(forward.Config{
		LocalResolver: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			resolveCalls.Add(1)
			return nil, errors.New("禁止触发 DNS")
		},
		LocalDialer: func(_ context.Context, _, _ string) (net.Conn, error) {
			dialCalls.Add(1)
			return nil, errors.New("禁止触发拨号")
		},
	})
	spec, _ := ports.NewForwardSpec(ports.ForwardRemote, "127.0.0.1:0", "")
	h, err := fwd.StartForward(ctx, tr, spec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward: %v", err)
	}
	defer func() { _ = h.Close() }()

	for _, host := range []string{"localhost.localdomain", "LOCALHOST.LOCALDOMAIN"} {
		if rep := runReverseSOCKS5Handshake(t, tr, buildSOCKS5DomainReq(host, 80)); rep != 0x02 {
			t.Fatalf("反向动态 SOCKS5 域名 %q 期望返回 0x02，实际=%#x", host, rep)
		}
	}
	if resolveCalls.Load() != 0 || dialCalls.Load() != 0 {
		t.Fatalf("禁止域名不得触发解析或拨号: resolve=%d dial=%d", resolveCalls.Load(), dialCalls.Load())
	}
}
