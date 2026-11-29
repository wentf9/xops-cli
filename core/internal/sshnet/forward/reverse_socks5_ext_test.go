package forward_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/forward"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

func buildSOCKS5ConnectReq(atyp byte, addr []byte, port uint16) []byte {
	req := make([]byte, 0, 6+len(addr))
	req = append(req, 0x05, 0x01, 0x00, atyp)
	req = append(req, addr...)
	return binary.BigEndian.AppendUint16(req, port)
}

func buildSOCKS5DomainReq(domain string, port uint16) []byte {
	body := append([]byte{byte(len(domain))}, domain...)
	return buildSOCKS5ConnectReq(0x03, body, port)
}

func buildSOCKS5IPReq(ipStr string, port uint16) []byte {
	addr := netip.MustParseAddr(ipStr)
	if addr.Is4() {
		b := addr.As4()
		return buildSOCKS5ConnectReq(0x01, b[:], port)
	}
	b := addr.As16()
	return buildSOCKS5ConnectReq(0x04, b[:], port)
}

// runReverseSOCKS5Handshake 向 memTunnelTransport 推送一条模拟远端入站连接并执行 SOCKS5 握手，返回应答码。
func runReverseSOCKS5Handshake(t *testing.T, tr *memTunnelTransport, req []byte) byte {
	t.Helper()
	tr.mu.Lock()
	ln := tr.remoteLn
	tr.mu.Unlock()
	if ln == nil {
		t.Fatal("远端监听器未就绪")
	}
	clientEnd, serverEnd := net.Pipe()
	if !ln.push(serverEnd) {
		_ = clientEnd.Close()
		_ = serverEnd.Close()
		t.Fatal("向远端监听器推送连接失败")
	}
	defer func() { _ = clientEnd.Close() }()
	_ = clientEnd.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := clientEnd.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("写 SOCKS5 方法协商失败: %v", err)
	}
	var mRep [2]byte
	if _, err := io.ReadFull(clientEnd, mRep[:]); err != nil || mRep != [2]byte{0x05, 0x00} {
		t.Fatalf("读 SOCKS5 方法协商应答失败: (%x, %v)", mRep, err)
	}
	if _, err := clientEnd.Write(req); err != nil {
		t.Fatalf("写 SOCKS5 CONNECT 请求失败: %v", err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(clientEnd, rep[:]); err != nil {
		t.Fatalf("读 SOCKS5 CONNECT 应答失败: %v", err)
	}
	if rep[0] != 0x05 {
		t.Fatalf("非法 SOCKS5 版本应答: %x", rep[0])
	}
	return rep[1]
}

// TestForwarder_ReverseSOCKS5_SSRFLiteralRejections 验证 -R 反向动态 SOCKS5 默认拒绝全部回环、未指定、
// IPv4-mapped 回环、链路本地（IPv4/IPv6）与 localhost 字面目标，绝不触发本机解析或拨号。
func TestForwarder_ReverseSOCKS5_SSRFLiteralRejections(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	tr := newMemTunnelTransport()
	diag := sim.NewSimDiagnosticSink()
	var dialCalls, resolveCalls atomic.Int32

	fwd := forward.NewForwarder(forward.Config{
		DiagnosticSink: diag,
		LocalResolver: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			resolveCalls.Add(1)
			return nil, errors.New("字面禁止目标不得触发 DNS")
		},
		LocalDialer: func(_ context.Context, _, _ string) (net.Conn, error) {
			dialCalls.Add(1)
			return nil, errors.New("禁止目标不得触发本机拨号")
		},
	})
	spec, err := ports.NewForwardSpec(ports.ForwardRemote, "127.0.0.1:0", "")
	if err != nil || !spec.IsReverseDynamic() {
		t.Fatalf("NewForwardSpec(-R reverse dynamic): (%+v, %v)", spec, err)
	}
	h, err := fwd.StartForward(ctx, tr, spec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(-R reverse dynamic): %v", err)
	}
	defer func() { _ = h.Close() }()

	deniedIPs := []string{
		"127.0.0.1", "127.255.255.254", "::1",
		"0.0.0.0", "0.0.0.1", "0.255.255.254", "::",
		"::ffff:127.0.0.1", "::ffff:127.12.34.56", "::ffff:0.0.0.0", "::ffff:0.0.0.1",
		"169.254.169.254", "169.254.0.1", "::ffff:169.254.169.254",
		"fe80::1", "febf::1",
		"224.0.0.1", "239.255.255.250", "::ffff:224.0.0.1",
		"ff02::1", "ff0e::1",
		"255.255.255.255", "::ffff:255.255.255.255",
	}
	for _, ip := range deniedIPs {
		if rep := runReverseSOCKS5Handshake(t, tr, buildSOCKS5IPReq(ip, 80)); rep != 0x02 {
			t.Fatalf("字面 IP %q 应返回 0x02(NotAllowed)，实际 %#x", ip, rep)
		}
	}
	deniedDomains := []string{"localhost", "LOCALHOST", "api.localhost", "fd00::1%eth0", "2001:db8::1%lo0"}
	for _, host := range deniedDomains {
		if rep := runReverseSOCKS5Handshake(t, tr, buildSOCKS5DomainReq(host, 80)); rep != 0x02 {
			t.Fatalf("字面主机/带区段 IPv6 %q 应返回 0x02(NotAllowed)，实际 %#x", host, rep)
		}
	}
	if dialCalls.Load() != 0 || resolveCalls.Load() != 0 {
		t.Fatalf("禁止字面目标绝不可触发拨号或 DNS: dial=%d resolve=%d", dialCalls.Load(), resolveCalls.Load())
	}
	if diag.Count() < len(deniedIPs)+len(deniedDomains) {
		t.Fatalf("期望记录全部 SSRF 拒绝诊断，实际仅 %d 条", diag.Count())
	}
}

// TestForwarder_ReverseSOCKS5_DNSRebindingRejection 验证域名解析到回环/未指定/链路本地（含公网+回环混合记录）时
// 必须整体拒绝且零本机拨号，彻底防御 DNS 重绑定攻击。
func TestForwarder_ReverseSOCKS5_DNSRebindingRejection(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	tr := newMemTunnelTransport()
	diag := sim.NewSimDiagnosticSink()
	var dialCalls atomic.Int32

	dnsMap := map[string][]netip.Addr{
		"rebind-v4.example":       {netip.MustParseAddr("127.0.0.1")},
		"rebind-v6.example":       {netip.MustParseAddr("::1")},
		"rebind-v4map.example":    {netip.MustParseAddr("::ffff:127.0.0.1")},
		"rebind-unspec.example":   {netip.MustParseAddr("0.0.0.0")},
		"rebind-thisnet.example":  {netip.MustParseAddr("0.0.0.1")},
		"rebind-thisnet6.example": {netip.MustParseAddr("::ffff:0.0.0.1")},
		"rebind-imds.example":     {netip.MustParseAddr("169.254.169.254")},
		"rebind-ll6.example":      {netip.MustParseAddr("fe80::1")},
		"rebind-zone.example":     {netip.MustParseAddr("fd00::1%eth0")},
		"rebind-mcast4.example":   {netip.MustParseAddr("224.0.0.1")},
		"rebind-mcast6.example":   {netip.MustParseAddr("ff02::1")},
		"rebind-bcast.example":    {netip.MustParseAddr("255.255.255.255")},
		"rebind-mixed4.example":   {netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("127.0.0.1")},
		"rebind-mixed6.example":   {netip.MustParseAddr("2001:db8::5"), netip.MustParseAddr("169.254.169.254")},
	}
	fwd := forward.NewForwarder(forward.Config{
		DiagnosticSink: diag,
		LocalResolver: func(_ context.Context, _, host string) ([]netip.Addr, error) {
			return dnsMap[host], nil
		},
		LocalDialer: func(_ context.Context, _, _ string) (net.Conn, error) {
			dialCalls.Add(1)
			return nil, errors.New("DNS 重绑定目标不得拨号")
		},
	})
	spec, _ := ports.NewForwardSpec(ports.ForwardRemote, ":19200", "")
	h, err := fwd.StartForward(ctx, tr, spec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward: %v", err)
	}
	defer func() { _ = h.Close() }()

	for host := range dnsMap {
		if rep := runReverseSOCKS5Handshake(t, tr, buildSOCKS5DomainReq(host, 443)); rep != 0x02 {
			t.Fatalf("DNS 重绑定域名 %q 应返回 0x02，实际 %#x", host, rep)
		}
	}
	if dialCalls.Load() != 0 {
		t.Fatalf("DNS 重绑定拦截后绝不可触发任何本机拨号，实际 %d 次", dialCalls.Load())
	}
}

// TestForwarder_ReverseSOCKS5_AddressFamilyEnforcement 验证单转发 ForwardBindOptions.AddressFamily（-4/-6）
// 与 Config.AddressFamily 兜底对字面 IP、IPv4-mapped IPv6 及 DNS 解析结果的严格过滤，且仅直连已校验 IP。
func TestForwarder_ReverseSOCKS5_AddressFamilyEnforcement(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	type dialRec struct {
		network string
		addr    string
	}
	var mu sync.Mutex
	var dialed []dialRec
	recordDial := func(_ context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, dialRec{network: network, addr: addr})
		mu.Unlock()
		return newEchoPipeConn(network+":"+addr, "OK|"), nil
	}
	resolver := func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "dual.example":
			return []netip.Addr{netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("2001:db8::5")}, nil
		case "v6only.example":
			return []netip.Addr{netip.MustParseAddr("2001:db8::6")}, nil
		case "v4only.example":
			return []netip.Addr{netip.MustParseAddr("203.0.113.6")}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	}

	// 1. AddressFamilyInet (-4)：仅允许纯 IPv4，拒绝 IPv6 与 ::ffff: IPv4-mapped 字面量及仅 IPv6 域名。
	tr4 := newMemTunnelTransport()
	fwd := forward.NewForwarder(forward.Config{LocalDialer: recordDial, LocalResolver: resolver})
	spec, _ := ports.NewForwardSpec(ports.ForwardRemote, ":19201", "")
	opts4, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{AddressFamily: option.AddressFamilyInet})
	h4, err := fwd.StartForward(ctx, tr4, spec, opts4)
	if err != nil {
		t.Fatalf("StartForward(-4): %v", err)
	}
	if rep := runReverseSOCKS5Handshake(t, tr4, buildSOCKS5IPReq("2001:db8::5", 80)); rep != 0x08 {
		t.Fatalf("-4 拒绝 IPv6 字面量期望 0x08，实际 %#x", rep)
	}
	if rep := runReverseSOCKS5Handshake(t, tr4, buildSOCKS5IPReq("::ffff:203.0.113.5", 80)); rep != 0x08 {
		t.Fatalf("-4 拒绝 IPv4-mapped IPv6 字面量期望 0x08，实际 %#x", rep)
	}
	if rep := runReverseSOCKS5Handshake(t, tr4, buildSOCKS5DomainReq("v6only.example", 80)); rep != 0x08 {
		t.Fatalf("-4 拒绝纯 IPv6 域名期望 0x08，实际 %#x", rep)
	}
	if rep := runReverseSOCKS5Handshake(t, tr4, buildSOCKS5DomainReq("dual.example", 80)); rep != 0x00 {
		t.Fatalf("-4 拨号双栈域名期望 0x00，实际 %#x", rep)
	}
	_ = h4.Close()

	// 2. AddressFamilyInet6 (-6) 通过 Config 默认继承：仅允许纯 IPv6，拒绝 IPv4、::ffff: 与纯 IPv4 域名。
	tr6 := newMemTunnelTransport()
	fwd6 := forward.NewForwarder(forward.Config{
		AddressFamily: option.AddressFamilyInet6,
		LocalDialer:   recordDial,
		LocalResolver: resolver,
	})
	h6, err := fwd6.StartForward(ctx, tr6, spec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(-6): %v", err)
	}
	if rep := runReverseSOCKS5Handshake(t, tr6, buildSOCKS5IPReq("203.0.113.5", 443)); rep != 0x08 {
		t.Fatalf("-6 拒绝 IPv4 字面量期望 0x08，实际 %#x", rep)
	}
	if rep := runReverseSOCKS5Handshake(t, tr6, buildSOCKS5IPReq("::ffff:203.0.113.5", 443)); rep != 0x08 {
		t.Fatalf("-6 拒绝 IPv4-mapped IPv6 字面量期望 0x08，实际 %#x", rep)
	}
	if rep := runReverseSOCKS5Handshake(t, tr6, buildSOCKS5DomainReq("v4only.example", 443)); rep != 0x08 {
		t.Fatalf("-6 拒绝纯 IPv4 域名期望 0x08，实际 %#x", rep)
	}
	if rep := runReverseSOCKS5Handshake(t, tr6, buildSOCKS5DomainReq("dual.example", 443)); rep != 0x00 {
		t.Fatalf("-6 拨号双栈域名期望 0x00，实际 %#x", rep)
	}
	_ = h6.Close()

	mu.Lock()
	got := append([]dialRec(nil), dialed...)
	mu.Unlock()
	if len(got) != 2 || got[0] != (dialRec{"tcp4", "203.0.113.5:80"}) || got[1] != (dialRec{"tcp6", "[2001:db8::5]:443"}) {
		t.Fatalf("必须严格使用已校验解析 IP 与对应 tcp4/tcp6 拨号，实际 %+v", got)
	}
}

// TestForwarder_ReverseSOCKS5_ConcurrencyLimitAndEndToEndRelay 验证单转发并发上限拦截/释放恢复、
// 脱敏诊断记录以及完整 SOCKS5 CONNECT 双向数据中继。
func TestForwarder_ReverseSOCKS5_ConcurrencyLimitAndEndToEndRelay(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	tr := newMemTunnelTransport()
	diag := sim.NewSimDiagnosticSink()

	fwd := forward.NewForwarder(forward.Config{
		ReverseSOCKS5MaxConns: 2,
		DiagnosticSink:        diag,
		LocalResolver: func(_ context.Context, _, host string) ([]netip.Addr, error) {
			if host == "app.corp.example" {
				return []netip.Addr{netip.MustParseAddr("203.0.113.42")}, nil
			}
			return nil, errors.New("unexpected host")
		},
		LocalDialer: func(_ context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp4" || addr != "203.0.113.42:8080" {
				return nil, errors.New("unexpected dial target: " + network + " " + addr)
			}
			return newEchoPipeConn(network+":"+addr, "REV-SOCKS5|"), nil
		},
	})
	spec, _ := ports.NewForwardSpec(ports.ForwardRemote, "127.0.0.1:0", "")
	h, err := fwd.StartForward(ctx, tr, spec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(-R reverse dynamic): %v", err)
	}
	defer func() { _ = h.Close() }()

	tr.mu.Lock()
	ln := tr.remoteLn
	tr.mu.Unlock()

	// 占满 2 个并发槽位，并验证第 1 条连接全双工中继正常。
	c1 := openReverseSOCKS5Session(t, ln, "app.corp.example", 8080)
	c2 := openReverseSOCKS5Session(t, ln, "app.corp.example", 8080)
	defer func() { _ = c2.Close() }()

	if err := verifyPipeEcho(c1, "reverse-socks5-payload", "REV-SOCKS5|reverse-socks5-payload"); err != nil {
		_ = c1.Close()
		t.Fatalf("反向动态 SOCKS5 双向中继失败: %v", err)
	}
	assertExcessConnClosedImmediately(t, ln)

	// 关闭 c1 释放槽位；异步对端协程感知 EOF 并归还并发槽位后，第 4 条连接须成功完成握手与中继。
	_ = c1.Close()
	c4 := openWithSlotWait(t, ln)
	if err := verifyPipeEcho(c4, "after-slot-release", "REV-SOCKS5|after-slot-release"); err != nil {
		_ = c4.Close()
		t.Fatalf("槽位释放后后续连接中继失败: %v", err)
	}
	_ = c4.Close()
	assertReverseSOCKS5LimitDiag(t, diag.Records())
}

func openReverseSOCKS5Session(t *testing.T, ln *pushListener, domain string, port uint16) net.Conn {
	t.Helper()
	cli, srv := net.Pipe()
	if !ln.push(srv) {
		t.Fatal("push failed")
	}
	_ = cli.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = cli.Write([]byte{0x05, 0x01, 0x00})
	var mRep [2]byte
	if _, err := io.ReadFull(cli, mRep[:]); err != nil || mRep != [2]byte{0x05, 0x00} {
		t.Fatalf("method handshake failed: %x %v", mRep, err)
	}
	_, _ = cli.Write(buildSOCKS5DomainReq(domain, port))
	var rep [10]byte
	if _, err := io.ReadFull(cli, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("CONNECT handshake failed: %x %v", rep, err)
	}
	return cli
}

func assertExcessConnClosedImmediately(t *testing.T, ln *pushListener) {
	t.Helper()
	c3Cli, c3Srv := net.Pipe()
	if !ln.push(c3Srv) {
		t.Fatal("push c3 failed")
	}
	defer func() { _ = c3Cli.Close() }()
	_ = c3Cli.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if _, err := c3Cli.Read(buf); err == nil {
		t.Fatal("超过并发上限的连接必须被拒绝关闭")
	}
}

func assertReverseSOCKS5LimitDiag(t *testing.T, recs []ports.DiagnosticRecord) {
	t.Helper()
	for _, r := range recs {
		if r.Level() == 2 && r.Scope() == "forward.reverse_socks5" && strings.Contains(r.Message(), "concurrency limit") {
			return
		}
	}
	t.Fatal("期望 DiagnosticSink 收到反向 SOCKS5 并发上限拒绝告警")
}

func openWithSlotWait(t *testing.T, ln *pushListener) net.Conn {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cli, srv := net.Pipe()
		if !ln.push(srv) {
			_ = cli.Close()
			_ = srv.Close()
			t.Fatal("push failed")
		}
		_ = cli.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := cli.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			_ = cli.Close()
			runtime.Gosched()
			continue
		}
		var mRep [2]byte
		if _, err := io.ReadFull(cli, mRep[:]); err != nil {
			_ = cli.Close()
			runtime.Gosched()
			continue
		}
		if mRep != [2]byte{0x05, 0x00} {
			_ = cli.Close()
			t.Fatalf("method handshake failed: %x", mRep)
		}
		if _, err := cli.Write(buildSOCKS5DomainReq("app.corp.example", 8080)); err != nil {
			_ = cli.Close()
			t.Fatalf("write CONNECT failed: %v", err)
		}
		var rep [10]byte
		if _, err := io.ReadFull(cli, rep[:]); err != nil || rep[1] != 0x00 {
			_ = cli.Close()
			t.Fatalf("CONNECT handshake failed: %x %v", rep, err)
		}
		return cli
	}
	t.Fatal("等待并发槽位释放后建立新连接超时")
	return nil
}

func verifyPipeEcho(conn net.Conn, msg, want string) error {
	return conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			_, wErr := conn.Write([]byte(msg))
			return wErr
		}); err != nil {
			return err
		}
		got, err := readUntilContains(conn, []byte(want), 4096)
		if err != nil {
			return err
		}
		if !bytes.Contains(got, []byte(want)) {
			return errors.New("回显数据不匹配")
		}
		return nil
	})
}

// TestForwarder_DynamicUnixSOCKS5_EndToEnd 验证 -D /unix.sock 本地 Unix Socket SOCKS5：
// 覆盖 osfs.WithSocketSlot 绑定、StreamLocalBindUnlink/Mask、零 DNS 泄露 SOCKS5 CONNECT 往返与关闭/取消清理。
func TestForwarder_DynamicUnixSOCKS5_EndToEnd(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	tr := newMemTunnelTransport()
	diag := sim.NewSimDiagnosticSink()
	sockDir := shortTempSocketDir(t)
	sockPath := filepath.Join(sockDir, "dyn-socks5.sock")

	spec, err := ports.NewTypedForwardSpec(ports.ForwardDynamic, ports.ForwardEndpointUnix, sockPath, ports.ForwardEndpointInvalid, "")
	if err != nil {
		t.Fatalf("NewTypedForwardSpec(-D unix): %v", err)
	}

	// 1. 制造陈旧 Unix 套接字：默认 StreamLocalBindUnlink=false 须拒绝返回 ErrAlreadyExists。
	var lc net.ListenConfig
	staleLn, err := lc.Listen(ctx, "unix", sockPath)
	if err != nil {
		t.Fatalf("创建过期套接字失败: %v", err)
	}
	if uln, ok := staleLn.(*net.UnixListener); ok {
		uln.SetUnlinkOnClose(false)
	}
	_ = staleLn.Close()

	fwd := forward.NewForwarder(forward.Config{DiagnosticSink: diag})
	if _, err := fwd.StartForward(ctx, tr, spec, ports.DefaultForwardBindOptions()); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("未开启 StreamLocalBindUnlink 时 -D Unix 须返回 ErrAlreadyExists，实际 %v", err)
	}

	// 2. 开启 StreamLocalBindUnlink=true + 默认 0177(0600) 接管并完成零 DNS 泄露 SOCKS5 CONNECT 往返。
	optsUnlink, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		StreamLocalBindUnlink: algebraic.Some(true),
	})
	if err != nil {
		t.Fatalf("NewForwardBindOptions: %v", err)
	}
	h, err := fwd.StartForward(ctx, tr, spec, optsUnlink)
	if err != nil {
		t.Fatalf("StartForward(-D unix): %v", err)
	}
	if runtime.GOOS != "windows" {
		assertSocketPerm(t, sockPath, 0o600)
	}
	if err := roundTripUnixSOCKS5(ctx, h.BoundAddr(), "unix-zero-dns.invalid", 8443, "unix-socks-ok"); err != nil {
		_ = h.Close()
		t.Fatalf("-D Unix SOCKS5 往返失败: %v", err)
	}
	if err := h.Close(); err != nil {
		t.Fatalf("Handle.Close: %v", err)
	}
	if _, statErr := os.Lstat(sockPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("关闭后 -D Unix 套接字文件须自动清理，Lstat err=%v", statErr)
	}

	// 3. 验证 StreamLocalBindMask=0117（Unix 0660 / Windows ErrUnsupported）与取消启动清理。
	verifyDynamicUnixMask0117(t, ctx, fwd, tr, spec, sockPath)
	verifyDynamicUnixCancelCleanup(t, ctx, fwd, tr, spec, sockPath)
}

func verifyDynamicUnixMask0117(t *testing.T, ctx context.Context, fwd *forward.Forwarder, tr ports.TunnelTransport, spec ports.ForwardSpec, sockPath string) {
	t.Helper()
	mask0117, _ := option.NewStreamLocalBindMask(0o117)
	opts0117, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		StreamLocalBindMask: algebraic.Some(mask0117),
	})
	hMask, err := fwd.StartForward(ctx, tr, spec, opts0117)
	if runtime.GOOS == "windows" {
		if !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("Windows -D Unix 非属主掩码 0117 须返回 ErrUnsupported，实际 %v", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("Unix -D mask=0117 绑定失败: %v", err)
	}
	assertSocketPerm(t, sockPath, 0o660)
	if err := roundTripUnixSOCKS5(ctx, hMask.BoundAddr(), "unix-mask-0117.invalid", 443, "mask-ok"); err != nil {
		_ = hMask.Close()
		t.Fatalf("-D Unix 0660 SOCKS5 往返失败: %v", err)
	}
	_ = hMask.Close()
	if _, statErr := os.Lstat(sockPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("关闭后 0660 -D Unix 套接字文件须自动清理，Lstat err=%v", statErr)
	}
}

func verifyDynamicUnixCancelCleanup(t *testing.T, ctx context.Context, fwd *forward.Forwarder, tr ports.TunnelTransport, spec ports.ForwardSpec, sockPath string) {
	t.Helper()
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := fwd.StartForward(cancelCtx, tr, spec, ports.DefaultForwardBindOptions()); !errors.Is(err, context.Canceled) {
		t.Fatalf("已取消 ctx 启动 -D Unix 期望 context.Canceled，实际 %v", err)
	}
	if _, statErr := os.Lstat(sockPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("取消启动后不得遗留套接字文件，Lstat err=%v", statErr)
	}
}

func roundTripUnixSOCKS5(ctx context.Context, nativePath, domain string, port uint16, msg string) error {
	cp, err := osfs.ValidateControlSocketPath(nativePath)
	if err != nil {
		return err
	}
	c, _, err := osfs.DialUnixVerified(ctx, cp)
	if err != nil {
		return ports.ErrClosed
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	var mRep [2]byte
	if _, err := io.ReadFull(c, mRep[:]); err != nil || mRep != [2]byte{0x05, 0x00} {
		return errors.New("Unix SOCKS5 方法协商失败")
	}
	if _, err := c.Write(buildSOCKS5DomainReq(domain, port)); err != nil {
		return err
	}
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[0] != 0x05 || rep[1] != 0x00 {
		return errors.New("Unix SOCKS5 CONNECT 被拒绝")
	}
	if _, err := c.Write([]byte(msg)); err != nil {
		return err
	}
	_ = c.CloseWrite()
	got, err := io.ReadAll(c)
	if err != nil {
		return err
	}
	if !bytes.Contains(got, []byte("TCP:"+domain+":")) || !bytes.Contains(got, []byte(msg)) {
		return errors.New("Unix SOCKS5 域名未原样透传或数据不匹配")
	}
	return nil
}

type blockingDiagSink struct {
	mu      sync.Mutex
	emitted int
}

func (s *blockingDiagSink) Emit(ctx context.Context, _ ports.DiagnosticRecord) {
	s.mu.Lock()
	s.emitted++
	s.mu.Unlock()
	<-ctx.Done()
}

// TestForwarder_DiagnosticSinkTraceAndNonBlockingStop 验证 TraceID 在转发启停与反向 SOCKS5 诊断中透传，
// 且即使下游 DiagnosticSink 阻塞在 ctx.Done() 上，Handle.Close 仍可在有界时间内收敛不死锁。
func TestForwarder_DiagnosticSinkTraceAndNonBlockingStop(t *testing.T) {
	defer goleak.VerifyNone(t)
	tid, err := trace.ParseTraceID("trace-fwd-diag-99")
	if err != nil {
		t.Fatalf("ParseTraceID: %v", err)
	}
	var zeroOp trace.OpID
	ctx, err := trace.WithTrace(context.Background(), tid, zeroOp)
	if err != nil {
		t.Fatalf("WithTrace: %v", err)
	}

	diag := sim.NewSimDiagnosticSink()
	tr := newMemTunnelTransport()
	fwd := forward.NewForwarder(forward.Config{DiagnosticSink: diag})
	spec, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:0", "10.0.0.2:80")
	h, err := fwd.StartForward(ctx, tr, spec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward: %v", err)
	}
	if err := h.Close(); err != nil {
		t.Fatalf("Handle.Close: %v", err)
	}
	recs := diag.Records()
	if len(recs) < 2 {
		t.Fatalf("期望至少收到启停 2 条诊断记录，实际 %d 条", len(recs))
	}
	for _, r := range recs {
		if gotTID, ok := r.TraceID().Get(); !ok || !gotTID.Equal(tid) {
			t.Fatalf("诊断记录缺少或错配 TraceID: got=%v want=%s", r.TraceID(), tid)
		}
	}

	// 验证阻塞型 DiagnosticSink 在停止阶段不会导致 Handle.Close 死锁（启动使用已取消的短 ctx 仅验证停止路径）。
	slowSink := &blockingDiagSink{}
	fwdSlow := forward.NewForwarder(forward.Config{DiagnosticSink: slowSink})
	startCtx, cancelStart := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancelStart()
	hSlow, err := fwdSlow.StartForward(startCtx, newMemTunnelTransport(), spec, ports.DefaultForwardBindOptions())
	if err != nil {
		t.Fatalf("StartForward(slowSink): %v", err)
	}
	start := time.Now()
	if err := hSlow.Close(); err != nil {
		t.Fatalf("Handle.Close(slowSink): %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("阻塞型 DiagnosticSink 下 Handle.Close 耗时过长: %v", elapsed)
	}
}
