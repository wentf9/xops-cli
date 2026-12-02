package dns_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	sysdns "github.com/wentf9/xops-cli/internal/host/sys/dns"
)

type stubSystemBackend struct {
	ips      map[string][]netip.Addr
	cnames   map[string]string
	hitCount atomic.Int64
}

func (s *stubSystemBackend) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	s.hitCount.Add(1)
	if addrs, ok := s.ips[strings.ToLower(strings.TrimSuffix(host, "."))]; ok {
		return addrs, nil
	}
	return nil, &net.DNSError{Name: host, IsNotFound: true}
}

func (s *stubSystemBackend) LookupCNAME(_ context.Context, host string) (string, error) {
	s.hitCount.Add(1)
	k := strings.ToLower(strings.TrimSuffix(host, "."))
	if c, ok := s.cnames[k]; ok {
		return c + ".", nil
	}
	if _, ok := s.ips[k]; ok {
		return k + ".", nil
	}
	return "", &net.DNSError{Name: host, IsNotFound: true}
}

type mockDNSZone struct {
	a       map[string][][4]byte
	aaaa    map[string][][16]byte
	cname   map[string]string
	sshfp   map[string][]byte
	ad      bool
	udpTC   bool
	hitCnt  atomic.Int64
	tcpHits atomic.Int64
}

func (z *mockDNSZone) respond(req []byte, isUDP bool) []byte {
	z.hitCnt.Add(1)
	if !isUDP {
		z.tcpHits.Add(1)
	}
	id := binary.BigEndian.Uint16(req[0:2])
	qname, qtype, endOff := parseTestQuestion(req)
	flags := uint16(0x8180) // QR=1, RD=1, RA=1
	if z.ad {
		flags |= 0x0020
	}
	if isUDP && z.udpTC {
		return buildTestRawResponse(id, flags|0x0200, req[12:endOff], nil)
	}
	answers, found := z.buildAnswers(qname, qtype)
	if !found {
		return buildTestRawResponse(id, flags|3, req[12:endOff], nil) // NXDOMAIN
	}
	return buildTestRawResponse(id, flags, req[12:endOff], answers)
}

func (z *mockDNSZone) buildAnswers(qname string, qtype uint16) ([][]byte, bool) {
	var out [][]byte
	exists := len(z.a[qname]) > 0 || len(z.aaaa[qname]) > 0 || z.cname[qname] != "" || len(z.sshfp[qname]) > 0
	if !exists {
		return nil, false
	}
	if qtype == 5 {
		if tgt := z.cname[qname]; tgt != "" {
			out = append(out, buildTestRR(qname, 5, encodeTestName(tgt)))
		}
		return out, true
	}
	if qtype == 1 {
		for _, ip := range z.a[qname] {
			out = append(out, buildTestRR(qname, 1, ip[:]))
		}
	}
	if qtype == 28 {
		for _, ip := range z.aaaa[qname] {
			out = append(out, buildTestRR(qname, 28, ip[:]))
		}
	}
	if qtype == 44 && len(z.sshfp[qname]) > 0 {
		out = append(out, buildTestRR(qname, 44, z.sshfp[qname]))
	}
	return out, true
}

func parseTestQuestion(req []byte) (string, uint16, int) {
	off := 12
	var labels []string
	for off < len(req) && req[off] != 0 {
		n := int(req[off])
		off++
		labels = append(labels, strings.ToLower(string(req[off:off+n])))
		off += n
	}
	off++
	qtype := binary.BigEndian.Uint16(req[off : off+2])
	return strings.Join(labels, "."), qtype, off + 4
}

func encodeTestName(name string) []byte {
	var b []byte
	for lbl := range strings.SplitSeq(strings.TrimSuffix(name, "."), ".") {
		b = append(b, byte(len(lbl)))
		b = append(b, lbl...)
	}
	return append(b, 0)
}

func buildTestRR(name string, rtype uint16, rdata []byte) []byte {
	b := encodeTestName(name)
	b = binary.BigEndian.AppendUint16(b, rtype)
	b = binary.BigEndian.AppendUint16(b, 1) // IN
	b = binary.BigEndian.AppendUint32(b, 60)
	b = binary.BigEndian.AppendUint16(b, uint16(len(rdata)))
	return append(b, rdata...)
}

func buildTestRawResponse(id, flags uint16, question []byte, answers [][]byte) []byte {
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], flags)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(answers)))
	out := append(hdr[:], question...)
	for _, a := range answers {
		out = append(out, a...)
	}
	return out
}

func startUDPTCPDNSServer(t *testing.T, zone *mockDNSZone) (string, func()) {
	t.Helper()
	var ln net.Listener
	var pc net.PacketConn
	var err error
	for range 16 {
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen tcp: %v", err)
		}
		pc, err = net.ListenPacket("udp4", ln.Addr().String())
		if err == nil {
			break
		}
		_ = ln.Close()
	}
	if pc == nil {
		t.Fatalf("ListenPacket udp: %v", err)
	}
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		_ = pc.Close()
		_ = ln.Close()
		t.Fatalf("NewNursery: %v", err)
	}
	_ = n.Go(func(context.Context) error { serveUDPZone(pc, zone); return nil })
	_ = n.Go(func(context.Context) error { serveTCPZone(ln, zone); return nil })
	return ln.Addr().String(), func() {
		_ = pc.Close()
		_ = ln.Close()
		_ = n.Close()
	}
}

func serveUDPZone(pc net.PacketConn, zone *mockDNSZone) {
	buf := make([]byte, 4096)
	for {
		n, peer, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = pc.WriteTo(zone.respond(buf[:n], true), peer)
	}
}

func serveTCPZone(ln net.Listener, zone *mockDNSZone) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		handleSingleStreamDNSConn(c, zone)
	}
}

func handleSingleStreamDNSConn(c net.Conn, zone *mockDNSZone) {
	defer func() { _ = c.Close() }()
	var lenBuf [2]byte
	if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
		return
	}
	req := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	resp := zone.respond(req, false)
	frame := make([]byte, 2+len(resp))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(resp)))
	copy(frame[2:], resp)
	_, _ = c.Write(frame)
}

func makeLoopbackCertPool(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

func TestResolver_UDPTCFallback_RoutesFailClosed_SearchDomains_TCK(t *testing.T) {
	defer goleak.VerifyNone(t)
	sshfpDigest := make([]byte, 32)
	for i := range sshfpDigest {
		sshfpDigest[i] = byte(i + 1)
	}
	sshfpRData := append([]byte{4, 2}, sshfpDigest...)

	zoneCorp := &mockDNSZone{
		a:     map[string][][4]byte{"app.corp.internal": {{10, 10, 0, 1}}},
		aaaa:  map[string][][16]byte{"app.corp.internal": {{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}}},
		cname: map[string]string{"alias.corp.internal": "app.corp.internal"},
		sshfp: map[string][]byte{"app.corp.internal": sshfpRData},
		ad:    true,
		udpTC: true, // 强制 UDP 返回 TC=1 验证自动 TCP 回退
	}
	corpAddr, stopCorp := startUDPTCPDNSServer(t, zoneCorp)
	defer stopCorp()

	zonePublic := &mockDNSZone{
		a: map[string][][4]byte{
			"public.example.com":    {{203, 0, 113, 10}},
			"missing.corp.internal": {{198, 51, 100, 99}}, // 诱饵：若 routes 发生泄漏会命中此记录！
		},
	}
	pubAddr, stopPub := startUDPTCPDNSServer(t, zonePublic)
	defer stopPub()

	srvCorp, _ := domdns.ParseServerSpec(corpAddr)
	srvPub, _ := domdns.ParseServerSpec(pubAddr)
	routeCorp, _ := domdns.NewRouteRule(domdns.RouteRuleSpec{Domains: []string{"corp.internal"}, Servers: []domdns.ServerSpec{srvCorp}})
	sysStub := &stubSystemBackend{ips: map[string][]netip.Addr{"sys.only.example": {netip.MustParseAddr("192.0.2.55")}}}

	cfg, err := domdns.NewConfig(domdns.ConfigSpec{
		Servers:          []domdns.ServerSpec{srvPub},
		Routes:           []domdns.RouteRule{routeCorp},
		SearchDomains:    []string{"corp.internal"},
		FallbackToSystem: true,
		TrustAD:          true,
	})
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	res, err := sysdns.NewResolver(sysdns.Spec{Config: cfg, HasExplicitConfig: true, SystemBackend: sysStub})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	defer func() { _ = res.Close() }()

	ctx := context.Background()
	// 1. 权威 routes 命中 + UDP TC=1 自动回退 TCP + 单标签 search_domains。
	gotSingle, err := res.LookupIP(ctx, "app", option.AddressFamilyInet)
	if err != nil || gotSingle.Addrs()[0].String() != "10.10.0.1" || gotSingle.Meta().MatchedRoute() != "corp.internal" || zoneCorp.tcpHits.Load() == 0 {
		t.Fatalf("单标签 search_domains + UDP TC->TCP 失败: res=%+v err=%v tcpHits=%d", gotSingle, err, zoneCorp.tcpHits.Load())
	}
	// 2. 分流 routes 严格失败关闭防 Split-Horizon 泄漏：missing.corp.internal 在 corp 返回 NXDOMAIN，绝不回落至 pub 或 system！
	pubBefore := zonePublic.hitCnt.Load()
	sysBefore := sysStub.hitCount.Load()
	if _, err := res.LookupIP(ctx, "missing.corp.internal", option.AddressFamilyAny); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("分流路由 NXDOMAIN 应失败关闭返回 ErrNotFound，实际=%v", err)
	}
	if zonePublic.hitCnt.Load() != pubBefore || sysStub.hitCount.Load() != sysBefore {
		t.Fatalf("分流路由发生公网/系统 DNS 泄漏: pubDelta=%d sysDelta=%d", zonePublic.hitCnt.Load()-pubBefore, sysStub.hitCount.Load()-sysBefore)
	}
	// 3. 全局自定义 DNS -> 系统 DNS 优先级。
	gotSys, err := res.LookupIP(ctx, "sys.only.example", option.AddressFamilyInet)
	if err != nil || gotSys.Meta().Source() != domdns.DNSSourceSystem || gotSys.Addrs()[0].String() != "192.0.2.55" {
		t.Fatalf("系统 DNS 回退失败: res=%+v err=%v", gotSys, err)
	}
}

func TestResolver_TCKSuite(t *testing.T) {
	defer goleak.VerifyNone(t)
	sshfpDigest := make([]byte, 32)
	for i := range sshfpDigest {
		sshfpDigest[i] = byte(i + 1)
	}
	sshfpRData := append([]byte{4, 2}, sshfpDigest...)
	tck.RunDNSResolverSuite(t, tck.DNSResolverFixture{
		NewResolver: func(subT *testing.T) ports.DNSResolverPort {
			zone := &mockDNSZone{
				a:     map[string][][4]byte{"app.corp.internal": {{10, 10, 0, 1}}},
				aaaa:  map[string][][16]byte{"app.corp.internal": {{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}}},
				cname: map[string]string{"alias.corp.internal": "app.corp.internal"},
				sshfp: map[string][]byte{"app.corp.internal": sshfpRData},
				ad:    true,
			}
			addr, stop := startUDPTCPDNSServer(subT, zone)
			srv, _ := domdns.ParseServerSpec(addr)
			cfg, _ := domdns.NewConfig(domdns.ConfigSpec{Servers: []domdns.ServerSpec{srv}, FallbackToSystem: false, TrustAD: true})
			r, err := sysdns.NewResolver(sysdns.Spec{Config: cfg, HasExplicitConfig: true})
			if err != nil {
				stop()
				subT.Fatalf("NewResolver: %v", err)
			}
			subT.Cleanup(func() {
				_ = r.Close()
				stop()
			})
			return r
		},
		KnownHost:     "app.corp.internal",
		ExpectIPv4:    true,
		ExpectIPv6:    true,
		CNAMEAlias:    "alias.corp.internal",
		ExpectedCNAME: "app.corp.internal",
		UnknownHost:   "missing.corp.internal",
		SSHFPHost:     "app.corp.internal",
	})
}

func TestResolver_DoTAndDoH_AndSecurityGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	zone := &mockDNSZone{
		a:  map[string][][4]byte{"dot.example": {{10, 77, 0, 1}}, "doh.example": {{10, 88, 0, 2}}},
		ad: true,
	}
	cert, pool := makeLoopbackCertPool(t, "dns.local.test")

	// 1. DoT (tls://) 环回测试 + #sni 校验。
	dotLn, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	dotN, err := conc.NewNursery(context.Background())
	if err != nil {
		_ = dotLn.Close()
		t.Fatalf("NewNursery(DoT): %v", err)
	}
	defer func() {
		_ = dotLn.Close()
		_ = dotN.Close()
	}()
	_ = dotN.Go(func(context.Context) error { serveTCPZone(dotLn, zone); return nil })
	ctx := context.Background()
	dotSpec, err := domdns.ParseServerSpec("tls://" + dotLn.Addr().String() + "#dns.local.test")
	if err != nil {
		t.Fatalf("ParseServerSpec(DoT): %v", err)
	}
	cfgDoT, _ := domdns.NewConfig(domdns.ConfigSpec{Servers: []domdns.ServerSpec{dotSpec}, FallbackToSystem: false, TrustAD: true})
	resDoT, err := sysdns.NewResolver(sysdns.Spec{Config: cfgDoT, HasExplicitConfig: true, BaseTLSConfig: &tls.Config{RootCAs: pool}})
	if err != nil {
		t.Fatalf("NewResolver(DoT): %v", err)
	}
	defer func() { _ = resDoT.Close() }()
	gotDoT, err := resDoT.LookupIP(ctx, "dot.example", option.AddressFamilyInet)
	if err != nil || gotDoT.Addrs()[0].String() != "10.77.0.1" {
		t.Fatalf("DoT LookupIP 失败: res=%+v err=%v", gotDoT, err)
	}

	// 2. DoH (https://) 环回测试 + 重定向拒绝 + 超大响应体拒绝 + MCP OperatorFS==nil 隔离。
	dohSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/dns-query", http.StatusFound)
		case "/oversize":
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(make([]byte, 70000))
		default:
			raw, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(zone.respond(raw, false))
		}
	}))
	defer dohSrv.Close()

	dohPool := x509.NewCertPool()
	dohPool.AddCert(dohSrv.Certificate())
	assertDoHCase(t, ctx, dohSrv.URL+"/dns-query", dohPool, "doh.example", "10.88.0.2", nil)
	assertDoHCase(t, ctx, dohSrv.URL+"/redirect", dohPool, "doh.example", "", ports.ErrCorruptData)
	assertDoHCase(t, ctx, dohSrv.URL+"/oversize", dohPool, "doh.example", "", ports.ErrLimitExceeded)
}

func assertDoHCase(t *testing.T, ctx context.Context, rawURL string, pool *x509.CertPool, host, wantIP string, wantErr error) {
	t.Helper()
	spec, err := domdns.ParseServerSpec(rawURL)
	if err != nil {
		t.Fatalf("ParseServerSpec(%q): %v", rawURL, err)
	}
	cfg, _ := domdns.NewConfig(domdns.ConfigSpec{Servers: []domdns.ServerSpec{spec}, FallbackToSystem: false})
	res, err := sysdns.NewResolver(sysdns.Spec{Config: cfg, HasExplicitConfig: true, BaseTLSConfig: &tls.Config{RootCAs: pool}})
	if err != nil {
		t.Fatalf("NewResolver(DoH %q): %v", rawURL, err)
	}
	defer func() { _ = res.Close() }()
	got, err := res.LookupIP(ctx, host, option.AddressFamilyInet)
	if wantErr != nil {
		if !errors.Is(err, wantErr) {
			t.Fatalf("DoH %q 期望错误 %v，实际=%v", rawURL, wantErr, err)
		}
		return
	}
	if err != nil || got.Addrs()[0].String() != wantIP {
		t.Fatalf("DoH %q 期望 IP %q，实际=%+v err=%v", rawURL, wantIP, got, err)
	}
	// MCP 隔离验证：OperatorFS == nil 时系统 SSHFP 不隐式构造 OperatorReadFS。
	ch, _ := netaddr.ParseCanonicalHost(host)
	fpRes, fpErr := res.LookupSSHFP(ctx, ch)
	if fpErr != nil || len(fpRes.Records()) != 0 {
		t.Fatalf("DoH 无记录 SSHFP 期望空切片，实际=%+v err=%v", fpRes, fpErr)
	}
}

func startBlackholeUDPServer(t *testing.T) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket blackhole: %v", err)
	}
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		_ = pc.Close()
		t.Fatalf("NewNursery(blackhole): %v", err)
	}
	_ = n.Go(func(context.Context) error {
		buf := make([]byte, 2048)
		for {
			if _, _, rErr := pc.ReadFrom(buf); rErr != nil {
				return nil
			}
		}
	})
	return pc.LocalAddr().String(), func() {
		_ = pc.Close()
		_ = n.Close()
	}
}

func startRawUDPServer(t *testing.T, handler func(req []byte) []byte) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket raw: %v", err)
	}
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		_ = pc.Close()
		t.Fatalf("NewNursery(raw): %v", err)
	}
	_ = n.Go(func(context.Context) error {
		buf := make([]byte, 4096)
		for {
			sz, peer, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return nil
			}
			if resp := handler(buf[:sz]); len(resp) > 0 {
				_, _ = pc.WriteTo(resp, peer)
			}
		}
	})
	return pc.LocalAddr().String(), func() {
		_ = pc.Close()
		_ = n.Close()
	}
}

type spyOperatorReadFS struct {
	content []byte
	calls   atomic.Int64
}

func (s *spyOperatorReadFS) WithOperatorRead(_ context.Context, _ pathalg.LocalSourcePath, _ pathalg.SymlinkPolicy, fn func(r ports.BoundedReadHandle, size int64) error) error {
	s.calls.Add(1)
	return fn(bytes.NewReader(s.content), int64(len(s.content)))
}

func makeTestSSHFPRData() []byte {
	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = byte(i + 7)
	}
	return append([]byte{4, 2}, digest...)
}

func TestResolver_PerAttemptTimeoutFailoverAndCallerDeadline(t *testing.T) {
	defer goleak.VerifyNone(t)
	bhAddr, stopBH := startBlackholeUDPServer(t)
	defer stopBH()

	zoneSec := &mockDNSZone{
		a:     map[string][][4]byte{"ok.example": {{10, 20, 0, 1}}},
		cname: map[string]string{"alias.example": "ok.example"},
		sshfp: map[string][]byte{"ok.example": makeTestSSHFPRData()},
		ad:    true,
	}
	secAddr, stopSec := startUDPTCPDNSServer(t, zoneSec)
	defer stopSec()

	srvBH, _ := domdns.ParseServerSpec(bhAddr)
	srvSec, _ := domdns.ParseServerSpec(secAddr)
	shortTO := algebraic.Some(algebraic.FromStdDuration(120 * time.Millisecond))

	// 1. 主服务器黑洞超时 -> 自动故障切换至备服务器（LookupIP / LookupCNAME / LookupSSHFP 全通）。
	cfgFailover, err := domdns.NewConfig(domdns.ConfigSpec{
		Servers: []domdns.ServerSpec{srvBH, srvSec}, Timeout: shortTO, FallbackToSystem: false, TrustAD: true,
	})
	if err != nil {
		t.Fatalf("NewConfig(failover): %v", err)
	}
	resFailover, err := sysdns.NewResolver(sysdns.Spec{Config: cfgFailover, HasExplicitConfig: true})
	if err != nil {
		t.Fatalf("NewResolver(failover): %v", err)
	}
	defer func() { _ = resFailover.Close() }()

	ctx := context.Background()
	ipRes, err := resFailover.LookupIP(ctx, "ok.example", option.AddressFamilyInet)
	if err != nil || ipRes.Addrs()[0].String() != "10.20.0.1" {
		t.Fatalf("超时切换备服 LookupIP 失败: res=%+v err=%v", ipRes, err)
	}
	cnRes, err := resFailover.LookupCNAME(ctx, "alias.example")
	if err != nil || cnRes.Target() != "ok.example" {
		t.Fatalf("超时切换备服 LookupCNAME 失败: res=%+v err=%v", cnRes, err)
	}
	okHost, _ := netaddr.ParseCanonicalHost("ok.example")
	fpRes, err := resFailover.LookupSSHFP(ctx, okHost)
	if err != nil || len(fpRes.Records()) != 1 || !fpRes.Records()[0].Authenticated() {
		t.Fatalf("超时切换备服 LookupSSHFP 失败: res=%+v err=%v", fpRes, err)
	}

	// 2. 仅黑洞主服且关闭系统回退 -> 返回包装 ports.ErrDialFailed 且绝非 context.DeadlineExceeded。
	cfgSingle, _ := domdns.NewConfig(domdns.ConfigSpec{
		Servers: []domdns.ServerSpec{srvBH}, Timeout: shortTO, FallbackToSystem: false,
	})
	resSingle, _ := sysdns.NewResolver(sysdns.Spec{Config: cfgSingle, HasExplicitConfig: true})
	defer func() { _ = resSingle.Close() }()
	_, singleErr := resSingle.LookupIP(ctx, "ok.example", option.AddressFamilyInet)
	if !errors.Is(singleErr, ports.ErrDialFailed) || errors.Is(singleErr, context.DeadlineExceeded) {
		t.Fatalf("单次尝试超时应返回非 DeadlineExceeded 的 ErrDialFailed，实际=%v", singleErr)
	}

	// 3. 仅黑洞主服 + fallback_to_system=true -> 自动回退至系统 DNS 成功。
	sysStub := &stubSystemBackend{ips: map[string][]netip.Addr{"sys.example": {netip.MustParseAddr("192.0.2.88")}}}
	cfgSys, _ := domdns.NewConfig(domdns.ConfigSpec{
		Servers: []domdns.ServerSpec{srvBH}, Timeout: shortTO, FallbackToSystem: true,
	})
	resSys, _ := sysdns.NewResolver(sysdns.Spec{Config: cfgSys, HasExplicitConfig: true, SystemBackend: sysStub})
	defer func() { _ = resSys.Close() }()
	sysIP, err := resSys.LookupIP(ctx, "sys.example", option.AddressFamilyInet)
	if err != nil || sysIP.Meta().Source() != domdns.DNSSourceSystem || sysIP.Addrs()[0].String() != "192.0.2.88" {
		t.Fatalf("黑洞主服回退系统 DNS 失败: res=%+v err=%v", sysIP, err)
	}

	// 4. 调用方外层 ctx 截止时间早于单次尝试超时 -> 立即返回 context.DeadlineExceeded，不触碰备服或系统 DNS。
	secBefore := zoneSec.hitCnt.Load()
	sysBefore := sysStub.hitCount.Load()
	longTO := algebraic.Some(algebraic.FromStdDuration(2 * time.Second))
	cfgOuter, _ := domdns.NewConfig(domdns.ConfigSpec{
		Servers: []domdns.ServerSpec{srvBH, srvSec}, Timeout: longTO, FallbackToSystem: true,
	})
	resOuter, _ := sysdns.NewResolver(sysdns.Spec{Config: cfgOuter, HasExplicitConfig: true, SystemBackend: sysStub})
	defer func() { _ = resOuter.Close() }()
	callerCtx, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
	defer cancel()
	_, outerErr := resOuter.LookupIP(callerCtx, "ok.example", option.AddressFamilyInet)
	if !errors.Is(outerErr, context.DeadlineExceeded) {
		t.Fatalf("调用方 ctx 过期应返回 DeadlineExceeded，实际=%v", outerErr)
	}
	if zoneSec.hitCnt.Load() != secBefore || sysStub.hitCount.Load() != sysBefore {
		t.Fatalf("调用方 ctx 过期后不应继续探测备服或系统 DNS: secDelta=%d sysDelta=%d",
			zoneSec.hitCnt.Load()-secBefore, sysStub.hitCount.Load()-sysBefore)
	}
}

func TestResolver_SSHFP_NXDOMAIN_FailoverAndFallback(t *testing.T) {
	defer goleak.VerifyNone(t)
	zoneEmpty := &mockDNSZone{
		a: map[string][][4]byte{"nodata.example": {{10, 30, 0, 1}}}, // 存在 A 无 SSHFP -> NOERROR NODATA
	}
	zoneHasFP := &mockDNSZone{
		sshfp: map[string][]byte{
			"sec.example":    makeTestSSHFPRData(),
			"nodata.example": makeTestSSHFPRData(),
		},
		ad: true,
	}
	addr1, stop1 := startUDPTCPDNSServer(t, zoneEmpty)
	defer stop1()
	addr2, stop2 := startUDPTCPDNSServer(t, zoneHasFP)
	defer stop2()

	srv1, _ := domdns.ParseServerSpec(addr1)
	srv2, _ := domdns.ParseServerSpec(addr2)
	cfg, _ := domdns.NewConfig(domdns.ConfigSpec{
		Servers: []domdns.ServerSpec{srv1, srv2}, FallbackToSystem: false, TrustAD: true,
	})
	res, err := sysdns.NewResolver(sysdns.Spec{Config: cfg, HasExplicitConfig: true})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	defer func() { _ = res.Close() }()
	ctx := context.Background()

	// 1. 主服 NXDOMAIN -> 自动故障切换至备服并命中 SSHFP。
	secHost, _ := netaddr.ParseCanonicalHost("sec.example")
	gotSec, err := res.LookupSSHFP(ctx, secHost)
	if err != nil || len(gotSec.Records()) != 1 || !gotSec.Records()[0].Authenticated() {
		t.Fatalf("主服 NXDOMAIN 应切换至备服获取 SSHFP: res=%+v err=%v", gotSec, err)
	}

	// 2. 主服 NOERROR 空应答（NODATA）-> 权威空成功，绝不继续查询备服。
	secHitsBefore := zoneHasFP.hitCnt.Load()
	ndHost, _ := netaddr.ParseCanonicalHost("nodata.example")
	gotND, err := res.LookupSSHFP(ctx, ndHost)
	if err != nil || len(gotND.Records()) != 0 || zoneHasFP.hitCnt.Load() != secHitsBefore {
		t.Fatalf("主服 NODATA 应返回空记录且不查备服: res=%+v err=%v secDelta=%d", gotND, err, zoneHasFP.hitCnt.Load()-secHitsBefore)
	}

	// 3. 全部自定义服 NXDOMAIN 且 FallbackToSystem=false -> 返回 ErrNotFound。
	missHost, _ := netaddr.ParseCanonicalHost("unknown.example")
	if _, err := res.LookupSSHFP(ctx, missHost); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("全量 NXDOMAIN 且禁用回退应返回 ErrNotFound，实际=%v", err)
	}

	// 4. 自定义服 NXDOMAIN 且 FallbackToSystem=true -> Unix 下触发系统 DNS（读取 resolv.conf）。
	if runtime.GOOS != "windows" {
		spyFS := &spyOperatorReadFS{content: []byte("# empty resolv.conf\n")}
		cfgFB, _ := domdns.NewConfig(domdns.ConfigSpec{Servers: []domdns.ServerSpec{srv1}, FallbackToSystem: true})
		resFB, _ := sysdns.NewResolver(sysdns.Spec{Config: cfgFB, HasExplicitConfig: true, OperatorFS: spyFS})
		defer func() { _ = resFB.Close() }()
		fbRes, fbErr := resFB.LookupSSHFP(ctx, missHost)
		if fbErr != nil || fbRes.Meta().Source() != domdns.DNSSourceSystem || spyFS.calls.Load() != 1 {
			t.Fatalf("SSHFP NXDOMAIN 应触发 fallback_to_system: res=%+v err=%v opFSCalls=%d", fbRes, fbErr, spyFS.calls.Load())
		}
	}
}

func TestResolver_QueryPlan_RoutesSearchDomainsAndRootAnchored(t *testing.T) {
	defer goleak.VerifyNone(t)
	zoneCorp := &mockDNSZone{a: map[string][][4]byte{"app.corp.internal": {{10, 1, 0, 1}}}}
	zoneDev := &mockDNSZone{a: map[string][][4]byte{"db.dev.internal": {{10, 2, 0, 2}}}}
	zoneApex := &mockDNSZone{a: map[string][][4]byte{"internal": {{10, 3, 0, 3}}}}
	zonePub := &mockDNSZone{a: map[string][][4]byte{
		"app":                    {{203, 0, 113, 1}},
		"internal":               {{203, 0, 113, 2}},
		"internal.corp.internal": {{203, 0, 113, 3}},
	}}
	corpAddr, stopCorp := startUDPTCPDNSServer(t, zoneCorp)
	defer stopCorp()
	devAddr, stopDev := startUDPTCPDNSServer(t, zoneDev)
	defer stopDev()
	apexAddr, stopApex := startUDPTCPDNSServer(t, zoneApex)
	defer stopApex()
	pubAddr, stopPub := startUDPTCPDNSServer(t, zonePub)
	defer stopPub()

	srvCorp, _ := domdns.ParseServerSpec(corpAddr)
	srvDev, _ := domdns.ParseServerSpec(devAddr)
	srvApex, _ := domdns.ParseServerSpec(apexAddr)
	srvPub, _ := domdns.ParseServerSpec(pubAddr)
	rCorp, _ := domdns.NewRouteRule(domdns.RouteRuleSpec{Domains: []string{"corp.internal"}, Servers: []domdns.ServerSpec{srvCorp}})
	rDev, _ := domdns.NewRouteRule(domdns.RouteRuleSpec{Domains: []string{"dev.internal"}, Servers: []domdns.ServerSpec{srvDev}})
	rApex, _ := domdns.NewRouteRule(domdns.RouteRuleSpec{Domains: []string{"internal"}, Servers: []domdns.ServerSpec{srvApex}})
	sysStub := &stubSystemBackend{ips: map[string][]netip.Addr{"app": {netip.MustParseAddr("192.0.2.99")}}}

	cfg, err := domdns.NewConfig(domdns.ConfigSpec{
		Servers:          []domdns.ServerSpec{srvPub},
		Routes:           []domdns.RouteRule{rCorp, rDev, rApex},
		SearchDomains:    []string{"corp.internal", "dev.internal"},
		FallbackToSystem: true,
	})
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	res, err := sysdns.NewResolver(sysdns.Spec{Config: cfg, HasExplicitConfig: true, SystemBackend: sysStub})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	defer func() { _ = res.Close() }()
	ctx := context.Background()

	assertQueryPlanInvalidHosts(t, ctx, res)
	assertQueryPlanSearchAndRoutes(t, ctx, res, zoneCorp, zonePub, sysStub)
	assertSearchRouteErrorFailClosed(t, ctx, srvPub, sysStub)
}

func assertQueryPlanInvalidHosts(t *testing.T, ctx context.Context, res *sysdns.Resolver) {
	t.Helper()
	// 1. 多尾点与裸根点严格拒绝（LookupIP 与 LookupCNAME）。
	for _, bad := range []string{"app..", "a.b..", "..", "."} {
		if _, err := res.LookupIP(ctx, bad, option.AddressFamilyInet); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("LookupIP(%q) 期望 ErrInvalidArgument，实际=%v", bad, err)
		}
		if _, err := res.LookupCNAME(ctx, bad); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("LookupCNAME(%q) 期望 ErrInvalidArgument，实际=%v", bad, err)
		}
	}
}

func assertQueryPlanSearchAndRoutes(t *testing.T, ctx context.Context, res *sysdns.Resolver, zoneCorp, zonePub *mockDNSZone, sysStub *stubSystemBackend) {
	t.Helper()
	// 2. 非根锚定单标签 "app" 优先展开 search_domains（app.corp.internal），零泄漏至公网/系统 DNS！
	gotApp, err := res.LookupIP(ctx, "app", option.AddressFamilyInet)
	if err != nil || gotApp.Addrs()[0].String() != "10.1.0.1" || gotApp.Meta().CanonicalName() != "app.corp.internal" {
		t.Fatalf("单标签 search_domains 优先顺序失败: res=%+v err=%v", gotApp, err)
	}
	if zonePub.hitCnt.Load() != 0 || sysStub.hitCount.Load() != 0 {
		t.Fatalf("内部搜索域命中后绝不可泄漏至公网/系统 DNS: pub=%d sys=%d", zonePub.hitCnt.Load(), sysStub.hitCount.Load())
	}

	// 3. 多搜索域依次推进：db.corp.internal NXDOMAIN -> db.dev.internal 命中，零泄漏公网/系统 DNS。
	gotDB, err := res.LookupIP(ctx, "db", option.AddressFamilyInet)
	if err != nil || gotDB.Addrs()[0].String() != "10.2.0.2" || gotDB.Meta().MatchedRoute() != "dev.internal" {
		t.Fatalf("多搜索域推进失败: res=%+v err=%v", gotDB, err)
	}
	if zonePub.hitCnt.Load() != 0 || sysStub.hitCount.Load() != 0 {
		t.Fatalf("多搜索域命中后绝不可泄漏公网/系统 DNS: pub=%d sys=%d", zonePub.hitCnt.Load(), sysStub.hitCount.Load())
	}

	// 4. 原始主机名直接命中权威路由 "internal" -> 锁定权威路由，不展开 internal.corp.internal 且不触碰公网/系统。
	corpBefore := zoneCorp.hitCnt.Load()
	gotApex, err := res.LookupIP(ctx, "internal", option.AddressFamilyInet)
	if err != nil || gotApex.Addrs()[0].String() != "10.3.0.3" || gotApex.Meta().MatchedRoute() != "internal" {
		t.Fatalf("原始主机直接命中权威路由失败: res=%+v err=%v", gotApex, err)
	}
	if zoneCorp.hitCnt.Load() != corpBefore || zonePub.hitCnt.Load() != 0 || sysStub.hitCount.Load() != 0 {
		t.Fatalf("原始权威路由不得拼接 search_domains 或泄漏公网/系统: corpDelta=%d pub=%d sys=%d",
			zoneCorp.hitCnt.Load()-corpBefore, zonePub.hitCnt.Load(), sysStub.hitCount.Load())
	}

	// 5. 根锚定 FQDN "app." -> 严禁拼接 search_domains，跳过 zoneCorp 直接命中公网/全局服务器。
	corpBefore = zoneCorp.hitCnt.Load()
	gotRoot, err := res.LookupIP(ctx, "app.", option.AddressFamilyInet)
	if err != nil || gotRoot.Addrs()[0].String() != "203.0.113.1" || zoneCorp.hitCnt.Load() != corpBefore {
		t.Fatalf("根锚定 FQDN 'app.' 不得应用 search_domains: res=%+v err=%v corpDelta=%d",
			gotRoot, err, zoneCorp.hitCnt.Load()-corpBefore)
	}
}

func assertSearchRouteErrorFailClosed(t *testing.T, ctx context.Context, srvPub domdns.ServerSpec, sysStub *stubSystemBackend) {
	t.Helper()
	sfAddr, stopSF := startRawUDPServer(t, func(req []byte) []byte {
		id := binary.BigEndian.Uint16(req[0:2])
		_, _, endOff := parseTestQuestion(req)
		return buildTestRawResponse(id, 0x8182, req[12:endOff], nil) // SERVFAIL
	})
	defer stopSF()
	srvSF, _ := domdns.ParseServerSpec(sfAddr)
	rSF, _ := domdns.NewRouteRule(domdns.RouteRuleSpec{Domains: []string{"corp.internal"}, Servers: []domdns.ServerSpec{srvSF}})
	cfgSF, _ := domdns.NewConfig(domdns.ConfigSpec{
		Servers: []domdns.ServerSpec{srvPub}, Routes: []domdns.RouteRule{rSF},
		SearchDomains: []string{"corp.internal"}, FallbackToSystem: true,
	})
	resSF, _ := sysdns.NewResolver(sysdns.Spec{Config: cfgSF, HasExplicitConfig: true, SystemBackend: sysStub})
	defer func() { _ = resSF.Close() }()
	sysBefore := sysStub.hitCount.Load()
	if _, err := resSF.LookupIP(ctx, "app", option.AddressFamilyInet); !errors.Is(err, ports.ErrDialFailed) {
		t.Fatalf("权威分流路由 SERVFAIL 应失败关闭返回 ErrDialFailed，实际=%v", err)
	}
	if sysStub.hitCount.Load() != sysBefore {
		t.Fatalf("权威分流路由故障后不得泄漏裸主机名至系统 DNS: sysDelta=%d", sysStub.hitCount.Load()-sysBefore)
	}
}

func TestResolver_WireHardening_BoundsCompressionCNAMEFormErrAndOPT(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertWireMalformedPacketCases(t, ctx)
	assertWireCNAMETerminalAndCycle(t, ctx)
	assertWireFormErrNotImpQDCountZeroDowngrade(t, ctx)
	assertWireOPTExtendedRcodeBADVERS(t, ctx)
}

func runSingleRawPacketLookupIP(t *testing.T, ctx context.Context, host string, buildResp func(req []byte) []byte) (ports.DNSIPResult, error) {
	t.Helper()
	addr, stop := startRawUDPServer(t, buildResp)
	defer stop()
	srv, _ := domdns.ParseServerSpec(addr)
	cfg, _ := domdns.NewConfig(domdns.ConfigSpec{Servers: []domdns.ServerSpec{srv}, FallbackToSystem: false})
	res, err := sysdns.NewResolver(sysdns.Spec{Config: cfg, HasExplicitConfig: true})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	defer func() { _ = res.Close() }()
	return res.LookupIP(ctx, host, option.AddressFamilyInet)
}

func assertWireMalformedPacketCases(t *testing.T, ctx context.Context) {
	t.Helper()
	// 1. ANCOUNT=65535 超额宣称（32 字节报文）：由 (len-off)/11 拦截，零大内存分配。
	if _, err := runSingleRawPacketLookupIP(t, ctx, "bad.example", func(req []byte) []byte {
		id := binary.BigEndian.Uint16(req[0:2])
		_, _, endOff := parseTestQuestion(req)
		resp := buildTestRawResponse(id, 0x8180, req[12:endOff], nil)
		binary.BigEndian.PutUint16(resp[6:8], 65535)
		return resp
	}); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("ANCOUNT=65535 期望 ErrCorruptData，实际=%v", err)
	}

	// 2. 解码域名超过 RFC 1035 253 字节（63.63.63.62 = 254 字节）-> ErrCorruptData。
	longTarget := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 62)
	if _, err := runSingleRawPacketLookupIP(t, ctx, "long.example", func(req []byte) []byte {
		id := binary.BigEndian.Uint16(req[0:2])
		qname, _, endOff := parseTestQuestion(req)
		rr := buildTestRR(qname, 5, encodeTestName(longTarget))
		return buildTestRawResponse(id, 0x8180, req[12:endOff], [][]byte{rr})
	}); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("超 253 字节域名期望 ErrCorruptData，实际=%v", err)
	}

	// 3. 压缩指针越界：指向 12 字节 Header（0xc0 0x04）、前向指针、同标签回环指针均拒绝。
	ptrCases := []struct {
		name      string
		buildBody func(req []byte, qEnd int) []byte
	}{
		{"header-ptr", func(req []byte, qEnd int) []byte {
			id := binary.BigEndian.Uint16(req[0:2])
			rr := append([]byte{0xc0, 0x04}, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
			return buildTestRawResponse(id, 0x8180, req[12:qEnd], [][]byte{rr})
		}},
		{"forward-ptr", func(req []byte, qEnd int) []byte {
			id := binary.BigEndian.Uint16(req[0:2])
			// RR 位于偏移 qEnd，指向 qEnd+6 形成前向指针。
			fwd := uint16(0xc000 | (qEnd + 6))
			rr := binary.BigEndian.AppendUint16(nil, fwd)
			rr = append(rr, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
			return buildTestRawResponse(id, 0x8180, req[12:qEnd], [][]byte{rr})
		}},
		{"self-cycle-ptr", func(req []byte, qEnd int) []byte {
			id := binary.BigEndian.Uint16(req[0:2])
			// 偏移 qEnd 处为 1 "a" + 指针回指 qEnd。
			self := uint16(0xc000 | qEnd)
			rr := []byte{1, 'a', byte(self >> 8), byte(self)}
			rr = append(rr, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
			return buildTestRawResponse(id, 0x8180, req[12:qEnd], [][]byte{rr})
		}},
	}
	for _, tc := range ptrCases {
		if _, err := runSingleRawPacketLookupIP(t, ctx, "ptr.example", func(req []byte) []byte {
			_, _, endOff := parseTestQuestion(req)
			return tc.buildBody(req, endOff)
		}); !errors.Is(err, ports.ErrCorruptData) {
			t.Fatalf("压缩指针用例 %s 期望 ErrCorruptData，实际=%v", tc.name, err)
		}
	}
}

func assertWireCNAMETerminalAndCycle(t *testing.T, ctx context.Context) {
	t.Helper()
	// 1. 同包多跳未解析 CNAME（a -> b -> c）：后续查询必须直接追查链尾 c.example 而非中间节点 b.example。
	var mu sync.Mutex
	var queried []string
	res, err := runSingleRawPacketLookupIP(t, ctx, "a.example", func(req []byte) []byte {
		id := binary.BigEndian.Uint16(req[0:2])
		qname, _, endOff := parseTestQuestion(req)
		mu.Lock()
		queried = append(queried, qname)
		mu.Unlock()
		if qname == "a.example" {
			rr1 := buildTestRR("a.example", 5, encodeTestName("b.example"))
			rr2 := buildTestRR("b.example", 5, encodeTestName("c.example"))
			return buildTestRawResponse(id, 0x8180, req[12:endOff], [][]byte{rr1, rr2})
		}
		if qname == "c.example" {
			rr := buildTestRR("c.example", 1, []byte{10, 99, 0, 1})
			return buildTestRawResponse(id, 0x8180, req[12:endOff], [][]byte{rr})
		}
		return buildTestRawResponse(id, 0x8183, req[12:endOff], nil)
	})
	if err != nil || res.Addrs()[0].String() != "10.99.0.1" {
		t.Fatalf("链尾 CNAME 追查失败: res=%+v err=%v queried=%v", res, err, queried)
	}
	if len(queried) != 2 || queried[0] != "a.example" || queried[1] != "c.example" {
		t.Fatalf("期望查询序列 [a.example c.example]，实际=%v", queried)
	}

	// 2. 包内 CNAME 环路（loop -> mid -> loop）：单次往返立即返回 ErrCorruptData，零多余请求。
	var hits atomic.Int64
	if _, err := runSingleRawPacketLookupIP(t, ctx, "loop.example", func(req []byte) []byte {
		hits.Add(1)
		id := binary.BigEndian.Uint16(req[0:2])
		_, _, endOff := parseTestQuestion(req)
		rr1 := buildTestRR("loop.example", 5, encodeTestName("mid.example"))
		rr2 := buildTestRR("mid.example", 5, encodeTestName("loop.example"))
		return buildTestRawResponse(id, 0x8180, req[12:endOff], [][]byte{rr1, rr2})
	}); !errors.Is(err, ports.ErrCorruptData) || hits.Load() != 1 {
		t.Fatalf("包内 CNAME 环路期望单次返回 ErrCorruptData，实际 err=%v hits=%d", err, hits.Load())
	}
}

func assertWireFormErrNotImpQDCountZeroDowngrade(t *testing.T, ctx context.Context) {
	t.Helper()
	// 1. EDNS0 收到 QDCOUNT=0 + ANCOUNT=0 的 FORMERR / NOTIMP 最小 12 字节应答 -> 自动降级无 EDNS0 重试成功。
	for _, rcode := range []uint16{1, 4} {
		var hits atomic.Int64
		got, err := runSingleRawPacketLookupIP(t, ctx, "legacy.example", func(req []byte) []byte {
			hits.Add(1)
			id := binary.BigEndian.Uint16(req[0:2])
			arCount := binary.BigEndian.Uint16(req[10:12])
			if arCount > 0 {
				var hdr [12]byte
				binary.BigEndian.PutUint16(hdr[0:2], id)
				binary.BigEndian.PutUint16(hdr[2:4], 0x8180|rcode)
				return hdr[:]
			}
			qname, _, endOff := parseTestQuestion(req)
			rr := buildTestRR(qname, 1, []byte{10, 55, 0, byte(rcode)})
			return buildTestRawResponse(id, 0x8180, req[12:endOff], [][]byte{rr})
		})
		if err != nil || hits.Load() != 2 || got.Addrs()[0].String() != "10.55.0."+string(rune('0'+rcode)) {
			t.Fatalf("QDCOUNT=0 rcode=%d 降级重试失败: res=%+v err=%v hits=%d", rcode, got, err, hits.Load())
		}
	}

	// 2. QDCOUNT=0 但 RCODE=NOERROR 或 ANCOUNT>0 仍须严格拒绝 ErrCorruptData。
	if _, err := runSingleRawPacketLookupIP(t, ctx, "badqd.example", func(req []byte) []byte {
		var hdr [12]byte
		binary.BigEndian.PutUint16(hdr[0:2], binary.BigEndian.Uint16(req[0:2]))
		binary.BigEndian.PutUint16(hdr[2:4], 0x8180) // NOERROR, QDCOUNT=0
		return hdr[:]
	}); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("QDCOUNT=0 + NOERROR 期望 ErrCorruptData，实际=%v", err)
	}
	if _, err := runSingleRawPacketLookupIP(t, ctx, "badqd2.example", func(req []byte) []byte {
		var hdr [12]byte
		binary.BigEndian.PutUint16(hdr[0:2], binary.BigEndian.Uint16(req[0:2]))
		binary.BigEndian.PutUint16(hdr[2:4], 0x8181) // FORMERR, QDCOUNT=0, ANCOUNT=1
		binary.BigEndian.PutUint16(hdr[6:8], 1)
		rr := buildTestRR("badqd2.example", 1, []byte{10, 0, 0, 1})
		return append(hdr[:], rr...)
	}); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("QDCOUNT=0 + ANCOUNT=1 期望 ErrCorruptData，实际=%v", err)
	}
}

func assertWireOPTExtendedRcodeBADVERS(t *testing.T, ctx context.Context) {
	t.Helper()
	// 响应 Header RCODE=0 + 1 条 Authority 占位记录 + 1 条 Additional OPT（extRcode=1 -> BADVERS=16）。
	addr, stop := startRawUDPServer(t, func(req []byte) []byte {
		id := binary.BigEndian.Uint16(req[0:2])
		_, _, endOff := parseTestQuestion(req)
		var hdr [12]byte
		binary.BigEndian.PutUint16(hdr[0:2], id)
		binary.BigEndian.PutUint16(hdr[2:4], 0x8180) // Header RCODE = 0
		binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT = 1
		binary.BigEndian.PutUint16(hdr[8:10], 1)     // NSCOUNT = 1
		binary.BigEndian.PutUint16(hdr[10:12], 1)    // ARCOUNT = 1 (OPT)
		nsRR := buildTestRR("example", 2, encodeTestName("ns1.example"))
		optRR := []byte{
			0x00,       // NAME = root
			0x00, 0x29, // TYPE = OPT (41)
			0x04, 0xd0, // CLASS = UDP payload size 1232
			0x01, 0x00, 0x80, 0x00, // EXTENDED-RCODE=1 (BADVERS=16), VERSION=0, DO=1
			0x00, 0x00, // RDLENGTH = 0
		}
		out := append(hdr[:], req[12:endOff]...)
		out = append(out, nsRR...)
		return append(out, optRR...)
	})
	defer stop()

	srv, _ := domdns.ParseServerSpec(addr)
	cfg, _ := domdns.NewConfig(domdns.ConfigSpec{Servers: []domdns.ServerSpec{srv}, FallbackToSystem: false})
	res, err := sysdns.NewResolver(sysdns.Spec{Config: cfg, HasExplicitConfig: true})
	if err != nil {
		t.Fatalf("NewResolver(BADVERS): %v", err)
	}
	defer func() { _ = res.Close() }()

	_, ipErr := res.LookupIP(ctx, "opt.example", option.AddressFamilyInet)
	if !errors.Is(ipErr, ports.ErrDialFailed) || !strings.Contains(ipErr.Error(), "16") {
		t.Fatalf("OPT BADVERS(16) LookupIP 应返回含 rcode 16 的 ErrDialFailed，实际=%v", ipErr)
	}
	_, cnErr := res.LookupCNAME(ctx, "opt.example")
	if !errors.Is(cnErr, ports.ErrDialFailed) || !strings.Contains(cnErr.Error(), "16") {
		t.Fatalf("OPT BADVERS(16) LookupCNAME 应返回含 rcode 16 的 ErrDialFailed，实际=%v", cnErr)
	}
	optHost, _ := netaddr.ParseCanonicalHost("opt.example")
	_, fpErr := res.LookupSSHFP(ctx, optHost)
	if !errors.Is(fpErr, ports.ErrDialFailed) || !strings.Contains(fpErr.Error(), "16") {
		t.Fatalf("OPT BADVERS(16) LookupSSHFP 应返回含 rcode 16 的 ErrDialFailed，实际=%v", fpErr)
	}
}
