package dns_test

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
	sysdns "github.com/wentf9/xops-cli/internal/host/sys/dns"
)

type spySystemBackend struct {
	mu           sync.Mutex
	ipHosts      []string
	cnameHosts   []string
	ipResults    map[string][]netip.Addr
	cnameResults map[string]string
	ipErr        error
	cnameErr     error
}

func (s *spySystemBackend) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	s.mu.Lock()
	s.ipHosts = append(s.ipHosts, host)
	res, ok := s.ipResults[host]
	customErr := s.ipErr
	s.mu.Unlock()
	if ok {
		return res, nil
	}
	if customErr != nil {
		return nil, customErr
	}
	return nil, &net.DNSError{Name: host, IsNotFound: true}
}

func (s *spySystemBackend) LookupCNAME(_ context.Context, host string) (string, error) {
	s.mu.Lock()
	s.cnameHosts = append(s.cnameHosts, host)
	res, ok := s.cnameResults[host]
	customErr := s.cnameErr
	s.mu.Unlock()
	if ok {
		return res, nil
	}
	if customErr != nil {
		return "", customErr
	}
	return "", &net.DNSError{Name: host, IsNotFound: true}
}

func (s *spySystemBackend) snapshot() (ipHosts, cnameHosts []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.ipHosts...), append([]string(nil), s.cnameHosts...)
}

func startServFailUDPServer(t *testing.T) (domdns.ServerSpec, *atomic.Int64, func()) {
	t.Helper()
	var hits atomic.Int64
	addr, stop := startRawUDPServer(t, func(req []byte) []byte {
		hits.Add(1)
		id := binary.BigEndian.Uint16(req[0:2])
		_, _, endOff := parseTestQuestion(req)
		return buildTestRawResponse(id, 0x8182, req[12:endOff], nil) // SERVFAIL
	})
	srv, err := domdns.ParseServerSpec(addr)
	if err != nil {
		stop()
		t.Fatalf("ParseServerSpec(SERVFAIL): %v", err)
	}
	return srv, &hits, stop
}

// TestResolver_P1_4_SSHFP_HardErrorNeverDowngradedToEmpty 验证 P1-4 彻底根治：
//   - Unix MCP（OperatorFS == nil）与空 resolv.conf 下，自定义 DNS 硬错（SERVFAIL/超时）绝不被静默降级为空成功；
//   - 系统侧返回 NXDOMAIN 时仍保真主层硬错；
//   - 系统侧真实返回 NOERROR（含记录或权威 NODATA）时采纳系统结果；
//   - 无自定义硬错且无系统服务器（MCP/空 resolv.conf）时继续合法返回空 SSHFP 结果。
func TestResolver_P1_4_SSHFP_HardErrorNeverDowngradedToEmpty(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	host, _ := netaddr.ParseCanonicalHost("srv.example")

	srvSF, _, stopSF := startServFailUDPServer(t)
	defer stopSF()

	bhAddr, stopBH := startBlackholeUDPServer(t)
	defer stopBH()
	srvBH, _ := domdns.ParseServerSpec(bhAddr)

	assertSSHFPMCPAndEmptyResolvPreservesHardError(t, ctx, host, srvSF, srvBH)
	assertSSHFPSystemNXDOMAINVsNOERROR(t, ctx, host, srvSF)
	assertSSHFPNoHardErrorEmptyFallbackPreserved(t, ctx, host)
}

func assertSSHFPMCPAndEmptyResolvPreservesHardError(
	t *testing.T,
	ctx context.Context,
	host netaddr.CanonicalHost,
	srvSF, srvBH domdns.ServerSpec,
) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	shortTO := algebraic.Some(algebraic.FromStdDuration(100 * time.Millisecond))
	for _, tc := range []struct {
		name string
		srv  domdns.ServerSpec
		opFS ports.OperatorReadFS
	}{
		{"mcp_nil_opfs_servfail", srvSF, nil},
		{"mcp_nil_opfs_timeout", srvBH, nil},
		{"empty_resolv_servfail", srvSF, &spyOperatorReadFS{content: []byte("# empty\n")}},
	} {
		cfg, _ := domdns.NewConfig(domdns.ConfigSpec{
			Servers:          []domdns.ServerSpec{tc.srv},
			Timeout:          shortTO,
			FallbackToSystem: true,
		})
		res, err := sysdns.NewResolver(sysdns.Spec{Config: cfg, HasExplicitConfig: true, OperatorFS: tc.opFS})
		if err != nil {
			t.Fatalf("%s NewResolver: %v", tc.name, err)
		}
		_, fpErr := res.LookupSSHFP(ctx, host)
		_ = res.Close()
		if !errors.Is(fpErr, ports.ErrDialFailed) {
			t.Fatalf("%s 自定义 DNS 硬错不得静默降级为空结果，期望 ErrDialFailed，实际=%v", tc.name, fpErr)
		}
	}
}

func assertSSHFPSystemNXDOMAINVsNOERROR(t *testing.T, ctx context.Context, host netaddr.CanonicalHost, srvSF domdns.ServerSpec) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	// 系统 DNS 服务器仅能通过 /etc/resolv.conf 配置标准 53 端口，故此处验证：
	// 1) 当自定义服 1 返回 SERVFAIL、备服 2 返回 NXDOMAIN 时，runOnServers 保真 SERVFAIL；
	// 2) 当自定义服 1 返回 SERVFAIL、备服 2 返回 NOERROR（NODATA 与有记录）时，采纳 NOERROR 命中。
	zoneNX := &mockDNSZone{}
	nxAddr, stopNX := startUDPTCPDNSServer(t, zoneNX)
	defer stopNX()
	srvNX, _ := domdns.ParseServerSpec(nxAddr)

	zoneNO := &mockDNSZone{
		a:     map[string][][4]byte{"nodata.example": {{10, 0, 0, 1}}},
		sshfp: map[string][]byte{"srv.example": makeTestSSHFPRData()},
		ad:    true,
	}
	noAddr, stopNO := startUDPTCPDNSServer(t, zoneNO)
	defer stopNO()
	srvNO, _ := domdns.ParseServerSpec(noAddr)

	cfgNX, _ := domdns.NewConfig(domdns.ConfigSpec{Servers: []domdns.ServerSpec{srvSF, srvNX}, FallbackToSystem: true})
	resNX, _ := sysdns.NewResolver(sysdns.Spec{Config: cfgNX, HasExplicitConfig: true, OperatorFS: nil})
	defer func() { _ = resNX.Close() }()
	if _, err := resNX.LookupSSHFP(ctx, host); !errors.Is(err, ports.ErrDialFailed) {
		t.Fatalf("SERVFAIL + NXDOMAIN + MCP(opFS=nil) 须保真 ErrDialFailed，实际=%v", err)
	}

	cfgNO, _ := domdns.NewConfig(domdns.ConfigSpec{Servers: []domdns.ServerSpec{srvSF, srvNO}, FallbackToSystem: false, TrustAD: true})
	resNO, _ := sysdns.NewResolver(sysdns.Spec{Config: cfgNO, HasExplicitConfig: true})
	defer func() { _ = resNO.Close() }()
	gotRecs, err := resNO.LookupSSHFP(ctx, host)
	if err != nil || len(gotRecs.Records()) != 1 || !gotRecs.Records()[0].Authenticated() {
		t.Fatalf("SERVFAIL + NOERROR(SSHFP) 须采纳真实记录，实际=(%+v, %v)", gotRecs, err)
	}
	ndHost, _ := netaddr.ParseCanonicalHost("nodata.example")
	gotND, err := resNO.LookupSSHFP(ctx, ndHost)
	if err != nil || len(gotND.Records()) != 0 {
		t.Fatalf("SERVFAIL + NOERROR(NODATA) 须采纳权威空成功，实际=(%+v, %v)", gotND, err)
	}
}

func assertSSHFPNoHardErrorEmptyFallbackPreserved(t *testing.T, ctx context.Context, host netaddr.CanonicalHost) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	// 无自定义服务器且 MCP opFS==nil -> 无硬错，合法返回空结果。
	resDefault, _ := sysdns.NewResolver(sysdns.Spec{OperatorFS: nil})
	defer func() { _ = resDefault.Close() }()
	got, err := resDefault.LookupSSHFP(ctx, host)
	if err != nil || len(got.Records()) != 0 || got.Meta().Source() != domdns.DNSSourceSystem {
		t.Fatalf("无自定义硬错且 MCP opFS==nil 应合法返回空 SSHFP，实际=(%+v, %v)", got, err)
	}
}

// TestResolver_IPAndCNAME_PrimaryHardErrorPreservedOverSystemNXDOMAIN 验证横向审计检出的同源盲区：
// 自定义 DNS 在 LookupIP / LookupCNAME 发生硬错且 fallback_to_system=true 时，
// 若系统 DNS 返回 NXDOMAIN，必须保真主层硬错绝不被系统 ErrNotFound 覆盖；
// 同时校验系统 CNAME 返回畸形域名时报 ErrCorruptData，纯 4-in-6 AAAA 在 Inet6 下不返空 Hit。
func TestResolver_IPAndCNAME_PrimaryHardErrorPreservedOverSystemNXDOMAIN(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	srvSF, _, stopSF := startServFailUDPServer(t)
	defer stopSF()

	spySys := &spySystemBackend{
		ipResults:    map[string][]netip.Addr{"sys-hit.example": {netip.MustParseAddr("192.0.2.77")}},
		cnameResults: map[string]string{"sys-hit.example": "target.example.", "corrupt.example": "bad..target."},
	}
	cfg, _ := domdns.NewConfig(domdns.ConfigSpec{Servers: []domdns.ServerSpec{srvSF}, FallbackToSystem: true})
	res, err := sysdns.NewResolver(sysdns.Spec{Config: cfg, HasExplicitConfig: true, SystemBackend: spySys})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	defer func() { _ = res.Close() }()

	// 1. LookupIP（单栈/双栈）与 LookupCNAME：主层 SERVFAIL + 系统 NXDOMAIN -> 保真 ErrDialFailed。
	for _, af := range []option.AddressFamily{option.AddressFamilyInet, option.AddressFamilyInet6, option.AddressFamilyAny} {
		if _, err := res.LookupIP(ctx, "missing.example", af); !errors.Is(err, ports.ErrDialFailed) {
			t.Fatalf("LookupIP(%s) 主层硬错被系统 NXDOMAIN 覆盖: err=%v", af, err)
		}
	}
	if _, err := res.LookupCNAME(ctx, "missing.example"); !errors.Is(err, ports.ErrDialFailed) {
		t.Fatalf("LookupCNAME 主层硬错被系统 NXDOMAIN 覆盖: err=%v", err)
	}

	// 2. 主层 SERVFAIL + 系统真实命中 -> 采纳系统命中结果。
	ipHit, err := res.LookupIP(ctx, "sys-hit.example", option.AddressFamilyInet)
	if err != nil || ipHit.Meta().Source() != domdns.DNSSourceSystem || ipHit.Addrs()[0].String() != "192.0.2.77" {
		t.Fatalf("系统真实命中应覆盖主层硬错: res=%+v err=%v", ipHit, err)
	}
	cnHit, err := res.LookupCNAME(ctx, "sys-hit.example")
	if err != nil || cnHit.Target() != "target.example" {
		t.Fatalf("系统 CNAME 真实命中异常: res=%+v err=%v", cnHit, err)
	}

	// 3. 系统 LookupCNAME 返回畸形目标 -> 报 ErrCorruptData（且不混同为 ErrInvalidArgument）。
	resSysOnly, _ := sysdns.NewResolver(sysdns.Spec{SystemBackend: spySys})
	defer func() { _ = resSysOnly.Close() }()
	_, corruptErr := resSysOnly.LookupCNAME(ctx, "corrupt.example")
	if !errors.Is(corruptErr, ports.ErrCorruptData) || errors.Is(corruptErr, ports.ErrInvalidArgument) {
		t.Fatalf("系统返回畸形 CNAME 目标期望 ErrCorruptData，实际=%v", corruptErr)
	}

	assertPureIPv6FilterNoEmptyHitAndDualFamilySymmetric(t, ctx)
}

func assertPureIPv6FilterNoEmptyHitAndDualFamilySymmetric(t *testing.T, ctx context.Context) {
	t.Helper()
	// 1. AAAA 仅返回 4-in-6 地址时，Inet6 过滤为空须返回 Absence(ErrNotFound) 而非空 Hit，从而可切到备服。
	v4In6 := netip.MustParseAddr("::ffff:192.0.2.10").As16()
	pureV6 := netip.MustParseAddr("2001:db8::99").As16()
	z1 := &mockDNSZone{aaaa: map[string][][16]byte{"v6.example": {v4In6}}}
	z2 := &mockDNSZone{aaaa: map[string][][16]byte{"v6.example": {pureV6}}}
	a1, stop1 := startUDPTCPDNSServer(t, z1)
	defer stop1()
	a2, stop2 := startUDPTCPDNSServer(t, z2)
	defer stop2()
	s1, _ := domdns.ParseServerSpec(a1)
	s2, _ := domdns.ParseServerSpec(a2)

	cfg, _ := domdns.NewConfig(domdns.ConfigSpec{Servers: []domdns.ServerSpec{s1, s2}, FallbackToSystem: false})
	res, _ := sysdns.NewResolver(sysdns.Spec{Config: cfg, HasExplicitConfig: true})
	defer func() { _ = res.Close() }()
	got, err := res.LookupIP(ctx, "v6.example", option.AddressFamilyInet6)
	if err != nil || len(got.Addrs()) != 1 || got.Addrs()[0].String() != "2001:db8::99" {
		t.Fatalf("4-in-6 过滤为空后应切换备服命中纯 IPv6，实际=(%+v, %v)", got, err)
	}

	// 2. 双栈并查：无论 A=NXDOMAIN/AAAA=SERVFAIL 还是 A=SERVFAIL/AAAA=NXDOMAIN，均对称返回 ErrDialFailed。
	for _, failType := range []uint16{1, 28} {
		addr, stop := startRawUDPServer(t, func(req []byte) []byte {
			id := binary.BigEndian.Uint16(req[0:2])
			_, qtype, endOff := parseTestQuestion(req)
			rcode := uint16(3) // NXDOMAIN
			if qtype == failType {
				rcode = 2 // SERVFAIL
			}
			return buildTestRawResponse(id, 0x8180|rcode, req[12:endOff], nil)
		})
		srv, _ := domdns.ParseServerSpec(addr)
		cfgDual, _ := domdns.NewConfig(domdns.ConfigSpec{Servers: []domdns.ServerSpec{srv}, FallbackToSystem: false})
		resDual, _ := sysdns.NewResolver(sysdns.Spec{Config: cfgDual, HasExplicitConfig: true})
		_, dErr := resDual.LookupIP(ctx, "dual.example", option.AddressFamilyAny)
		_ = resDual.Close()
		stop()
		if !errors.Is(dErr, ports.ErrDialFailed) {
			t.Fatalf("双栈并查 qtype=%d SERVFAIL 须对称返回 ErrDialFailed，实际=%v", failType, dErr)
		}
	}
}

// TestResolver_P2_1_RootAnchorFidelityAndMalformedZeroLeak 验证 P2-1 彻底根治：
//   - "example." / "app." 经 SystemBackend 时完整保真尾点 '.'；
//   - 单标签 search_domains 展开后的候选在回退 SystemBackend 时附加尾点 '.' 防 OS 二次展开，超 253B 候选安全跳过；
//   - 畸形域名在 LookupIP / LookupCNAME 入口即返回 ErrInvalidArgument，0 次触及自定义 DNS 与系统 DNS。
func TestResolver_P2_1_RootAnchorFidelityAndMalformedZeroLeak(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	spySys := &spySystemBackend{
		ipResults: map[string][]netip.Addr{
			"example.":           {netip.MustParseAddr("192.0.2.10")},
			"app.":               {netip.MustParseAddr("192.0.2.11")},
			"app.corp.internal.": {netip.MustParseAddr("10.88.0.1")},
		},
		cnameResults: map[string]string{
			"example.": "canon.example.",
			"app.":     "app-canon.example.",
		},
	}

	// 1. 根锚定保真验证（直接回退 SystemBackend）。
	assertRootAnchorSystemFidelity(t, ctx, spySys)

	// 2. 单标签 + 超长 search_domains（拼接 > 253B）：超长候选须安全跳过，不得报错中断，最终由裸主机名命中。
	assertOverlongSearchDomainSkipped(t, ctx)

	assertMalformedDomainsZeroTouch(t, ctx)
}

func assertRootAnchorSystemFidelity(t *testing.T, ctx context.Context, spySys *spySystemBackend) {
	t.Helper()
	cfgRoot, _ := domdns.NewConfig(domdns.ConfigSpec{
		SearchDomains:    []string{"corp.internal"},
		FallbackToSystem: true,
	})
	resRoot, err := sysdns.NewResolver(sysdns.Spec{Config: cfgRoot, HasExplicitConfig: true, SystemBackend: spySys})
	if err != nil {
		t.Fatalf("NewResolver(root): %v", err)
	}
	defer func() { _ = resRoot.Close() }()

	gotEx, err := resRoot.LookupIP(ctx, "example.", option.AddressFamilyInet)
	if err != nil || gotEx.Addrs()[0].String() != "192.0.2.10" || gotEx.Meta().CanonicalName() != "example" {
		t.Fatalf("LookupIP(example.) 异常: res=%+v err=%v", gotEx, err)
	}
	gotAppRoot, err := resRoot.LookupIP(ctx, "app.", option.AddressFamilyInet)
	if err != nil || gotAppRoot.Addrs()[0].String() != "192.0.2.11" || gotAppRoot.Meta().CanonicalName() != "app" {
		t.Fatalf("LookupIP(app.) 异常: res=%+v err=%v", gotAppRoot, err)
	}
	gotAppSearch, err := resRoot.LookupIP(ctx, "app", option.AddressFamilyInet)
	if err != nil || gotAppSearch.Addrs()[0].String() != "10.88.0.1" {
		t.Fatalf("LookupIP(app) 搜索域回退系统异常: res=%+v err=%v", gotAppSearch, err)
	}
	if cn, err := resRoot.LookupCNAME(ctx, "example."); err != nil || cn.Target() != "canon.example" {
		t.Fatalf("LookupCNAME(example.) 异常: (%+v, %v)", cn, err)
	}
	if cn, err := resRoot.LookupCNAME(ctx, "app."); err != nil || cn.Target() != "app-canon.example" {
		t.Fatalf("LookupCNAME(app.) 异常: (%+v, %v)", cn, err)
	}

	ipHosts, cnameHosts := spySys.snapshot()
	wantIP := []string{"example.", "app.", "app.corp.internal."}
	wantCNAME := []string{"example.", "app."}
	if strings.Join(ipHosts, ",") != strings.Join(wantIP, ",") {
		t.Fatalf("SystemBackend.LookupNetIP 收到主机序列=%v，期望=%v", ipHosts, wantIP)
	}
	if strings.Join(cnameHosts, ",") != strings.Join(wantCNAME, ",") {
		t.Fatalf("SystemBackend.LookupCNAME 收到主机序列=%v，期望=%v", cnameHosts, wantCNAME)
	}
}

func assertOverlongSearchDomainSkipped(t *testing.T, ctx context.Context) {
	t.Helper()
	longSingle := strings.Repeat("a", 63)
	longDom := strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 63)
	spyLong := &spySystemBackend{
		ipResults: map[string][]netip.Addr{
			longSingle: {netip.MustParseAddr("192.0.2.63")},
		},
	}
	cfgLong, err := domdns.NewConfig(domdns.ConfigSpec{
		SearchDomains:    []string{longDom},
		FallbackToSystem: true,
	})
	if err != nil {
		t.Fatalf("NewConfig(long search_domains): %v", err)
	}
	resLong, err := sysdns.NewResolver(sysdns.Spec{Config: cfgLong, HasExplicitConfig: true, SystemBackend: spyLong})
	if err != nil {
		t.Fatalf("NewResolver(long): %v", err)
	}
	defer func() { _ = resLong.Close() }()
	gotLong, err := resLong.LookupIP(ctx, longSingle, option.AddressFamilyInet)
	if err != nil || gotLong.Addrs()[0].String() != "192.0.2.63" {
		t.Fatalf("拼接超 253B 的 search_domains 须安全跳过并回落裸主机名: res=%+v err=%v", gotLong, err)
	}
	longIPHosts, _ := spyLong.snapshot()
	if len(longIPHosts) != 1 || longIPHosts[0] != longSingle {
		t.Fatalf("超长拼接候选不得发往 SystemBackend，实际序列=%v", longIPHosts)
	}
}

func assertMalformedDomainsZeroTouch(t *testing.T, ctx context.Context) {
	t.Helper()
	srvCustom, customHits, stopCustom := startServFailUDPServer(t)
	defer stopCustom()
	spySys := &spySystemBackend{}

	cfg, _ := domdns.NewConfig(domdns.ConfigSpec{
		Servers:          []domdns.ServerSpec{srvCustom},
		FallbackToSystem: true,
	})
	res, err := sysdns.NewResolver(sysdns.Spec{Config: cfg, HasExplicitConfig: true, SystemBackend: spySys})
	if err != nil {
		t.Fatalf("NewResolver(malformed): %v", err)
	}
	defer func() { _ = res.Close() }()

	badHosts := []string{
		"", ".", "..", "app..", ".example", "app..example",
		"-bad.example", "bad-.example", "0x7f000001", "0x7f.0.0.0x1",
		"bad host", "app\u200b.example", "app\u202e.example", "app\xff.example",
		strings.Repeat("a", 64) + ".example",
		strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 62),
	}
	for _, h := range badHosts {
		if _, err := res.LookupIP(ctx, h, option.AddressFamilyAny); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("LookupIP(%q) 期望 ErrInvalidArgument，实际=%v", h, err)
		}
		if _, err := res.LookupCNAME(ctx, h); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("LookupCNAME(%q) 期望 ErrInvalidArgument，实际=%v", h, err)
		}
	}
	// 带非法区段的 IPv6 字面量同样 0 触及自定义与系统 DNS。
	if _, err := res.LookupIP(ctx, "fe80::1%eth0;evil", option.AddressFamilyAny); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("LookupIP(bad ipv6 zone) 期望 ErrInvalidArgument，实际=%v", err)
	}

	ipHosts, cnameHosts := spySys.snapshot()
	if customHits.Load() != 0 || len(ipHosts) != 0 || len(cnameHosts) != 0 {
		t.Fatalf("畸形域名严禁触及任何自定义或系统 DNS: customHits=%d sysIP=%v sysCNAME=%v",
			customHits.Load(), ipHosts, cnameHosts)
	}
}
