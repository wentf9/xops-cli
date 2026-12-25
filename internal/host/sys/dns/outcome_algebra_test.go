package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestOutcomeAlgebra_ClassifyAndLatticeLaws(t *testing.T) {
	assertClassifyOutcomeCases(t)
	assertShouldStopChainMatrix(t)
	assertJoinNonHitLaws(t)
	assertCombineFallbackLaws(t)
}

func assertClassifyOutcomeCases(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	if out := classifyOutcome[int](canceledCtx, ports.ErrNotFound); out.kind != outcomeCanceled || !errors.Is(out.err, context.Canceled) {
		t.Fatalf("已取消 ctx 必须优先归类为 outcomeCanceled，实际=%+v", out)
	}
	if out := classifyOutcome[int](ctx, context.DeadlineExceeded); out.kind != outcomeCanceled {
		t.Fatalf("DeadlineExceeded 期望 outcomeCanceled，实际=%+v", out)
	}
	for _, inErr := range []error{ports.ErrInvalidArgument, ports.ErrNilContext, ports.ErrClosed} {
		if out := classifyOutcome[int](ctx, inErr); out.kind != outcomeInvalidInput {
			t.Fatalf("classifyOutcome(%v) 期望 outcomeInvalidInput，实际=%+v", inErr, out)
		}
	}
	if out := classifyOutcome[int](ctx, ports.ErrNotFound); out.kind != outcomeAbsence {
		t.Fatalf("ErrNotFound 期望 outcomeAbsence，实际=%+v", out)
	}
	for _, hardErr := range []error{ports.ErrDialFailed, ports.ErrCorruptData, ports.ErrLimitExceeded, nil} {
		if out := classifyOutcome[int](ctx, hardErr); out.kind != outcomeHardError {
			t.Fatalf("classifyOutcome(%v) 期望 outcomeHardError，实际=%+v", hardErr, out)
		}
	}
}

func assertShouldStopChainMatrix(t *testing.T) {
	t.Helper()
	for _, stopKind := range []outcomeKind{outcomeHit, outcomeInvalidInput, outcomeCanceled} {
		if !shouldStopChain(stopKind) {
			t.Fatalf("shouldStopChain(%v) 期望 true", stopKind)
		}
	}
	for _, contKind := range []outcomeKind{outcomeInvalid, outcomeAbsence, outcomeHardError} {
		if shouldStopChain(contKind) {
			t.Fatalf("shouldStopChain(%v) 期望 false", contKind)
		}
	}
}

func assertJoinNonHitLaws(t *testing.T) {
	t.Helper()
	var zero queryOutcome[string]
	absPlain := absenceOutcome[string](ports.ErrNotFound, false)
	absNoSys := absenceOutcome[string](ports.ErrNotFound, true)
	hardA := hardErrorOutcome[string](ports.ErrDialFailed)
	hardB := hardErrorOutcome[string](ports.ErrCorruptData)
	inv := queryOutcome[string]{kind: outcomeInvalidInput, err: ports.ErrInvalidArgument}
	canc := canceledOutcome[string](context.Canceled)

	if got := joinNonHit(zero, hardA); got.kind != outcomeHardError || !errors.Is(got.err, ports.ErrDialFailed) {
		t.Fatalf("零值单位元左结合失败: %+v", got)
	}
	if got := joinNonHit(hardA, zero); got.kind != outcomeHardError || !errors.Is(got.err, ports.ErrDialFailed) {
		t.Fatalf("零值单位元右结合失败: %+v", got)
	}
	if got := joinNonHit(hardA, absNoSys); got.kind != outcomeHardError || got.noSystemServers {
		t.Fatalf("HardError 必须压过 Absence(noSystemServers=true)，实际=%+v", got)
	}
	if got := joinNonHit(absPlain, absNoSys); got.kind != outcomeAbsence || !got.noSystemServers {
		t.Fatalf("双 Absence 合并须保留 noSystemServers=true，实际=%+v", got)
	}
	if got := joinNonHit(hardA, hardB); got.kind != outcomeHardError || !errors.Is(got.err, ports.ErrDialFailed) {
		t.Fatalf("同为 HardError 须保留 primary 根因，实际=%+v", got)
	}
	if got := joinNonHit(hardA, inv); got.kind != outcomeInvalidInput {
		t.Fatalf("InvalidInput 严重度高于 HardError，实际=%+v", got)
	}
	if got := joinNonHit(inv, canc); got.kind != outcomeCanceled {
		t.Fatalf("Canceled 严重度高于 InvalidInput，实际=%+v", got)
	}
}

func assertCombineFallbackLaws(t *testing.T) {
	t.Helper()
	absNoSys := absenceOutcome[string](ports.ErrNotFound, true)
	hardA := hardErrorOutcome[string](ports.ErrDialFailed)
	hit := hitOutcome("ok")

	if got := combineFallbackOutcome(hardA, hit); got.kind != outcomeHit || got.value != "ok" {
		t.Fatalf("fallback Hit 须采纳 fallback，实际=%+v", got)
	}
	if got := combineFallbackOutcome(hardA, absNoSys); got.kind != outcomeHardError || !errors.Is(got.err, ports.ErrDialFailed) {
		t.Fatalf("fallback Absence(noSystemServers) 不得覆盖 primary HardError，实际=%+v", got)
	}
}

func TestRunOnServers_ShortCircuitAndHardErrorPreservation(t *testing.T) {
	s1, _ := domdns.ParseServerSpec("127.0.0.1:5301")
	s2, _ := domdns.ParseServerSpec("127.0.0.1:5302")
	ctx := context.Background()

	calls := 0
	out := runOnServers(ctx, []domdns.ServerSpec{s1, s2}, func(_ context.Context, _ domdns.ServerSpec) queryOutcome[string] {
		calls++
		return queryOutcome[string]{kind: outcomeInvalidInput, err: ports.ErrInvalidArgument}
	})
	if calls != 1 || out.kind != outcomeInvalidInput {
		t.Fatalf("InvalidInput 应立即短路: calls=%d out=%+v", calls, out)
	}

	calls = 0
	out = runOnServers(ctx, []domdns.ServerSpec{s1, s2}, func(_ context.Context, srv domdns.ServerSpec) queryOutcome[string] {
		calls++
		if srv.Equal(s1) {
			return hardErrorOutcome[string](ports.ErrCorruptData)
		}
		return absenceOutcome[string](ports.ErrNotFound, false)
	})
	if calls != 2 || out.kind != outcomeHardError || !errors.Is(out.err, ports.ErrCorruptData) {
		t.Fatalf("首服 HardError + 备服 Absence 须保真 HardError: calls=%d out=%+v", calls, out)
	}
}

func TestDNSQueryName_ValidationAndSearchDomain(t *testing.T) {
	var zero dnsQueryName
	if zero.IsValid() || !zero.IsZero() || zero.WireName() != "" || zero.SystemName() != "" || zero.IsRootAnchored() || zero.IsSingleLabel() {
		t.Fatalf("零值 dnsQueryName 必须失败关闭: %+v", zero)
	}

	qRoot, err := parseDNSQueryName("EXAMPLE.")
	if err != nil || !qRoot.IsValid() || qRoot.WireName() != "example" || qRoot.SystemName() != "example." || !qRoot.IsRootAnchored() || !qRoot.IsSingleLabel() {
		t.Fatalf("parseDNSQueryName(EXAMPLE.) 异常: (%+v, %v)", qRoot, err)
	}
	if cand := qRoot.withSearchDomain("corp.internal"); cand.IsValid() {
		t.Fatalf("根锚定查询名不得拼接 search_domains，实际=%+v", cand)
	}

	qSingle, err := parseDNSQueryName("APP")
	if err != nil || qSingle.WireName() != "app" || qSingle.SystemName() != "app" || qSingle.IsRootAnchored() || !qSingle.IsSingleLabel() {
		t.Fatalf("parseDNSQueryName(APP) 异常: (%+v, %v)", qSingle, err)
	}
	cand := qSingle.withSearchDomain("corp.internal")
	if !cand.IsValid() || cand.WireName() != "app.corp.internal" || cand.SystemName() != "app.corp.internal." || !cand.IsRootAnchored() || cand.IsSingleLabel() {
		t.Fatalf("withSearchDomain 须产出根锚定候选名，实际=%+v", cand)
	}

	longSingle, err := parseDNSQueryName(strings.Repeat("a", 63))
	if err != nil {
		t.Fatalf("63B 单标签应合法: %v", err)
	}
	longDom := strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 63)
	if over := longSingle.withSearchDomain(longDom); over.IsValid() {
		t.Fatalf("拼接超 253B 须返回零值无效 dnsQueryName，实际=%+v", over)
	}

	assertInvalidQueryNamesAndLookupInput(t)
}

func assertInvalidQueryNamesAndLookupInput(t *testing.T) {
	t.Helper()
	invalidNames := []string{
		"", ".", "..", "app..", ".example", "app..example",
		"-lead.example", "trail-.example", "0x7f000001", "0x7f.0.0.0x1",
		"127.1", "999.999.999.999", "127.0.0.1", "127.0.0.1.", "::1", "[::1]",
		"bad host", "app\u200b.example", "app\u202e.example", "app\u2028.example", "app\xff.example",
		strings.Repeat("a", 64) + ".example",
		strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 62),
	}
	for _, raw := range invalidNames {
		if _, err := parseDNSQueryName(raw); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("parseDNSQueryName(%q) 期望 ErrInvalidArgument，实际=%v", raw, err)
		}
	}

	ipIn, err := parseLookupIPInput("fe80::1%ETH0")
	if err != nil || !ipIn.isIP || ipIn.literal.Zone() != "ETH0" {
		t.Fatalf("合法带区段 IPv6 字面量解析异常: (%+v, %v)", ipIn, err)
	}
	if _, err := parseLookupIPInput("fe80::1%eth0;evil"); !errors.Is(err, ports.ErrInvalidArgument) || !errors.Is(err, netaddr.ErrInvalidZone) {
		t.Fatalf("非法 IPv6 区段期望 ErrInvalidArgument+ErrInvalidZone，实际=%v", err)
	}
	if _, err := parseLookupIPInput("127.0.0.1."); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("带尾点 IPv4 字面量期望 ErrInvalidArgument，实际=%v", err)
	}
}

func startMiniSSHFPReplyUDP(t *testing.T, rcode uint16) (domdns.ServerSpec, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		_ = pc.Close()
		t.Fatalf("NewNursery: %v", err)
	}
	_ = n.Go(func(context.Context) error {
		serveMiniSSHFPReplyLoop(pc, rcode)
		return nil
	})
	srv, err := domdns.ParseServerSpec(pc.LocalAddr().String())
	if err != nil {
		_ = pc.Close()
		_ = n.Close()
		t.Fatalf("ParseServerSpec: %v", err)
	}
	return srv, func() {
		_ = pc.Close()
		_ = n.Close()
	}
}

func serveMiniSSHFPReplyLoop(pc net.PacketConn, rcode uint16) {
	buf := make([]byte, 2048)
	for {
		sz, peer, rErr := pc.ReadFrom(buf)
		if rErr != nil {
			return
		}
		if reply := buildMiniSSHFPReply(buf[:sz], rcode); len(reply) > 0 {
			_, _ = pc.WriteTo(reply, peer)
		}
	}
}

func buildMiniSSHFPReply(req []byte, rcode uint16) []byte {
	if len(req) < dnsHeaderBytes {
		return nil
	}
	qEnd := dnsHeaderBytes
	for qEnd < len(req) && req[qEnd] != 0 {
		qEnd += 1 + int(req[qEnd])
	}
	if qEnd+5 > len(req) {
		return nil
	}
	resp := make([]byte, qEnd+5)
	copy(resp, req[:qEnd+5])
	binary.BigEndian.PutUint16(resp[2:4], 0x8180|rcode)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

func TestLookupSSHFPSystemFallback_NXDOMAINVsNOERROR_RealUDP(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	srvCustomSF, stopSF := startMiniSSHFPReplyUDP(t, dnsRcodeServFail)
	defer stopSF()
	srvSysNX, stopNX := startMiniSSHFPReplyUDP(t, dnsRcodeNXDomain)
	defer stopNX()
	srvSysNO, stopNO := startMiniSSHFPReplyUDP(t, dnsRcodeOK)
	defer stopNO()

	res, err := NewResolver(Spec{})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	defer func() { _ = res.Close() }()

	noTrust := func(domdns.ServerSpec) bool { return false }
	primary := res.lookupSSHFPOnServers(ctx, "srv.example", []domdns.ServerSpec{srvCustomSF}, domdns.DNSSourceCustom, "", noTrust)
	if primary.kind != outcomeHardError {
		t.Fatalf("自定义 SERVFAIL 期望 outcomeHardError，实际=%+v", primary)
	}

	sysNX := res.lookupSSHFPOnServers(ctx, "srv.example", []domdns.ServerSpec{srvSysNX}, domdns.DNSSourceSystem, "", noTrust)
	if sysNX.kind != outcomeAbsence || sysNX.noSystemServers {
		t.Fatalf("系统真实 NXDOMAIN 期望 Absence(noSystemServers=false)，实际=%+v", sysNX)
	}
	mergedNX := combineFallbackOutcome(primary, sysNX)
	if mergedNX.kind != outcomeHardError || !errors.Is(mergedNX.err, ports.ErrDialFailed) {
		t.Fatalf("主层 HardError + 系统 NXDOMAIN 必须保真 ErrDialFailed，实际=%+v", mergedNX)
	}

	sysNO := res.lookupSSHFPOnServers(ctx, "srv.example", []domdns.ServerSpec{srvSysNO}, domdns.DNSSourceSystem, "", noTrust)
	if sysNO.kind != outcomeHit {
		t.Fatalf("系统真实 NOERROR(NODATA) 期望 outcomeHit，实际=%+v", sysNO)
	}
	mergedNO := combineFallbackOutcome(primary, sysNO)
	if mergedNO.kind != outcomeHit || mergedNO.value.Meta().Source() != domdns.DNSSourceSystem || len(mergedNO.value.Records()) != 0 {
		t.Fatalf("主层 HardError + 系统 NOERROR 必须采纳系统应答，实际=%+v", mergedNO)
	}
}

func TestDNSWire_RejectsUnicodeToLowerFoldingInLabels(t *testing.T) {
	for _, badName := range []string{"g\u0130thub.com", "\u212a8s.example.com"} {
		if _, err := encodeDNSName(badName); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("encodeDNSName(%q) = %v, want ErrInvalidArgument", badName, err)
		}
	}
	for _, wireLabel := range []string{"g\u0130thub", "\u212a8s"} {
		raw := append([]byte{byte(len(wireLabel))}, []byte(wireLabel)...)
		if _, _, err := readDNSLabel(raw, 0, raw[0]); !errors.Is(err, ports.ErrCorruptData) {
			t.Fatalf("readDNSLabel(%q) = %v, want ErrCorruptData", wireLabel, err)
		}
	}
}
