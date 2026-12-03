package tck

import (
	"context"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
)

// DNSResolverFixture 描述统一网络 DNS 端口 ports.DNSResolverPort 的契约测试夹具。
type DNSResolverFixture struct {
	NewResolver   func(t *testing.T) ports.DNSResolverPort
	KnownHost     string // 必须解析到至少一个 IP（建议同时含 IPv4 与 IPv6 或至少 IPv4）
	ExpectIPv4    bool   // KnownHost 是否期望解析出 IPv4
	ExpectIPv6    bool   // KnownHost 是否期望解析出 IPv6
	CNAMEAlias    string // 可选：存在 CNAME 的别名
	ExpectedCNAME string // 可选：CNAMEAlias 对应的无尾点目标
	UnknownHost   string // 可选：NXDOMAIN 未知域名
	SSHFPHost     string // 可选：存在 SSHFP 记录的主机名
}

// RunDNSResolverSuite 验证 ports.DNSResolverPort 的参数守卫、地址族过滤、CNAME（含 NODATA 返自身）、
// SSHFP 与未知域名 ErrNotFound 统一端口契约。
func RunDNSResolverSuite(t *testing.T, fx DNSResolverFixture) {
	t.Helper()
	requireTrue(t, fx.NewResolver != nil && fx.KnownHost != "", "DNSResolverFixture 缺少必需字段")
	t.Run("ValidationIPAndCNAME", func(t *testing.T) {
		t.Cleanup(func() { VerifyNoLeaks(t) })
		res := fx.NewResolver(t)
		runDNSGuardChecks(t, res, fx.KnownHost)
		runDNSIPAndCNAMEChecks(t, res, fx)
		runDNSSSHFPChecks(t, res, fx)
	})
}

func runDNSGuardChecks(t *testing.T, res ports.DNSResolverPort, knownHost string) {
	t.Helper()
	ctx := context.Background()
	var nilCtx context.Context
	_, err := res.LookupIP(nilCtx, knownHost, option.AddressFamilyAny)
	requireErrIs(t, err, ports.ErrNilContext, "LookupIP(nil ctx)")
	_, err = res.LookupCNAME(nilCtx, knownHost)
	requireErrIs(t, err, ports.ErrNilContext, "LookupCNAME(nil ctx)")
	h, hErr := netaddr.ParseCanonicalHost(knownHost)
	requireNoErr(t, hErr, "ParseCanonicalHost(knownHost)")
	_, err = res.LookupSSHFP(nilCtx, h)
	requireErrIs(t, err, ports.ErrNilContext, "LookupSSHFP(nil ctx)")

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = res.LookupIP(canceled, knownHost, option.AddressFamilyAny)
	requireErrIs(t, err, context.Canceled, "LookupIP(canceled)")
	_, err = res.LookupIP(ctx, "", option.AddressFamilyAny)
	requireErr(t, err, "LookupIP(empty)")
	_, err = res.LookupCNAME(ctx, "bad host")
	requireErr(t, err, "LookupCNAME(whitespace)")
	for _, malformed := range []string{"app..example", ".example"} {
		_, err = res.LookupIP(ctx, malformed, option.AddressFamilyAny)
		requireErrIs(t, err, ports.ErrInvalidArgument, "LookupIP(malformed)")
		_, err = res.LookupCNAME(ctx, malformed)
		requireErrIs(t, err, ports.ErrInvalidArgument, "LookupCNAME(malformed)")
	}
	var zeroHost netaddr.CanonicalHost
	_, err = res.LookupSSHFP(ctx, zeroHost)
	requireErrIs(t, err, ports.ErrInvalidArgument, "LookupSSHFP(zero)")
}

func runDNSIPAndCNAMEChecks(t *testing.T, res ports.DNSResolverPort, fx DNSResolverFixture) {
	t.Helper()
	ctx := context.Background()
	ipRes, err := res.LookupIP(ctx, fx.KnownHost, option.AddressFamilyAny)
	requireNoErr(t, err, "LookupIP(known, any)")
	requireTrue(t, ipRes.IsValid() && len(ipRes.Addrs()) > 0, "LookupIP(known) 须返回有效非空结果")
	requireTrue(t, ipRes.Meta().Source().IsValid(), "DNSLookupMeta.Source 必须有效")
	if fx.ExpectIPv4 {
		v4, err := res.LookupIP(ctx, fx.KnownHost, option.AddressFamilyInet)
		requireNoErr(t, err, "LookupIP(known, inet)")
		for _, a := range v4.Addrs() {
			requireTrue(t, a.Is4(), "AddressFamilyInet 仅允许返回 IPv4")
		}
	}
	if fx.ExpectIPv6 {
		v6, err := res.LookupIP(ctx, fx.KnownHost, option.AddressFamilyInet6)
		requireNoErr(t, err, "LookupIP(known, inet6)")
		for _, a := range v6.Addrs() {
			requireTrue(t, a.Is6() && !a.Is4In6(), "AddressFamilyInet6 仅允许返回纯 IPv6（禁止 4-in-6）")
		}
	}
	// 无 CNAME 但存在的 A/AAAA 主机（NODATA）须规范返回主机自身而非 ErrNotFound。
	selfCNAME, err := res.LookupCNAME(ctx, fx.KnownHost)
	requireNoErr(t, err, "LookupCNAME(known non-CNAME host NODATA)")
	requireTrue(t, selfCNAME.IsValid() && !strings.HasSuffix(selfCNAME.Target(), "."), "LookupCNAME(NODATA) 须返回无尾点规范名")
	if fx.CNAMEAlias != "" {
		cn, cErr := res.LookupCNAME(ctx, fx.CNAMEAlias)
		requireNoErr(t, cErr, "LookupCNAME(alias)")
		requireTrue(t, cn.IsValid() && !strings.HasSuffix(cn.Target(), "."), "LookupCNAME(alias) 须去除末尾根点")
		if fx.ExpectedCNAME != "" {
			requireTrue(t, cn.Target() == fx.ExpectedCNAME, "LookupCNAME 目标与夹具预期不符")
		}
	}
	if fx.UnknownHost != "" {
		_, uErr := res.LookupIP(ctx, fx.UnknownHost, option.AddressFamilyAny)
		requireErrIs(t, uErr, ports.ErrNotFound, "LookupIP(unknown) 必须返回 ErrNotFound")
	}
}

func runDNSSSHFPChecks(t *testing.T, res ports.DNSResolverPort, fx DNSResolverFixture) {
	t.Helper()
	ctx := context.Background()
	ipHost, _ := netaddr.ParseCanonicalHost("192.0.2.1")
	ipFP, err := res.LookupSSHFP(ctx, ipHost)
	requireNoErr(t, err, "LookupSSHFP(ip literal)")
	requireTrue(t, ipFP.IsValid() && len(ipFP.Records()) == 0, "LookupSSHFP(ip literal) 须返回空记录集")
	if fx.SSHFPHost != "" {
		sh, err := netaddr.ParseCanonicalHost(fx.SSHFPHost)
		requireNoErr(t, err, "ParseCanonicalHost(SSHFPHost)")
		fpRes, err := res.LookupSSHFP(ctx, sh)
		requireNoErr(t, err, "LookupSSHFP(known)")
		requireTrue(t, fpRes.IsValid() && len(fpRes.Records()) > 0, "LookupSSHFP(known) 须返回记录")
	}
}
