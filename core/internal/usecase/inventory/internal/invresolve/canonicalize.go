package invresolve

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
)

const diagScopeCanon = "usecase.inventory.canon"

// CanonicalizeInput 封装单跳 E1 两轮 DNS 规范化所需的全部只读策略、预算与诊断参数。
type CanonicalizeInput struct {
	AllowDNSResolve     bool
	AllowFullAdHocTier4 bool
	Origin              option.OriginKind
	OrigHost            option.OriginalHostSpec
	Policy              option.EffectivePolicy
	Resolver            ports.CanonicalResolverPort
	Budget              *DNSBudget
	DiagSink            ports.DiagnosticSink
}

// CanonicalizeOutcome 描述单跳 E1 DNS 规范化执行结论：
//   - NeedsPass2 指示须以 CanonicalPass=true 执行 Pass-2 Tier-4 重算（对齐 OpenSSH post_canon=1）；
//   - Canonicalized 为 true 时 CanonicalHost 为经校验的规范 DNS FQDN，ResolvedAddrs 保存同轮解析得到的候选 IP 文本。
type CanonicalizeOutcome struct {
	NeedsPass2    bool
	Canonicalized bool
	CanonicalHost algebraic.Option[netaddr.CanonicalHost]
	ResolvedAddrs []string
}

type cnameTraceResult struct {
	finalHost netaddr.CanonicalHost
	rewritten bool
	found     bool
	hardErr   error
	stop      bool
}

// CanonicalizeHopHost 按 ADR-019 E1 与 OpenSSH 语义执行单跳有界 DNS 主机名规范化：
//   - 严格拦截 AllowDNSResolve=false、OriginManaged、MCP OriginAdHoc、IP/localhost 与 CanonicalizeYes+Proxy（保证 0 DNS 调用）；
//   - 共享 5s DNS 预算，强制 CanonicalizeMaxDots 限制域名后缀展开，并执行最大 8 跳 + 防环 CNAME 追链与 PermittedCNAMEs 放行；
//   - 发生环路、超跳、预算耗尽或查询失败时严格按 CanonicalizeFallbackLocal 决定回退原主机或返回 ErrCanonicalizeFailed。
func CanonicalizeHopHost(ctx context.Context, in CanonicalizeInput) (CanonicalizeOutcome, error) {
	if !checkCanonicalizeEligible(ctx, in) {
		return CanonicalizeOutcome{}, nil
	}
	candidate := in.Policy.Endpoint().Host().String()
	dots := strings.Count(candidate, ".")
	maxDots := in.Policy.CanonicalizeMaxDots()
	domains := in.Policy.CanonicalDomains()
	cnames := in.Policy.CanonicalizePermittedCNAMEs()

	if domains.IsSet() && dots <= maxDots {
		return canonicalizeWithDomains(ctx, in, candidate, domains.Items(), cnames)
	}
	if domains.IsSet() && dots > maxDots {
		EmitDiag(ctx, in.DiagSink, 3, diagScopeCanon, candidate,
			fmt.Sprintf("skipping CanonicalDomains suffix search: dot count %d exceeds CanonicalizeMaxDots %d", dots, maxDots))
	}
	if cnames.IsSet() {
		return canonicalizeBareCNAME(ctx, in, candidate, cnames)
	}
	EmitDiag(ctx, in.DiagSink, 3, diagScopeCanon, candidate,
		"CanonicalizeHostname enabled with no applicable CanonicalDomains or CanonicalizePermittedCNAMEs")
	return CanonicalizeOutcome{NeedsPass2: true}, nil
}

// BuildFrozenCanonical 依据 Pass-2 最终生效策略（最终端口与 AddressFamily）组装冻结入 HopSpec 的
// CanonicalHost 与可选 ResolvedEndpoint（严格守住 OriginManaged 禁冻结与同端口 IP 约束）。
func BuildFrozenCanonical(
	res CanonicalizeOutcome,
	finalPolicy option.EffectivePolicy,
) (algebraic.Option[netaddr.CanonicalHost], algebraic.Option[netaddr.Endpoint]) {
	noneH := algebraic.None[netaddr.CanonicalHost]()
	noneEP := algebraic.None[netaddr.Endpoint]()
	if !res.Canonicalized || !finalPolicy.IsValid() || finalPolicy.Origin() == option.OriginManaged {
		return noneH, noneEP
	}
	ch, ok := res.CanonicalHost.Get()
	if !ok || !ch.IsValid() || !ch.IsDNS() || !finalPolicy.Endpoint().Host().Equal(ch) {
		return noneH, noneEP
	}
	ip, hasIP := SelectResolvedIP(res.ResolvedAddrs, finalPolicy.AddressFamily()).Get()
	if !hasIP {
		return noneH, noneEP
	}
	ep, err := netaddr.NewEndpoint(ip, finalPolicy.Endpoint().Port())
	if err != nil {
		return noneH, noneEP
	}
	return algebraic.Some(ch), algebraic.Some(ep)
}

// SelectResolvedIP 按 OpenSSH AddressFamily（any/inet/inet6）从解析 IP 文本切片中选择首个合规 IP。
func SelectResolvedIP(addrs []string, af option.AddressFamily) algebraic.Option[netaddr.CanonicalHost] {
	for _, raw := range addrs {
		ch, err := netaddr.ParseCanonicalHost(strings.TrimSpace(raw))
		if err != nil || !ch.IsIP() {
			continue
		}
		if af == option.AddressFamilyInet && !ch.IsIPv4() {
			continue
		}
		if af == option.AddressFamilyInet6 && !ch.IsIPv6() {
			continue
		}
		return algebraic.Some(ch)
	}
	return algebraic.None[netaddr.CanonicalHost]()
}

func checkCanonicalizeEligible(ctx context.Context, in CanonicalizeInput) bool {
	label := in.OrigHost.String()
	mode := in.Policy.CanonicalizeHostname()
	if !in.AllowDNSResolve || in.Resolver == nil || in.Budget == nil || !mode.IsEnabled() {
		return false
	}
	originOK := in.Origin == option.OriginOpenSSHVirtual || (in.Origin == option.OriginAdHoc && in.AllowFullAdHocTier4)
	if !originOK {
		EmitDiag(ctx, in.DiagSink, 3, diagScopeCanon, label,
			fmt.Sprintf("skipping DNS canonicalization for ineligible origin=%s", in.Origin))
		return false
	}
	if mode == option.CanonicalizeYes && !isDirectWithoutProxy(in.Policy.Proxy()) {
		EmitDiag(ctx, in.DiagSink, 2, diagScopeCanon, label,
			"skipping DNS canonicalization: ProxyJump/ProxyCommand active under CanonicalizeHostname=yes")
		return false
	}
	if isIPOrLocalhost(in.OrigHost, in.Policy.Endpoint().Host()) {
		EmitDiag(ctx, in.DiagSink, 3, diagScopeCanon, label,
			"skipping DNS canonicalization: target is IP literal or localhost")
		return false
	}
	return true
}

func isDirectWithoutProxy(route option.ProxyRoute) bool {
	switch route.(type) {
	case nil, *option.ProxyUnset, *option.ProxyDisabled:
		return true
	case *option.ProxyJumpChain, *option.ProxyCommandSpec:
		return false
	default:
		return false
	}
}

func isIPOrLocalhost(orig option.OriginalHostSpec, target netaddr.CanonicalHost) bool {
	if !target.IsValid() || !target.IsDNS() || isLocalhostName(target.String()) {
		return true
	}
	if origCanon, ok := orig.CanonicalHost(); ok {
		if origCanon.IsIP() || isLocalhostName(origCanon.String()) {
			return true
		}
	}
	return false
}

func isLocalhostName(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	return h == "localhost" || h == "localhost.localdomain" ||
		h == "ip6-localhost" || h == "ip6-loopback" ||
		strings.HasSuffix(h, ".localhost")
}

func canonicalizeWithDomains(
	ctx context.Context,
	in CanonicalizeInput,
	candidate string,
	domains []string,
	cnames option.CanonicalizePermittedCNAMEs,
) (CanonicalizeOutcome, error) {
	res, matched, failErr := searchCanonicalDomains(ctx, in, candidate, domains, cnames)
	if matched {
		return res, nil
	}
	if ctx.Err() != nil {
		return CanonicalizeOutcome{}, ctx.Err()
	}
	if failErr == nil && cnames.IsSet() {
		if res, handled, err := tryBareCNAMEAfterSuffixMiss(ctx, in, candidate, cnames); handled || err != nil {
			return res, err
		}
	}
	return handleCanonicalizeFailure(ctx, in, candidate, failErr)
}

func searchCanonicalDomains(
	ctx context.Context,
	in CanonicalizeInput,
	candidate string,
	domains []string,
	cnames option.CanonicalizePermittedCNAMEs,
) (CanonicalizeOutcome, bool, error) {
	var failErr error
	for _, dom := range domains {
		candHost, err := buildDomainCandidate(candidate, dom)
		if err != nil {
			EmitDiag(ctx, in.DiagSink, 3, diagScopeCanon, candidate,
				fmt.Sprintf("skipping invalid CanonicalDomains candidate %s.%s", candidate, dom))
			continue
		}
		EmitDiag(ctx, in.DiagSink, 3, diagScopeCanon, candidate,
			fmt.Sprintf("probing canonical candidate %s", candHost))
		res, matched, stop, err := probeDomainCandidate(ctx, in, candHost, cnames)
		if err == nil {
			if matched {
				return res, true, nil
			}
			continue
		}
		failErr = err
		if ctx.Err() != nil || stop {
			break
		}
	}
	return CanonicalizeOutcome{}, false, failErr
}

func buildDomainCandidate(host, domain string) (netaddr.CanonicalHost, error) {
	ch, err := netaddr.ParseCanonicalHost(host + "." + domain)
	if err != nil {
		return ZeroVal[netaddr.CanonicalHost](), err
	}
	if !ch.IsDNS() {
		return ZeroVal[netaddr.CanonicalHost](), domi18n.EF(ErrCanonicalizeFailed, domi18n.KeyUCInvCanonInvalidTarget,
			domi18n.BoundStr("target", host+"."+domain), domi18n.BoundStr("host", host))
	}
	return ch, nil
}

func probeDomainCandidate(
	ctx context.Context,
	in CanonicalizeInput,
	cand netaddr.CanonicalHost,
	cnames option.CanonicalizePermittedCNAMEs,
) (CanonicalizeOutcome, bool, bool, error) {
	finalHost := cand
	if cnames.IsSet() {
		tr := tracePermittedCNAMEs(ctx, in, cand.String(), cnames)
		if tr.hardErr != nil {
			return CanonicalizeOutcome{}, false, tr.stop, tr.hardErr
		}
		if !tr.found {
			return CanonicalizeOutcome{}, false, false, nil
		}
		finalHost = tr.finalHost
	}
	addrs, err := in.Budget.LookupHost(ctx, in.Resolver, finalHost.String())
	if err != nil {
		if ctx.Err() != nil {
			return CanonicalizeOutcome{}, false, true, ctx.Err()
		}
		if errors.Is(err, ports.ErrNotFound) {
			return CanonicalizeOutcome{}, false, false, nil
		}
		wrapped := wrapDNSLookupError(in, finalHost.String(), err)
		return CanonicalizeOutcome{}, false, isHardDNSError(err), wrapped
	}
	ip, hasIP := SelectResolvedIP(addrs, in.Policy.AddressFamily()).Get()
	if !hasIP {
		EmitDiag(ctx, in.DiagSink, 3, diagScopeCanon, finalHost.String(),
			"candidate resolved no IP matching configured AddressFamily")
		return CanonicalizeOutcome{}, false, false, nil
	}
	EmitDiag(ctx, in.DiagSink, 1, diagScopeCanon, in.OrigHost.String(),
		fmt.Sprintf("canonicalized %s -> %s (resolved %s)", in.Policy.Endpoint().Host(), finalHost, ip))
	return CanonicalizeOutcome{
		NeedsPass2: true, Canonicalized: true,
		CanonicalHost: algebraic.Some(finalHost), ResolvedAddrs: addrs,
	}, true, false, nil
}

func tryBareCNAMEAfterSuffixMiss(
	ctx context.Context,
	in CanonicalizeInput,
	candidate string,
	cnames option.CanonicalizePermittedCNAMEs,
) (CanonicalizeOutcome, bool, error) {
	tr := tracePermittedCNAMEs(ctx, in, candidate, cnames)
	if tr.hardErr != nil {
		res, err := handleCanonicalizeFailure(ctx, in, candidate, tr.hardErr)
		return res, true, err
	}
	if !tr.found || !tr.rewritten {
		return CanonicalizeOutcome{}, false, nil
	}
	res, err := finalizeCNAMERewrite(ctx, in, candidate, tr.finalHost)
	return res, true, err
}

func canonicalizeBareCNAME(
	ctx context.Context,
	in CanonicalizeInput,
	candidate string,
	cnames option.CanonicalizePermittedCNAMEs,
) (CanonicalizeOutcome, error) {
	tr := tracePermittedCNAMEs(ctx, in, candidate, cnames)
	if tr.hardErr != nil {
		return handleCanonicalizeFailure(ctx, in, candidate, tr.hardErr)
	}
	if !tr.found {
		return handleCanonicalizeFailure(ctx, in, candidate, nil)
	}
	if !tr.rewritten {
		return CanonicalizeOutcome{NeedsPass2: true}, nil
	}
	return finalizeCNAMERewrite(ctx, in, candidate, tr.finalHost)
}
