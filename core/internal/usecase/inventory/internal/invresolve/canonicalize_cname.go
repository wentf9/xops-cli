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

func finalizeCNAMERewrite(
	ctx context.Context,
	in CanonicalizeInput,
	candidate string,
	finalHost netaddr.CanonicalHost,
) (CanonicalizeOutcome, error) {
	ipRes, err := in.Budget.LookupIP(ctx, in.Resolver, finalHost.String(), option.AddressFamilyAny)
	if err != nil {
		if ctx.Err() != nil {
			return CanonicalizeOutcome{}, ctx.Err()
		}
		if errors.Is(err, ports.ErrNotFound) {
			EmitDiag(ctx, in.DiagSink, 2, diagScopeCanon, finalHost.String(),
				"CNAME target resolved no host addresses (NXDOMAIN/NODATA)")
			return handleCanonicalizeFailure(ctx, in, finalHost.String(), nil)
		}
		return handleCanonicalizeFailure(ctx, in, finalHost.String(), wrapDNSLookupError(in, finalHost.String(), err))
	}
	addrs := addrsToStrings(ipRes)
	ip, hasIP := SelectResolvedIP(addrs, in.Policy.AddressFamily()).Get()
	if !hasIP {
		EmitDiag(ctx, in.DiagSink, 2, diagScopeCanon, finalHost.String(),
			"CNAME target resolved no IP matching configured AddressFamily")
		return handleCanonicalizeFailure(ctx, in, finalHost.String(), nil)
	}
	meta := ipRes.Meta()
	EmitDiag(ctx, in.DiagSink, 1, diagScopeCanon, in.OrigHost.String(),
		fmt.Sprintf("canonicalized %s -> %s via CNAME (resolved %s via %s)", candidate, finalHost, ip, meta.Server()))
	return CanonicalizeOutcome{
		NeedsPass2: true, Canonicalized: true, ViaCNAME: true,
		CanonicalHost: algebraic.Some(finalHost), ResolvedAddrs: addrs,
		DNSSource: meta.Source(), DNSServer: meta.Server(), MatchedRoute: meta.MatchedRoute(),
	}, nil
}

func addrsToStrings(res ports.DNSIPResult) []string {
	addrs := res.Addrs()
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return out
}

// tracePermittedCNAMEs 在共享 DNS 预算内沿 LookupCNAME 逐跳追链（上限 MaxCNAMEHops=8 跳 + 已访问集防环），
// 仅当全部逐跳或起止对获 CanonicalizePermittedCNAMEs 放行时允许重写主机名。
func tracePermittedCNAMEs(
	ctx context.Context,
	in CanonicalizeInput,
	start string,
	permitted option.CanonicalizePermittedCNAMEs,
) cnameTraceResult {
	startHost, err := netaddr.ParseCanonicalHost(start)
	if err != nil || !startHost.IsDNS() {
		return cnameTraceResult{hardErr: domi18n.EF(ErrCanonicalizeFailed, domi18n.KeyUCInvCanonInvalidTarget,
			domi18n.BoundStr("target", start), domi18n.BoundStr("host", start))}
	}
	cur := startHost
	visited := map[string]bool{cur.String(): true}
	hops := 0
	allHopsPermitted := true

	for {
		cnRes, lErr := in.Budget.LookupCNAME(ctx, in.Resolver, cur.String())
		if lErr != nil {
			return handleCNAMELookupErr(ctx, in, startHost.String(), cur.String(), hops, lErr)
		}
		nextRaw := cnRes.Target()
		nextHost, pErr := parseCanonicalDNSTarget(nextRaw, startHost.String())
		if pErr != nil {
			return cnameTraceResult{hardErr: pErr}
		}
		if nextHost.Equal(cur) {
			break
		}
		if visited[nextHost.String()] {
			EmitDiag(ctx, in.DiagSink, 2, diagScopeCanon, startHost.String(),
				fmt.Sprintf("CNAME cycle detected: %s -> %s", cur, nextHost))
			return cnameTraceResult{
				hardErr: domi18n.EF(ErrCanonicalizeFailed, domi18n.KeyUCInvCanonCNAMECycle,
					domi18n.BoundStr("host", startHost.String()), domi18n.BoundStr("target", nextHost.String())),
				stop: true,
			}
		}
		hops++
		if hops > MaxCNAMEHops {
			EmitDiag(ctx, in.DiagSink, 2, diagScopeCanon, startHost.String(),
				fmt.Sprintf("CNAME chain exceeded maximum %d hops at %s", MaxCNAMEHops, nextHost))
			return cnameTraceResult{
				hardErr: domi18n.EF(ErrCanonicalizeFailed, domi18n.KeyUCInvCanonCNAMEHops,
					domi18n.BoundStr("host", startHost.String()), domi18n.Int("limit", MaxCNAMEHops)),
				stop: true,
			}
		}
		allHopsPermitted = allHopsPermitted && permitted.Permits(cur.String(), nextHost.String())
		visited[nextHost.String()] = true
		cur = nextHost
	}
	return decideCNAMEPermission(ctx, in, startHost, cur, hops, allHopsPermitted, permitted)
}

func handleCNAMELookupErr(ctx context.Context, in CanonicalizeInput, start, cur string, hops int, err error) cnameTraceResult {
	if ctx.Err() != nil {
		return cnameTraceResult{hardErr: ctx.Err(), stop: true}
	}
	if errors.Is(err, ports.ErrNotFound) {
		if hops > 0 {
			EmitDiag(ctx, in.DiagSink, 2, diagScopeCanon, start,
				fmt.Sprintf("dangling CNAME target %s not found; continuing suffix search", cur))
		}
		return cnameTraceResult{found: false}
	}
	if errors.Is(err, ports.ErrLimitExceeded) {
		EmitDiag(ctx, in.DiagSink, 2, diagScopeCanon, start,
			fmt.Sprintf("resolver reported CNAME loop or hop limit at %s", cur))
		return cnameTraceResult{
			hardErr: domi18n.WrapS(ErrCanonicalizeFailed, err, domi18n.KeyUCInvCanonCNAMECycle,
				domi18n.BoundStr("host", start), domi18n.BoundStr("target", cur)),
			stop: true,
		}
	}
	return cnameTraceResult{hardErr: wrapDNSLookupError(in, start, err), stop: isHardDNSError(err)}
}

func decideCNAMEPermission(
	ctx context.Context,
	in CanonicalizeInput,
	startHost, finalHost netaddr.CanonicalHost,
	hops int,
	allHopsPermitted bool,
	permitted option.CanonicalizePermittedCNAMEs,
) cnameTraceResult {
	if hops == 0 {
		return cnameTraceResult{finalHost: startHost, rewritten: false, found: true}
	}
	if allHopsPermitted || permitted.Permits(startHost.String(), finalHost.String()) {
		EmitDiag(ctx, in.DiagSink, 2, diagScopeCanon, startHost.String(),
			fmt.Sprintf("permitted CNAME chain %s -> %s (%d hop(s))", startHost, finalHost, hops))
		return cnameTraceResult{finalHost: finalHost, rewritten: true, found: true}
	}
	EmitDiag(ctx, in.DiagSink, 2, diagScopeCanon, startHost.String(),
		fmt.Sprintf("CNAME %s -> %s not permitted by CanonicalizePermittedCNAMEs; keeping original", startHost, finalHost))
	return cnameTraceResult{finalHost: startHost, rewritten: false, found: true}
}

func parseCanonicalDNSTarget(raw, startHost string) (netaddr.CanonicalHost, error) {
	trimmed := strings.TrimSuffix(strings.TrimSpace(raw), ".")
	ch, err := netaddr.ParseCanonicalHost(trimmed)
	if err != nil {
		return ZeroVal[netaddr.CanonicalHost](), domi18n.WrapS(ErrCanonicalizeFailed, err, domi18n.KeyUCInvCanonInvalidTarget,
			domi18n.BoundStr("target", raw), domi18n.BoundStr("host", startHost))
	}
	if !ch.IsDNS() {
		return ZeroVal[netaddr.CanonicalHost](), domi18n.EF(ErrCanonicalizeFailed, domi18n.KeyUCInvCanonInvalidTarget,
			domi18n.BoundStr("target", raw), domi18n.BoundStr("host", startHost))
	}
	return ch, nil
}

func wrapDNSLookupError(_ CanonicalizeInput, host string, err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return domi18n.WrapS(ErrCanonicalizeFailed, err, domi18n.KeyUCInvCanonBudgetExceeded, domi18n.BoundStr("host", host))
	}
	if errors.Is(err, ports.ErrLimitExceeded) {
		return domi18n.WrapS(ErrCanonicalizeFailed, err, domi18n.KeyUCInvCanonCNAMEHops, domi18n.BoundStr("host", host), domi18n.Int("limit", MaxCNAMEHops))
	}
	return domi18n.WrapS(ErrCanonicalizeFailed, err, domi18n.KeyUCInvCanonLookupFailed, domi18n.BoundStr("host", host))
}

func isHardDNSError(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ports.ErrLimitExceeded)
}

func handleCanonicalizeFailure(ctx context.Context, in CanonicalizeInput, host string, failErr error) (CanonicalizeOutcome, error) {
	if ctx.Err() != nil {
		return CanonicalizeOutcome{}, ctx.Err()
	}
	if in.Policy.CanonicalizeFallbackLocal() {
		EmitDiag(ctx, in.DiagSink, 2, diagScopeCanon, host,
			"canonicalization did not resolve; falling back to local hostname (CanonicalizeFallbackLocal=yes)")
		return CanonicalizeOutcome{NeedsPass2: true}, nil
	}
	EmitDiag(ctx, in.DiagSink, 1, diagScopeCanon, host,
		"canonicalization failed with CanonicalizeFallbackLocal=no; aborting target resolution")
	if failErr != nil {
		return CanonicalizeOutcome{}, failErr
	}
	return CanonicalizeOutcome{}, domi18n.EF(ErrCanonicalizeFailed, domi18n.KeyUCInvCanonLookupFailed, domi18n.BoundStr("host", host))
}
