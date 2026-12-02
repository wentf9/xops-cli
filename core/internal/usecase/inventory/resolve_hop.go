package inventory

import (
	"context"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/targetparse"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

const diagScopeResolve = "usecase.inventory.resolve"

type pass2CanonicalResult struct {
	policy     option.EffectivePolicy
	frozenHost algebraic.Option[netaddr.CanonicalHost]
	frozenEP   algebraic.Option[netaddr.Endpoint]
	canonHost  algebraic.Option[netaddr.CanonicalHost]
}

func (s *Service) resolveHopRecursive(ctx context.Context, st *resolveState, pt targetparse.ParsedTarget, cliOpts option.OptionLayer, explicitOrigin algebraic.Option[option.OriginKind], explicitAuth inventory.AuthMethod, depth int, preferOpenSSH bool) (z resolvedLeafMeta, err error) {
	if err = ctx.Err(); err != nil {
		return z, err
	}
	if depth > st.maxJumpDepth {
		return z, domi18n.WrapS(ErrProxyJumpDepthExceeded, inventory.ErrProxyJumpDepthExceeded, domi18n.KeyUCInvProxyDepthLimit, domi18n.Int("depth", depth), domi18n.Int("limit", st.maxJumpDepth))
	}
	hopIn, err := s.resolveHopInputs(ctx, st, pt, cliOpts, explicitOrigin, explicitAuth, depth, preferOpenSSH)
	if err != nil {
		return z, err
	}
	invresolve.EmitDiag(ctx, s.diagSink, 3, diagScopeResolve, hopIn.origHost.String(),
		fmt.Sprintf("resolved target origin=%s depth=%d allow_full_adhoc=%t", hopIn.origin.Kind(), depth, st.allowFullAdHocTier4))
	resolveOpts := option.PolicyResolveOptions{AllowFullAdHocTier4: st.allowFullAdHocTier4}
	pass1Policy, err := option.ResolveEffectivePolicyWithOriginalHostOptions(
		hopIn.origin.Kind(), hopIn.origHost, hopIn.defaultPort, hopIn.t1, hopIn.t2, s.globalOptions, hopIn.t4, resolveOpts,
	)
	if err != nil {
		return z, err
	}
	p2, err := s.applyCanonicalizationPass2(ctx, st, hopIn, pass1Policy, resolveOpts, depth)
	if err != nil {
		return z, err
	}
	effUser, hopAuth, priv, privRef, err := s.resolveScopedHopAuth(ctx, hopIn, pass1Policy, p2.policy, p2.canonHost, depth)
	if err != nil {
		return z, err
	}
	aliasKey, epKey := hopIn.origin.Kind().String()+":node:"+hopIn.nodeLabel, "ep:"+p2.policy.Endpoint().String()
	if st.activeStack[aliasKey] || st.activeStack[epKey] {
		return z, domi18n.WrapS(ErrProxyJumpCycle, inventory.ErrProxyJumpCycle, domi18n.KeyUCInvHopCycleDetail, domi18n.BoundStr("target", hopIn.origHost.String()), domi18n.BoundStr("key", p2.policy.Endpoint().String()))
	}
	st.activeStack[aliasKey], st.activeStack[epKey] = true, true
	defer func() { delete(st.activeStack, aliasKey); delete(st.activeStack, epKey) }()
	if err = s.expandUpstreamJumps(ctx, st, p2.policy.Proxy(), depth, hopIn.origin.Kind() == option.OriginOpenSSHVirtual); err != nil {
		return z, err
	}
	if err = s.appendResolvedHop(st, hopIn.nodeLabel, effUser, hopAuth, p2.policy, depth > 0, p2.frozenHost, p2.frozenEP); err != nil {
		return z, err
	}
	if depth == 0 && st.probeDNSAddress && p2.frozenEP.IsNone() {
		st.dnsBudget.ProbeAddress(ctx, func(probeCtx context.Context) {
			st.trace = resolver.ProbeDNSAddress(probeCtx, resolver.NewDNSAdapter(s.dnsResolver), p2.policy.Endpoint().Host(), p2.policy.AddressFamily(), st.trace)
		})
	}
	return resolvedLeafMeta{
		nodeLabel: hopIn.nodeLabel, origin: hopIn.origin, aliases: hopIn.aliases, tags: hopIn.tags,
		hostID: hopIn.hostID, hostAliases: hopIn.hostAliases, hostTags: hopIn.hostTags,
		nodeExecution: hopIn.nodeExecution,
		privilege:     priv, privilegePasswordRef: privRef, policy: p2.policy,
	}, nil
}

// resolveScopedHopAuth 在策略求解与 Pass-2 规范化之后执行两段精确 INV-E2 凭据作用域不变量守卫：
//   - Pass-1 基线校验：确认 CLI (-o HostName / -p / -l / user@) 未将托管节点重定向至不同端点或用户；
//   - Pass-2 基线校验：允许未受 CLI Canonicalize* 篡改的 OriginOpenSSHDerived 合法 DNS 规范化，严禁端口/用户漂移或 CLI Canonicalize* 劫持；
//   - 即使调用方提供 ExplicitAuth != nil，作用域偏离时亦强制剥离 PrivilegePasswordRef 与持久化提权配置，杜绝跨主机泄露。
func (s *Service) resolveScopedHopAuth(
	ctx context.Context,
	hopIn resolvedHopInputs,
	pass1Policy, finalPolicy option.EffectivePolicy,
	canonHost algebraic.Option[netaddr.CanonicalHost],
	depth int,
) (option.Username, inventory.AuthMethod, algebraic.Option[inventory.PrivilegePolicy], algebraic.Option[secret.Ref], error) {
	effUser, err := invresolve.ResolveHopUsername(finalPolicy, s.env)
	if err != nil {
		return invresolve.ZeroVal[option.Username](), nil, hopIn.privilege, hopIn.privilegePasswordRef, err
	}
	binding, isManaged := hopIn.managedBinding.Get()
	scopeOK := !isManaged || invresolve.ManagedCredentialScopeMatches(binding.endpoint, binding.user, pass1Policy, finalPolicy, effUser, canonHost, hopIn.cliOpts, s.hasDNSOverride)
	if isManaged && !scopeOK {
		invresolve.EmitDiag(ctx, s.diagSink, 1, diagScopeResolve, hopIn.nodeLabel,
			"stripped managed credentials: resolved endpoint or user diverged from managed host/identity (INV-E2)")
		auth, aErr := invresolve.CompileHopAuth(finalPolicy, effUser, s.env, hopIn.auth)
		return effUser, auth, algebraic.None[inventory.PrivilegePolicy](), algebraic.None[secret.Ref](), aErr
	}
	if hopIn.auth != nil || !isManaged {
		auth, aErr := invresolve.CompileHopAuth(finalPolicy, effUser, s.env, hopIn.auth)
		return effUser, auth, hopIn.privilege, hopIn.privilegePasswordRef, aErr
	}
	auth, aErr := invresolve.CompileManagedHopAuth(finalPolicy, effUser, s.env, binding.auth, hopIn.cliOpts, depth)
	return effUser, auth, hopIn.privilege, hopIn.privilegePasswordRef, aErr
}

// applyCanonicalizationPass2 在满足 ADR-019 E1 资格条件时执行共享 5s 预算的 DNS 规范化、
// CanonicalPass=true 的 Pass-2 Tier-4 选项重算与不可变规范终点冻结（OriginManaged 与非授权路径 0 DNS 调用）。
func (s *Service) applyCanonicalizationPass2(
	ctx context.Context,
	st *resolveState,
	hopIn resolvedHopInputs,
	pass1Policy option.EffectivePolicy,
	resolveOpts option.PolicyResolveOptions,
	depth int,
) (pass2CanonicalResult, error) {
	canonRes, err := invresolve.CanonicalizeHopHost(ctx, invresolve.CanonicalizeInput{
		AllowDNSResolve:     st.allowDNSResolve,
		AllowFullAdHocTier4: st.allowFullAdHocTier4,
		Origin:              hopIn.origin.Kind(),
		OrigHost:            hopIn.origHost,
		Policy:              pass1Policy,
		Resolver:            resolver.NewDNSAdapter(s.dnsResolver),
		Budget:              st.dnsBudget,
		DiagSink:            s.diagSink,
	})
	if err != nil || !canonRes.NeedsPass2 {
		return pass2CanonicalResult{policy: pass1Policy}, err
	}
	if depth == 0 && canonRes.Canonicalized {
		if ch, ok := canonRes.CanonicalHost.Get(); ok {
			st.trace = resolver.AppendCanonicalDNSTrace(
				st.trace, canonRes.ViaCNAME, canonRes.DNSSource, canonRes.DNSServer, canonRes.MatchedRoute,
				pass1Policy.Endpoint().Host().String(), ch.String(), canonRes.ResolvedAddrs,
			)
		}
	}
	pass2EP, err := invresolve.Pass2CanonicalEndpoint(pass1Policy, canonRes)
	if err != nil {
		return pass2CanonicalResult{}, err
	}
	t4Pass2 := hopIn.t4
	if s.openSSH != nil {
		t4Pass2, err = ports.ResolveTier4WithOptions(ctx, s.openSSH, hopIn.t4Host, algebraic.Some(pass2EP), ports.Tier4ResolveOptions{
			CanonicalPass: true,
			User:          hopIn.t1.Compose(hopIn.t2).Compose(s.globalOptions).User(),
		})
		if err != nil {
			return pass2CanonicalResult{}, err
		}
		invresolve.EmitDiag(ctx, s.diagSink, 2, diagScopeResolve, hopIn.t4Host.String(),
			fmt.Sprintf("re-evaluated Tier-4 config with CanonicalPass=true for endpoint=%s", pass2EP))
	}
	t1Pass2, err := invresolve.PreparePass2Tier1(hopIn.t1, hopIn.t2, hopIn.t4, s.globalOptions, t4Pass2, canonRes)
	if err != nil {
		return pass2CanonicalResult{}, err
	}
	finalPolicy := pass1Policy
	if s.openSSH != nil || canonRes.Canonicalized {
		finalPolicy, err = option.ResolveEffectivePolicyWithOriginalHostOptions(
			hopIn.origin.Kind(), hopIn.origHost, hopIn.defaultPort, t1Pass2, hopIn.t2, s.globalOptions, t4Pass2, resolveOpts,
		)
		if err != nil {
			return pass2CanonicalResult{}, err
		}
	}
	return s.finalizePass2Canonical(ctx, hopIn, pass1Policy, finalPolicy, canonRes, resolveOpts)
}

func (s *Service) finalizePass2Canonical(
	ctx context.Context,
	hopIn resolvedHopInputs,
	pass1Policy, finalPolicy option.EffectivePolicy,
	canonRes invresolve.CanonicalizeOutcome,
	resolveOpts option.PolicyResolveOptions,
) (pass2CanonicalResult, error) {
	frozenHost, frozenEP := invresolve.BuildFrozenCanonical(canonRes, finalPolicy)
	ch, hasCH := canonRes.CanonicalHost.Get()
	if !canonRes.Canonicalized || !hasCH ||
		!finalPolicy.Endpoint().Host().Equal(ch) || frozenEP.IsSome() {
		return pass2CanonicalResult{
			policy:     finalPolicy,
			frozenHost: frozenHost,
			frozenEP:   frozenEP,
			canonHost:  canonRes.CanonicalHost,
		}, nil
	}
	// Pass-2 收紧 AddressFamily 导致规范主机无合规 IP 时，严禁带着 ResolvedEndpoint=None 封入 PlanDigest（防两步审批 DNS 重绑定）。
	if !finalPolicy.CanonicalizeFallbackLocal() {
		return pass2CanonicalResult{}, domi18n.EF(ErrCanonicalizeFailed, domi18n.KeyUCInvCanonLookupFailed, domi18n.BoundStr("host", ch.String()))
	}
	invresolve.EmitDiag(ctx, s.diagSink, 2, diagScopeResolve, hopIn.origHost.String(),
		"Pass-2 AddressFamily matched no resolved IP for canonical host; falling back to local hostname")
	fbPolicy, fbErr := s.resolvePass2LocalFallback(ctx, hopIn, pass1Policy, resolveOpts)
	return pass2CanonicalResult{policy: fbPolicy}, fbErr
}

func (s *Service) resolvePass2LocalFallback(
	ctx context.Context,
	hopIn resolvedHopInputs,
	pass1Policy option.EffectivePolicy,
	resolveOpts option.PolicyResolveOptions,
) (option.EffectivePolicy, error) {
	t4FB := hopIn.t4
	if s.openSSH != nil {
		var err error
		t4FB, err = ports.ResolveTier4WithOptions(ctx, s.openSSH, hopIn.t4Host, algebraic.Some(pass1Policy.Endpoint()), ports.Tier4ResolveOptions{
			CanonicalPass: true,
			User:          hopIn.t1.Compose(hopIn.t2).Compose(s.globalOptions).User(),
		})
		if err != nil {
			return invresolve.ZeroVal[option.EffectivePolicy](), err
		}
	}
	return option.ResolveEffectivePolicyWithOriginalHostOptions(
		hopIn.origin.Kind(), hopIn.origHost, hopIn.defaultPort, hopIn.t1, hopIn.t2, s.globalOptions, t4FB, resolveOpts,
	)
}

func (s *Service) resolveHopInputs(ctx context.Context, st *resolveState, pt targetparse.ParsedTarget, cliOpts option.OptionLayer, explicitOrigin algebraic.Option[option.OriginKind], explicitAuth inventory.AuthMethod, depth int, preferOpenSSH bool) (resolvedHopInputs, error) {
	vh, foundVH := st.virtualIndex[pt.OrigHost.String()]
	probeLayer := cliOpts.Compose(pt.InlineLayer())
	preMatch, hasPreMatch, err := s.preMatchOpenSSHIfPreferred(ctx, pt.OrigHost, probeLayer, explicitOrigin, preferOpenSSH, foundVH)
	if err != nil {
		return resolvedHopInputs{}, err
	}
	if !preferOpenSSH || explicitOrigin.IsSome() || (!foundVH && !preMatch.MatchedExplicitHost()) {
		if managed, ok, mErr := s.tryResolveManagedHop(ctx, st, pt, cliOpts, explicitOrigin, explicitAuth, depth); mErr != nil || ok {
			return managed, mErr
		}
	}
	return s.buildNonManagedHopInputs(ctx, st, pt, cliOpts, explicitOrigin, explicitAuth, depth, vh, foundVH, preMatch, hasPreMatch, probeLayer)
}

func (s *Service) preMatchOpenSSHIfPreferred(
	ctx context.Context,
	origHost option.OriginalHostSpec,
	probeLayer option.OptionLayer,
	explicitOrigin algebraic.Option[option.OriginKind],
	preferOpenSSH, foundVH bool,
) (ports.OpenSSHMatchResult, bool, error) {
	if !preferOpenSSH || explicitOrigin.IsSome() || foundVH || s.openSSH == nil {
		return invresolve.ZeroVal[ports.OpenSSHMatchResult](), false, nil
	}
	m, err := s.resolveHopTier4Match(ctx, origHost, origHost, option.OriginOpenSSHVirtual, probeLayer)
	return m, err == nil, err
}

func (s *Service) buildNonManagedHopInputs(
	ctx context.Context,
	st *resolveState,
	pt targetparse.ParsedTarget,
	cliOpts option.OptionLayer,
	explicitOrigin algebraic.Option[option.OriginKind],
	explicitAuth inventory.AuthMethod,
	depth int,
	vh ports.OpenSSHVirtualHost,
	foundVH bool,
	preMatch ports.OpenSSHMatchResult,
	hasPreMatch bool,
	probeLayer option.OptionLayer,
) (resolvedHopInputs, error) {
	originKind := explicitOrigin.OrElse(invresolve.PickIf(foundVH || preMatch.MatchedExplicitHost(), option.OriginOpenSSHVirtual, option.OriginAdHoc))
	t4Match := preMatch
	if !hasPreMatch {
		var err error
		if t4Match, err = s.resolveHopTier4Match(ctx, pt.OrigHost, pt.OrigHost, originKind, probeLayer); err != nil {
			return resolvedHopInputs{}, err
		}
	}
	t4 := t4Match.Layer()
	originKind = s.classifyOpenSSHOrAdHocOrigin(ctx, st, pt.OrigHost, explicitOrigin, originKind, t4Match)
	sourceFile := invresolve.PickIf(t4Match.SourceFile() != "", t4Match.SourceFile(), invresolve.PickIf(foundVH, vh.SourceFile(), ""))
	if originKind == option.OriginOpenSSHVirtual && depth == 0 {
		mk := invresolve.PickIf(foundVH || t4Match.MatchedLiteralAlias(), domdns.MatchOpenSSHLiteral, domdns.MatchOpenSSHPattern)
		st.trace = resolver.AppendTraceStep(st.trace, domdns.TraceStepSpec{
			Tier: domdns.TierOpenSSH, MatchKind: mk, Input: pt.OrigHost.String(),
			Resolved: pt.OrigHost.String(), Detail: t4Match.MatchedPattern(),
		})
	}
	nodeOrigin, err := invresolve.BuildNodeOrigin(originKind, pt.OrigHost, sourceFile)
	if err != nil {
		return resolvedHopInputs{}, err
	}
	return resolvedHopInputs{
		nodeLabel: targetparse.NormalizeNonPersistedNodeLabel(pt.OrigHost), origHost: pt.OrigHost, t4Host: pt.OrigHost, origin: nodeOrigin,
		nodeExecution: algebraic.None[execution.LaunchProfile](), defaultPort: netaddr.DefaultSSHPort,
		t1: invresolve.BuildHopTier1(pt, cliOpts, st.cliJumpPolicy, st.cliJumpAuthFallback, originKind, depth),
		t2: option.UnsetOptionLayer(), t4: t4, cliOpts: cliOpts, auth: explicitAuth,
	}, nil
}

func (s *Service) classifyOpenSSHOrAdHocOrigin(
	ctx context.Context,
	st *resolveState,
	origHost option.OriginalHostSpec,
	explicitOrigin algebraic.Option[option.OriginKind],
	originKind option.OriginKind,
	t4Match ports.OpenSSHMatchResult,
) option.OriginKind {
	if explicitOrigin.IsSome() || originKind != option.OriginAdHoc {
		return originKind
	}
	// 严格按 Pass-1 正向非全通配模式升级为 OriginOpenSSHVirtual，绝不因 Host * 的 HostName 误提升（ADR-019 E2）。
	if t4Match.MatchedExplicitHost() {
		return option.OriginOpenSSHVirtual
	}
	if _, isCanon := origHost.CanonicalHost(); !isCanon && t4Match.Layer().HostName().IsSome() {
		if st.allowFullAdHocTier4 {
			return option.OriginOpenSSHVirtual
		}
		invresolve.EmitDiag(ctx, s.diagSink, 2, diagScopeResolve, origHost.String(),
			"blocked implicit OriginAdHoc upgrade to OriginOpenSSHVirtual (AllowFullAdHocTier4=false)")
	}
	return originKind
}

func (s *Service) tryResolveManagedHop(ctx context.Context, st *resolveState, pt targetparse.ParsedTarget, cliOpts option.OptionLayer, explicitOrigin algebraic.Option[option.OriginKind], explicitAuth inventory.AuthMethod, depth int) (resolvedHopInputs, bool, error) {
	exp, hasExp := explicitOrigin.Get()
	if hasExp && exp != option.OriginManaged && exp != option.OriginOpenSSHDerived {
		return resolvedHopInputs{}, false, nil
	}
	match, found, err := st.managedIndex.LookupTarget(invresolve.ManagedTargetQuery{
		Parsed:         pt,
		CLIOptions:     cliOpts,
		ExplicitOrigin: explicitOrigin,
	})
	if err != nil || !found {
		return resolvedHopInputs{}, false, err
	}
	if depth == 0 && match.MatchKind.IsValid() {
		st.trace = resolver.AppendTraceStep(st.trace, domdns.TraceStepSpec{
			Tier: domdns.TierManaged, MatchKind: match.MatchKind,
			Input: pt.OrigHost.String(), Resolved: match.Node.ID().String(),
		})
	}
	return s.buildManagedHopInputs(ctx, st, pt, cliOpts, explicitAuth, depth, match.Node, match.Host, match.Identity)
}

func (s *Service) buildManagedHopInputs(ctx context.Context, st *resolveState, pt targetparse.ParsedTarget, cliOpts option.OptionLayer, explicitAuth inventory.AuthMethod, depth int, node inventory.Node, host inventory.Host, ident inventory.Identity) (resolvedHopInputs, bool, error) {
	hn, err := option.HostNameSpecFromHost(host.Endpoint().Host())
	if err != nil {
		return resolvedHopInputs{}, false, err
	}
	canonOrigHost, err := option.ParseManagedOriginalHost(node.ID().String())
	if err != nil {
		return resolvedHopInputs{}, false, err
	}
	origin := node.Origin()
	t2 := option.UnsetOptionLayer().WithHostName(hn).WithPort(host.Endpoint().Port()).WithUser(ident.User()).WithProxyRoute(node.Proxy()).Compose(node.Options())
	t1 := invresolve.BuildHopTier1(pt, cliOpts, st.cliJumpPolicy, st.cliJumpAuthFallback, origin.Kind(), depth)
	t4Host := canonOrigHost
	if derived, ok := origin.(*inventory.OriginOpenSSHDerived); ok && derived.IsValid() {
		if spec, pErr := option.ParseOriginalHost(derived.BaseAlias()); pErr == nil {
			t4Host = spec
		}
	}
	t4Match, err := s.resolveHopTier4Match(ctx, t4Host, canonOrigHost, origin.Kind(), t1.Compose(t2))
	if err != nil {
		return resolvedHopInputs{}, false, err
	}
	return resolvedHopInputs{
		nodeLabel: node.ID().String(), origHost: canonOrigHost, t4Host: t4Host, origin: origin,
		aliases: node.Aliases(), tags: node.Tags(),
		hostID: algebraic.Some(host.ID()), hostAliases: host.Aliases(), hostTags: host.Tags(),
		nodeExecution: node.Execution(),
		privilege:     node.Privilege(), privilegePasswordRef: node.PrivilegePasswordRef(),
		defaultPort: host.Endpoint().Port(), t1: t1, t2: t2, t4: t4Match.Layer(), cliOpts: cliOpts, auth: explicitAuth,
		managedBinding: algebraic.Some(managedAuthBinding{endpoint: host.Endpoint(), user: ident.User(), auth: ident.Auth()}),
	}, true, nil
}

func (s *Service) resolveHopTier4Match(ctx context.Context, t4Host, expandHost option.OriginalHostSpec, originKind option.OriginKind, probeLayer option.OptionLayer) (ports.OpenSSHMatchResult, error) {
	if s.openSSH == nil {
		return ports.NewOpenSSHMatchResult(ports.OpenSSHMatchResultSpec{Layer: option.UnsetOptionLayer()})
	}
	merged := probeLayer.Compose(s.globalOptions)
	candEP := invresolve.DeriveTier4CandidateEndpoint(expandHost, originKind, merged)
	return ports.ResolveTier4Match(ctx, s.openSSH, t4Host, candEP, ports.Tier4ResolveOptions{
		CanonicalPass: false,
		User:          merged.User(),
	})
}

func (s *Service) expandUpstreamJumps(ctx context.Context, st *resolveState, route option.ProxyRoute, depth int, preferOpenSSH bool) error {
	switch v := route.(type) {
	case nil, *option.ProxyUnset, *option.ProxyDisabled, *option.ProxyCommandSpec:
		return nil
	case *option.ProxyJumpChain:
		if !v.IsValid() {
			return domi18n.EF(ErrInvalidTarget, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ProxyJumpChain"))
		}
		hops := v.Hops().Slice()
		lastParsed, err := targetparse.ParseHopSpec(hops[len(hops)-1], ErrInvalidTarget)
		if err != nil {
			return err
		}
		upstreamCLI, err := invresolve.BuildPrefixJumpLayer(hops[:len(hops)-1])
		if err != nil {
			return err
		}
		_, err = s.resolveHopRecursive(ctx, st, lastParsed, upstreamCLI, algebraic.None[option.OriginKind](), nil, depth+1, preferOpenSSH)
		return err
	default:
		return domi18n.EF(ErrInvalidTarget, domi18n.KeyCommonUnsupportedVariant, domi18n.Str("type", "ProxyRoute"))
	}
}

func (s *Service) appendResolvedHop(
	st *resolveState,
	nodeLabel string,
	user option.Username,
	auth inventory.AuthMethod,
	policy option.EffectivePolicy,
	isIntermediate bool,
	frozenHost algebraic.Option[netaddr.CanonicalHost],
	frozenEP algebraic.Option[netaddr.Endpoint],
) error {
	if len(st.hops) >= maxPlanHops {
		return domi18n.WrapS(ErrProxyJumpDepthExceeded, inventory.ErrProxyJumpDepthExceeded, domi18n.KeyUCInvPlanHopsLimit, domi18n.Int("count", len(st.hops)+1), domi18n.Int("limit", maxPlanHops))
	}
	buildHop := invresolve.PickIf(isIntermediate, plan.NewIntermediateHopSpecFromAuth, plan.NewHopSpecFromAuth)
	hopSpec, err := buildHop(uint32(len(st.hops)), nodeLabel, user, auth, policy)
	if err == nil && (frozenHost.IsSome() || frozenEP.IsSome()) {
		hopSpec, err = hopSpec.WithFrozenCanonical(frozenHost, frozenEP)
	}
	if err == nil {
		st.hops = append(st.hops, hopSpec)
	}
	return err
}
