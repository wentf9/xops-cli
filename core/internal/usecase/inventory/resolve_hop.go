package inventory

import (
	"context"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/targetparse"
	"github.com/wentf9/xops-cli/core/ports"
)

const diagScopeResolve = "usecase.inventory.resolve"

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
	invresolve.EmitDiag(ctx, s.diagSink, 3, diagScopeResolve, pt.OrigHost.String(),
		fmt.Sprintf("resolved target origin=%s depth=%d allow_full_adhoc=%t", hopIn.origin.Kind(), depth, st.allowFullAdHocTier4))
	resolveOpts := option.PolicyResolveOptions{AllowFullAdHocTier4: st.allowFullAdHocTier4}
	policy, err := option.ResolveEffectivePolicyWithOriginalHostOptions(
		hopIn.origin.Kind(), pt.OrigHost, hopIn.defaultPort, hopIn.t1, hopIn.t2, s.globalOptions, hopIn.t4, resolveOpts,
	)
	if err != nil {
		return z, err
	}
	policy, frozenHost, frozenEP, err := s.applyCanonicalizationPass2(ctx, st, pt, hopIn, policy, resolveOpts)
	if err != nil {
		return z, err
	}
	aliasKey, epKey := hopIn.origin.Kind().String()+":node:"+hopIn.nodeLabel, "ep:"+policy.Endpoint().String()
	if st.activeStack[aliasKey] || st.activeStack[epKey] {
		return z, domi18n.WrapS(ErrProxyJumpCycle, inventory.ErrProxyJumpCycle, domi18n.KeyUCInvHopCycleDetail, domi18n.BoundStr("target", pt.OrigHost.String()), domi18n.BoundStr("key", policy.Endpoint().String()))
	}
	st.activeStack[aliasKey], st.activeStack[epKey] = true, true
	defer func() { delete(st.activeStack, aliasKey); delete(st.activeStack, epKey) }()
	if err = s.expandUpstreamJumps(ctx, st, policy.Proxy(), depth, hopIn.origin.Kind() == option.OriginOpenSSHVirtual); err != nil {
		return z, err
	}
	if err = s.appendResolvedHop(st, hopIn.nodeLabel, policy, hopIn.auth, depth > 0, frozenHost, frozenEP); err != nil {
		return z, err
	}
	return resolvedLeafMeta{
		nodeLabel: hopIn.nodeLabel, origin: hopIn.origin, tags: hopIn.tags, nodeExecution: hopIn.nodeExecution,
		privilege: hopIn.privilege, privilegePasswordRef: hopIn.privilegePasswordRef, policy: policy,
	}, nil
}

// applyCanonicalizationPass2 在满足 ADR-019 E1 资格条件时执行共享 5s 预算的 DNS 规范化、
// CanonicalPass=true 的 Pass-2 Tier-4 选项重算与不可变规范终点冻结（OriginManaged 与非授权路径 0 DNS 调用）。
func (s *Service) applyCanonicalizationPass2(
	ctx context.Context,
	st *resolveState,
	pt targetparse.ParsedTarget,
	hopIn resolvedHopInputs,
	pass1Policy option.EffectivePolicy,
	resolveOpts option.PolicyResolveOptions,
) (option.EffectivePolicy, algebraic.Option[netaddr.CanonicalHost], algebraic.Option[netaddr.Endpoint], error) {
	noneH := algebraic.None[netaddr.CanonicalHost]()
	noneEP := algebraic.None[netaddr.Endpoint]()
	canonRes, err := invresolve.CanonicalizeHopHost(ctx, invresolve.CanonicalizeInput{
		AllowDNSResolve:     st.allowDNSResolve,
		AllowFullAdHocTier4: st.allowFullAdHocTier4,
		Origin:              hopIn.origin.Kind(),
		OrigHost:            pt.OrigHost,
		Policy:              pass1Policy,
		Resolver:            s.canonicalResolver,
		Budget:              st.dnsBudget,
		DiagSink:            s.diagSink,
	})
	if err != nil || !canonRes.NeedsPass2 {
		return pass1Policy, noneH, noneEP, err
	}
	pass2EP, err := pass2CanonicalEndpoint(pass1Policy, canonRes)
	if err != nil {
		return invresolve.ZeroVal[option.EffectivePolicy](), noneH, noneEP, err
	}
	t4Pass2 := hopIn.t4
	if s.openSSH != nil {
		t4Pass2, err = ports.ResolveTier4WithOptions(ctx, s.openSSH, pt.OrigHost, algebraic.Some(pass2EP), ports.Tier4ResolveOptions{CanonicalPass: true})
		if err != nil {
			return invresolve.ZeroVal[option.EffectivePolicy](), noneH, noneEP, err
		}
		invresolve.EmitDiag(ctx, s.diagSink, 2, diagScopeResolve, pt.OrigHost.String(),
			fmt.Sprintf("re-evaluated Tier-4 config with CanonicalPass=true for endpoint=%s", pass2EP))
	}
	t1Pass2, err := preparePass2Tier1(hopIn, s.globalOptions, t4Pass2, canonRes)
	if err != nil {
		return invresolve.ZeroVal[option.EffectivePolicy](), noneH, noneEP, err
	}
	finalPolicy := pass1Policy
	if s.openSSH != nil || canonRes.Canonicalized {
		finalPolicy, err = option.ResolveEffectivePolicyWithOriginalHostOptions(
			hopIn.origin.Kind(), pt.OrigHost, hopIn.defaultPort, t1Pass2, hopIn.t2, s.globalOptions, t4Pass2, resolveOpts,
		)
		if err != nil {
			return invresolve.ZeroVal[option.EffectivePolicy](), noneH, noneEP, err
		}
	}
	return s.finalizePass2Canonical(ctx, pt, hopIn, pass1Policy, finalPolicy, canonRes, resolveOpts)
}

func (s *Service) finalizePass2Canonical(
	ctx context.Context,
	pt targetparse.ParsedTarget,
	hopIn resolvedHopInputs,
	pass1Policy, finalPolicy option.EffectivePolicy,
	canonRes invresolve.CanonicalizeOutcome,
	resolveOpts option.PolicyResolveOptions,
) (option.EffectivePolicy, algebraic.Option[netaddr.CanonicalHost], algebraic.Option[netaddr.Endpoint], error) {
	noneH := algebraic.None[netaddr.CanonicalHost]()
	noneEP := algebraic.None[netaddr.Endpoint]()
	frozenHost, frozenEP := invresolve.BuildFrozenCanonical(canonRes, finalPolicy)
	ch, hasCH := canonRes.CanonicalHost.Get()
	if !canonRes.Canonicalized || !hasCH || finalPolicy.Origin() == option.OriginManaged ||
		!finalPolicy.Endpoint().Host().Equal(ch) || frozenEP.IsSome() {
		return finalPolicy, frozenHost, frozenEP, nil
	}
	// Pass-2 收紧 AddressFamily 导致规范主机无合规 IP 时，严禁带着 ResolvedEndpoint=None 封入 PlanDigest（防两步审批 DNS 重绑定）。
	if !finalPolicy.CanonicalizeFallbackLocal() {
		return invresolve.ZeroVal[option.EffectivePolicy](), noneH, noneEP,
			domi18n.EF(ErrCanonicalizeFailed, domi18n.KeyUCInvCanonLookupFailed, domi18n.BoundStr("host", ch.String()))
	}
	invresolve.EmitDiag(ctx, s.diagSink, 2, diagScopeResolve, pt.OrigHost.String(),
		"Pass-2 AddressFamily matched no resolved IP for canonical host; falling back to local hostname")
	fbPolicy, fbErr := s.resolvePass2LocalFallback(ctx, pt, hopIn, pass1Policy, resolveOpts)
	return fbPolicy, noneH, noneEP, fbErr
}

func (s *Service) resolvePass2LocalFallback(
	ctx context.Context,
	pt targetparse.ParsedTarget,
	hopIn resolvedHopInputs,
	pass1Policy option.EffectivePolicy,
	resolveOpts option.PolicyResolveOptions,
) (option.EffectivePolicy, error) {
	t4FB := hopIn.t4
	if s.openSSH != nil {
		var err error
		t4FB, err = ports.ResolveTier4WithOptions(ctx, s.openSSH, pt.OrigHost, algebraic.Some(pass1Policy.Endpoint()), ports.Tier4ResolveOptions{CanonicalPass: true})
		if err != nil {
			return invresolve.ZeroVal[option.EffectivePolicy](), err
		}
	}
	return option.ResolveEffectivePolicyWithOriginalHostOptions(
		hopIn.origin.Kind(), pt.OrigHost, hopIn.defaultPort, hopIn.t1, hopIn.t2, s.globalOptions, t4FB, resolveOpts,
	)
}

func pass2CanonicalEndpoint(pass1Policy option.EffectivePolicy, canonRes invresolve.CanonicalizeOutcome) (netaddr.Endpoint, error) {
	pass2EP := pass1Policy.Endpoint()
	if !canonRes.Canonicalized {
		return pass2EP, nil
	}
	ch, ok := canonRes.CanonicalHost.Get()
	if !ok {
		return pass2EP, nil
	}
	return netaddr.NewEndpoint(ch, pass1Policy.Endpoint().Port())
}

// preparePass2Tier1 在 Pass-2 Tier-4 未新增或变更 HostName（或 Tier-1..3 已显式钉住 HostName）时
// 注入规范化主机名；当 Tier-1..3 未钉住且 Pass-2 `Match canonical` 显式改写 HostName 时放行 t4Pass2 生效。
func preparePass2Tier1(
	hopIn resolvedHopInputs,
	globalOpts option.OptionLayer,
	t4Pass2 option.OptionLayer,
	canonRes invresolve.CanonicalizeOutcome,
) (option.OptionLayer, error) {
	if !canonRes.Canonicalized {
		return hopIn.t1, nil
	}
	ch, ok := canonRes.CanonicalHost.Get()
	if !ok {
		return hopIn.t1, nil
	}
	tier1To3Pinned := hopIn.t1.HostName().IsSome() || hopIn.t2.HostName().IsSome() || globalOpts.HostName().IsSome()
	if !tier1To3Pinned && tier4Pass2ChangedHostName(hopIn.t4, t4Pass2) {
		return hopIn.t1, nil
	}
	canonHN, err := option.HostNameSpecFromHost(ch)
	if err != nil {
		return option.UnsetOptionLayer(), err
	}
	return hopIn.t1.WithHostName(canonHN), nil
}

func tier4Pass2ChangedHostName(t4Pass1, t4Pass2 option.OptionLayer) bool {
	hn2, has2 := t4Pass2.HostName().Get()
	if !has2 {
		return false
	}
	hn1, has1 := t4Pass1.HostName().Get()
	return !has1 || !hn1.Equal(hn2)
}

func (s *Service) resolveHopInputs(ctx context.Context, st *resolveState, pt targetparse.ParsedTarget, cliOpts option.OptionLayer, explicitOrigin algebraic.Option[option.OriginKind], explicitAuth inventory.AuthMethod, depth int, preferOpenSSH bool) (resolvedHopInputs, error) {
	vh, foundVH := st.virtualIndex[pt.OrigHost.String()]
	if !preferOpenSSH || explicitOrigin.IsSome() || !foundVH {
		if managed, ok, err := s.tryResolveManagedHop(ctx, st, pt, cliOpts, explicitOrigin, explicitAuth, depth); err != nil || ok {
			return managed, err
		}
	}
	originKind := explicitOrigin.OrElse(invresolve.PickIf(foundVH, option.OriginOpenSSHVirtual, option.OriginAdHoc))
	t4, err := s.resolveHopTier4(ctx, pt.OrigHost, originKind, cliOpts.Compose(pt.InlineLayer()))
	if err != nil {
		return resolvedHopInputs{}, err
	}
	if explicitOrigin.IsNone() && originKind == option.OriginAdHoc && t4.HostName().IsSome() {
		if _, isCanon := pt.OrigHost.CanonicalHost(); !isCanon {
			if st.allowFullAdHocTier4 {
				originKind = option.OriginOpenSSHVirtual
			} else {
				// ADR-019 E2：默认/MCP 路径（AllowFullAdHocTier4=false）严禁非规范 OriginAdHoc 隐式升级为 OpenSSHVirtual，
				// 阻断 Host * 将临时目标提权至 ProxyCommand / ForwardAgent / IdentityFile 完整 Tier-4。
				invresolve.EmitDiag(ctx, s.diagSink, 2, diagScopeResolve, pt.OrigHost.String(),
					"blocked implicit OriginAdHoc upgrade to OriginOpenSSHVirtual (AllowFullAdHocTier4=false)")
			}
		}
	}
	nodeOrigin, err := invresolve.BuildNodeOrigin(originKind, pt.OrigHost, vh, foundVH)
	if err != nil {
		return resolvedHopInputs{}, err
	}
	return resolvedHopInputs{
		nodeLabel: pt.OrigHost.String(), origin: nodeOrigin, nodeExecution: algebraic.None[execution.LaunchProfile](), defaultPort: netaddr.DefaultSSHPort,
		t1: invresolve.BuildHopTier1(pt, cliOpts, st.cliJumpPolicy, st.cliJumpAuthFallback, originKind, depth), t2: option.UnsetOptionLayer(), t4: t4, auth: explicitAuth,
	}, nil
}

func (s *Service) tryResolveManagedHop(ctx context.Context, st *resolveState, pt targetparse.ParsedTarget, cliOpts option.OptionLayer, explicitOrigin algebraic.Option[option.OriginKind], explicitAuth inventory.AuthMethod, depth int) (resolvedHopInputs, bool, error) {
	exp, hasExp := explicitOrigin.Get()
	if hasExp && exp != option.OriginManaged && exp != option.OriginOpenSSHDerived {
		return resolvedHopInputs{}, false, nil
	}
	node, host, ident, found, err := st.managedIndex.Lookup(pt.OrigHost.String())
	if err != nil || !found {
		return resolvedHopInputs{}, false, invresolve.PickIf[error](err != nil, err, invresolve.PickIf[error](hasExp, domi18n.EF(ErrAssetNotFound, domi18n.KeyUCInvNodeNotFound, domi18n.BoundStr("node", pt.OrigHost.String())), nil))
	}
	if hasExp && node.Origin().Kind() != exp {
		return resolvedHopInputs{}, false, domi18n.EF(ErrUnsupportedOrigin, domi18n.KeyUCInvNodeOriginMismatch, domi18n.BoundStr("node", node.ID().String()), domi18n.Str("expected", exp.String()), domi18n.Str("actual", node.Origin().Kind().String()))
	}
	return s.buildManagedHopInputs(ctx, st, pt, cliOpts, explicitAuth, depth, node, host, ident)
}

func (s *Service) buildManagedHopInputs(ctx context.Context, st *resolveState, pt targetparse.ParsedTarget, cliOpts option.OptionLayer, explicitAuth inventory.AuthMethod, depth int, node inventory.Node, host inventory.Host, ident inventory.Identity) (resolvedHopInputs, bool, error) {
	hn, err := option.HostNameSpecFromHost(host.Endpoint().Host())
	if err != nil {
		return resolvedHopInputs{}, false, err
	}
	origin := node.Origin()
	t2 := option.UnsetOptionLayer().WithHostName(hn).WithPort(host.Endpoint().Port()).WithUser(ident.User()).WithProxyRoute(node.EffectiveProxy()).Compose(node.Options())
	t1, t4Host := invresolve.BuildHopTier1(pt, cliOpts, st.cliJumpPolicy, st.cliJumpAuthFallback, origin.Kind(), depth), pt.OrigHost
	if derived, ok := origin.(*inventory.OriginOpenSSHDerived); ok && derived.IsValid() {
		if spec, pErr := option.ParseOriginalHost(derived.BaseAlias()); pErr == nil {
			t4Host = spec
		}
	}
	t4, err := s.resolveHopTier4(ctx, t4Host, origin.Kind(), t1.Compose(t2))
	if err != nil {
		return resolvedHopInputs{}, false, err
	}
	auth := explicitAuth
	if auth == nil && (depth > 0 || (!cliOpts.IdentityFiles().IsSet() && !cliOpts.IdentityFiles().IsDisabled())) {
		auth = ident.Auth()
	}
	return resolvedHopInputs{
		nodeLabel: node.ID().String(), origin: origin, tags: node.Tags(), nodeExecution: node.Execution(),
		privilege: node.Privilege(), privilegePasswordRef: node.PrivilegePasswordRef(),
		defaultPort: host.Endpoint().Port(), t1: t1, t2: t2, t4: t4, auth: auth,
	}, true, nil
}

func (s *Service) resolveHopTier4(ctx context.Context, origHost option.OriginalHostSpec, originKind option.OriginKind, probeLayer option.OptionLayer) (option.OptionLayer, error) {
	if s.openSSH == nil {
		return option.UnsetOptionLayer(), nil
	}
	candEP := invresolve.DeriveTier4CandidateEndpoint(origHost, originKind, probeLayer.Compose(s.globalOptions))
	return ports.ResolveTier4WithOptions(ctx, s.openSSH, origHost, candEP, ports.Tier4ResolveOptions{CanonicalPass: false})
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
	policy option.EffectivePolicy,
	explicitAuth inventory.AuthMethod,
	isIntermediate bool,
	frozenHost algebraic.Option[netaddr.CanonicalHost],
	frozenEP algebraic.Option[netaddr.Endpoint],
) error {
	if len(st.hops) >= maxPlanHops {
		return domi18n.WrapS(ErrProxyJumpDepthExceeded, inventory.ErrProxyJumpDepthExceeded, domi18n.KeyUCInvPlanHopsLimit, domi18n.Int("count", len(st.hops)+1), domi18n.Int("limit", maxPlanHops))
	}
	user, err := invresolve.ResolveHopUsername(policy, s.env)
	if err != nil {
		return err
	}
	auth, err := invresolve.CompileHopAuth(policy, user, s.env, explicitAuth)
	if err != nil {
		return err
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
