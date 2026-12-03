package inventory

import (
	"context"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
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

func (s *Service) resolveHopRecursive(
	ctx context.Context,
	st *resolveState,
	pt targetparse.ParsedTarget,
	cliOpts option.OptionLayer,
	explicitOrigin algebraic.Option[option.OriginKind],
	explicitAuth inventory.AuthMethod,
	depth int,
) (z resolvedLeafMeta, err error) {
	if err = ctx.Err(); err != nil {
		return z, err
	}
	if depth > st.maxJumpDepth {
		return z, domi18n.WrapS(ErrProxyJumpDepthExceeded, inventory.ErrProxyJumpDepthExceeded, domi18n.KeyUCInvProxyDepthLimit, domi18n.Int("depth", depth), domi18n.Int("limit", st.maxJumpDepth))
	}
	hopIn, err := s.resolveHopInputs(ctx, st, pt, cliOpts, explicitOrigin, explicitAuth, depth)
	if err != nil {
		return z, err
	}
	invresolve.EmitDiag(ctx, s.diagSink, 3, diagScopeResolve, hopIn.origHost.String(),
		fmt.Sprintf("resolved target origin=%s depth=%d allow_adhoc_rules=%t", hopIn.origin.Kind(), depth, s.allowAdHocRules && st.allowAdHocRules))
	policy, err := option.ResolveEffectivePolicyWithOriginalHost(
		hopIn.origin.Kind(), hopIn.origHost, hopIn.defaultPort, hopIn.t1, hopIn.t2, hopIn.t3Profile, s.globalOptions,
	)
	if err != nil {
		return z, err
	}
	effUser, hopAuth, priv, privRef, stripped, err := s.resolveScopedHopAuth(ctx, hopIn, policy, depth)
	if err != nil {
		return z, err
	}
	aliasKey, epKey := hopIn.origin.Kind().String()+":node:"+hopIn.nodeLabel, "ep:"+policy.Endpoint().String()
	if st.activeStack[aliasKey] || st.activeStack[epKey] {
		return z, domi18n.WrapS(ErrProxyJumpCycle, inventory.ErrProxyJumpCycle, domi18n.KeyUCInvHopCycleDetail, domi18n.BoundStr("target", hopIn.origHost.String()), domi18n.BoundStr("key", policy.Endpoint().String()))
	}
	st.activeStack[aliasKey], st.activeStack[epKey] = true, true
	defer func() { delete(st.activeStack, aliasKey); delete(st.activeStack, epKey) }()
	if err = s.expandUpstreamJumps(ctx, st, policy.Proxy(), depth); err != nil {
		return z, err
	}
	if err = s.appendResolvedHop(st, hopIn.nodeLabel, effUser, hopAuth, policy, depth > 0); err != nil {
		return z, err
	}
	if depth == 0 && st.probeDNSAddress {
		st.dnsBudget.ProbeAddress(ctx, func(probeCtx context.Context) {
			dnsPort := invresolve.PickIf[ports.DNSResolverPort](st.allowDNSResolve && !s.mcpSandbox, s.dnsResolver, nil)
			st.trace = resolver.ProbeDNSAddress(probeCtx, resolver.NewDNSAdapter(dnsPort), policy.Endpoint().Host(), policy.AddressFamily(), st.trace)
		})
	}
	matchedProf := invresolve.PickIf(stripped, algebraic.None[inventory.ProfileID](), hopIn.matchedAdHocProfile)
	matchedProfProvidesIdent := !stripped && matchedProf.IsSome() && hopIn.matchedAdHocProfileProvidesIdentity
	return resolvedLeafMeta{
		nodeLabel: hopIn.nodeLabel, origin: hopIn.origin, aliases: hopIn.aliases, tags: hopIn.tags, profileTags: hopIn.profileTags,
		hostID: hopIn.hostID, hostAliases: hopIn.hostAliases, hostTags: hopIn.hostTags,
		matchedAdHocProfile: matchedProf, matchedAdHocProfileProvidesIdentity: matchedProfProvidesIdent,
		nodeExecution: hopIn.nodeExecution,
		privilege:     priv, privilegePasswordRef: privRef, policy: policy,
	}, nil
}

// resolveScopedHopAuth 在四槽策略求解之后执行精确 INV-E2 凭据作用域守卫（ADR-021 R-B3 / R-B10）：
//   - 覆盖托管节点与携带凭据/提权密码的 AdHocRule -> Profile 两条路径；
//   - 任何主机/端口/用户偏离、无基线绑定用户或 DNS 目标叠加运行期 --dns-server 覆写均立即剥离 Vault 认证与提权密码，
//     并返回 stripped=true 以同步清零 MatchedAdHocProfile 与 MatchedAdHocProfileProvidesIdentity（阻断 --remember 持久化提权与错绑）；
//   - 即使调用方提供 ExplicitAuth != nil，作用域偏离时亦强制剥离 PrivilegePasswordRef 与持久化提权配置。
func (s *Service) resolveScopedHopAuth(
	ctx context.Context,
	hopIn resolvedHopInputs,
	finalPolicy option.EffectivePolicy,
	depth int,
) (option.Username, inventory.AuthMethod, algebraic.Option[inventory.PrivilegePolicy], algebraic.Option[secret.Ref], bool, error) {
	effUser, err := invresolve.ResolveHopUsername(finalPolicy, s.env)
	if err != nil {
		return invresolve.ZeroVal[option.Username](), nil, hopIn.privilege, hopIn.privilegePasswordRef, false, err
	}
	binding, isScoped := hopIn.credBinding.Get()
	if isScoped && !invresolve.ManagedCredentialScopeMatches(binding.endpoint, binding.user, finalPolicy, effUser, s.hasDNSOverride) {
		invresolve.EmitDiag(ctx, s.diagSink, 1, diagScopeResolve, hopIn.nodeLabel,
			"stripped scoped credentials: resolved endpoint, user, or DNS override diverged from bound scope (INV-E2)")
		auth, aErr := invresolve.CompileHopAuth(finalPolicy, effUser, s.env, hopIn.auth)
		return effUser, auth, algebraic.None[inventory.PrivilegePolicy](), algebraic.None[secret.Ref](), true, aErr
	}
	if hopIn.auth != nil || !isScoped || binding.auth == nil {
		auth, aErr := invresolve.CompileHopAuth(finalPolicy, effUser, s.env, hopIn.auth)
		return effUser, auth, hopIn.privilege, hopIn.privilegePasswordRef, false, aErr
	}
	auth, aErr := invresolve.CompileManagedHopAuth(finalPolicy, effUser, s.env, binding.auth, hopIn.cliOpts, depth)
	return effUser, auth, hopIn.privilege, hopIn.privilegePasswordRef, false, aErr
}

func (s *Service) resolveHopInputs(
	ctx context.Context,
	st *resolveState,
	pt targetparse.ParsedTarget,
	cliOpts option.OptionLayer,
	explicitOrigin algebraic.Option[option.OriginKind],
	explicitAuth inventory.AuthMethod,
	depth int,
) (resolvedHopInputs, error) {
	if managed, ok, err := s.tryResolveManagedHop(st, pt, cliOpts, explicitOrigin, explicitAuth, depth); err != nil || ok {
		return managed, err
	}
	return s.buildAdHocHopInputs(ctx, st, pt, cliOpts, explicitOrigin, explicitAuth, depth)
}

func (s *Service) tryResolveManagedHop(
	st *resolveState,
	pt targetparse.ParsedTarget,
	cliOpts option.OptionLayer,
	explicitOrigin algebraic.Option[option.OriginKind],
	explicitAuth inventory.AuthMethod,
	depth int,
) (resolvedHopInputs, bool, error) {
	if exp, hasExp := explicitOrigin.Get(); hasExp && exp != option.OriginManaged {
		return resolvedHopInputs{}, false, nil
	}
	match, found, err := st.managedIndex.LookupTarget(invresolve.ManagedTargetQuery{
		Parsed: pt, CLIOptions: cliOpts, ExplicitOrigin: explicitOrigin,
	})
	if err != nil || !found {
		return resolvedHopInputs{}, false, err
	}
	if depth == 0 && match.MatchKind.IsValid() {
		st.trace = resolver.AppendTraceStep(st.trace, domdns.TraceStepSpec{
			Tier: domdns.TierManaged, MatchKind: match.MatchKind,
			Input: pt.OrigHost.String(), Resolved: match.Hydrated.Node.ID().String(),
		})
	}
	return buildManagedHopInputs(st, pt, cliOpts, explicitAuth, depth, match.Hydrated)
}

func buildManagedHopInputs(
	st *resolveState,
	pt targetparse.ParsedTarget,
	cliOpts option.OptionLayer,
	explicitAuth inventory.AuthMethod,
	depth int,
	hy invresolve.HydratedManagedNode,
) (resolvedHopInputs, bool, error) {
	hn, err := option.HostNameSpecFromHost(hy.Host.Endpoint().Host())
	if err != nil {
		return resolvedHopInputs{}, false, err
	}
	canonOrigHost, err := option.ParseManagedOriginalHost(hy.Node.ID().String())
	if err != nil {
		return resolvedHopInputs{}, false, err
	}
	origin := hy.Node.Origin()
	nodeLayer := option.UnsetOptionLayer().WithHostName(hn).WithPort(hy.Host.Endpoint().Port()).
		WithUser(hy.Identity.User()).WithProxyRoute(hy.EffectiveProxy).Compose(hy.Node.Options())
	t2, t3Profile := nodeLayer, hy.ProfileOptions
	if origin.Kind() == option.OriginAdHoc {
		// 持久化 OriginAdHoc 节点在四槽求解器中 nodeOpts 槽会钳位为空，故折入 profileOpts 槽以保端点/用户/代理语义。
		t2, t3Profile = option.UnsetOptionLayer(), nodeLayer.Compose(hy.ProfileOptions)
	}
	t1 := invresolve.BuildHopTier1(pt, cliOpts, st.cliJumpPolicy, st.cliJumpAuthFallback, origin.Kind(), depth)
	return resolvedHopInputs{
		nodeLabel: hy.Node.ID().String(), origHost: canonOrigHost, origin: origin,
		aliases: hy.Node.Aliases(), tags: hy.Node.Tags(), profileTags: hy.ProfileTags,
		hostID: algebraic.Some(hy.Host.ID()), hostAliases: hy.Host.Aliases(), hostTags: hy.Host.Tags(),
		nodeExecution: hy.EffectiveExecution,
		privilege:     hy.EffectivePrivilege, privilegePasswordRef: hy.EffectivePrivPassRef,
		defaultPort: hy.Host.Endpoint().Port(), t1: t1, t2: t2, t3Profile: t3Profile, cliOpts: cliOpts, auth: explicitAuth,
		credBinding: algebraic.Some(credentialScopeBinding{
			endpoint: hy.Host.Endpoint(), user: algebraic.Some(hy.Identity.User()), auth: hy.Identity.Auth(),
		}),
	}, true, nil
}

func (s *Service) buildAdHocHopInputs(
	ctx context.Context,
	st *resolveState,
	pt targetparse.ParsedTarget,
	cliOpts option.OptionLayer,
	explicitOrigin algebraic.Option[option.OriginKind],
	explicitAuth inventory.AuthMethod,
	depth int,
) (resolvedHopInputs, error) {
	originKind := explicitOrigin.OrElse(option.OriginAdHoc)
	nodeOrigin, err := invresolve.BuildNodeOrigin(originKind)
	if err != nil {
		return resolvedHopInputs{}, err
	}
	in := resolvedHopInputs{
		nodeLabel: targetparse.NormalizeNonPersistedNodeLabel(pt.OrigHost), origHost: pt.OrigHost, origin: nodeOrigin,
		defaultPort: netaddr.DefaultSSHPort,
		t1:          invresolve.BuildHopTier1(pt, cliOpts, st.cliJumpPolicy, st.cliJumpAuthFallback, originKind, depth),
		t2:          option.UnsetOptionLayer(), t3Profile: option.UnsetOptionLayer(), cliOpts: cliOpts, auth: explicitAuth,
	}
	// ADR-021 R-B3 / R-B4：仅当服务与请求双正向放行、末跳（depth==0）且未覆写 CLI HostName 时才允许匹配 AdHocRules。
	if !s.allowAdHocRules || !st.allowAdHocRules || depth != 0 || cliOpts.HostName().IsSome() {
		return in, nil
	}
	matched, ok, err := invresolve.MatchAdHocRuleProfile(s.adHocRules, st.managedIndex, pt.OrigHost)
	if err != nil || !ok {
		return in, err
	}
	invresolve.EmitDiag(ctx, s.diagSink, 3, diagScopeResolve, pt.OrigHost.String(),
		fmt.Sprintf("matched adhoc_rule=%s profile=%s", matched.Rule.Name(), matched.Profile.ID()))
	st.trace = resolver.AppendTraceStep(st.trace, domdns.TraceStepSpec{
		Tier: domdns.TierAdHocRule, MatchKind: domdns.MatchAdHocRule,
		Input: pt.OrigHost.String(), Resolved: matched.Profile.ID().String(), Detail: matched.Rule.Name(),
	})
	in.t3Profile = matched.Layer
	in.profileTags = matched.Profile.Tags()
	in.matchedAdHocProfile = algebraic.Some(matched.Profile.ID())
	in.matchedAdHocProfileProvidesIdentity = matched.Identity.IsSome() &&
		explicitAuth == nil &&
		!cliOpts.IdentityFiles().IsSet() &&
		!cliOpts.IdentityFiles().IsDisabled()
	in.nodeExecution = matched.Profile.Execution()
	in.privilege = matched.Profile.Privilege()
	in.privilegePasswordRef = matched.Profile.PrivilegePasswordRef()
	if matched.NeedsCredGuard {
		binding := credentialScopeBinding{endpoint: matched.BoundEndpoint}
		if ident, hasIdent := matched.Identity.Get(); hasIdent {
			binding.user, binding.auth = algebraic.Some(ident.User()), ident.Auth()
		} else {
			binding.user = invresolve.ResolveBaselineAdHocUser(s.globalOptions, s.env)
		}
		in.credBinding = algebraic.Some(binding)
	}
	return in, nil
}

func (s *Service) expandUpstreamJumps(ctx context.Context, st *resolveState, route option.ProxyRoute, depth int) error {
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
		_, err = s.resolveHopRecursive(ctx, st, lastParsed, upstreamCLI, algebraic.None[option.OriginKind](), nil, depth+1)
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
) error {
	if len(st.hops) >= maxPlanHops {
		return domi18n.WrapS(ErrProxyJumpDepthExceeded, inventory.ErrProxyJumpDepthExceeded, domi18n.KeyUCInvPlanHopsLimit, domi18n.Int("count", len(st.hops)+1), domi18n.Int("limit", maxPlanHops))
	}
	buildHop := invresolve.PickIf(isIntermediate, plan.NewIntermediateHopSpecFromAuth, plan.NewHopSpecFromAuth)
	hopSpec, err := buildHop(uint32(len(st.hops)), nodeLabel, user, auth, policy)
	if err == nil {
		st.hops = append(st.hops, hopSpec)
	}
	return err
}
