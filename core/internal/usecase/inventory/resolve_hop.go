package inventory

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/targetparse"
)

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
	policy, err := option.ResolveEffectivePolicyWithOriginalHost(hopIn.origin.Kind(), pt.OrigHost, hopIn.defaultPort, hopIn.t1, hopIn.t2, s.globalOptions, hopIn.t4)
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
	if err = s.appendResolvedHop(st, hopIn.nodeLabel, policy, hopIn.auth, depth > 0); err != nil {
		return z, err
	}
	return resolvedLeafMeta{
		nodeLabel: hopIn.nodeLabel, origin: hopIn.origin, tags: hopIn.tags, nodeExecution: hopIn.nodeExecution,
		privilege: hopIn.privilege, privilegePasswordRef: hopIn.privilegePasswordRef, policy: policy,
	}, nil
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
			originKind = option.OriginOpenSSHVirtual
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
	return s.openSSH.ResolveTier4(ctx, origHost, invresolve.DeriveTier4CandidateEndpoint(origHost, originKind, probeLayer.Compose(s.globalOptions)))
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

func (s *Service) appendResolvedHop(st *resolveState, nodeLabel string, policy option.EffectivePolicy, explicitAuth inventory.AuthMethod, isIntermediate bool) error {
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
	if err == nil {
		st.hops = append(st.hops, hopSpec)
	}
	return err
}
