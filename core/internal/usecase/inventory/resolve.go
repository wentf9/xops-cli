package inventory

import (
	"context"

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

type (
	resolveState struct {
		managedIndex                       *invresolve.ManagedGraphIndex
		virtualIndex                       map[string]ports.OpenSSHVirtualHost
		cliJumpPolicy, cliJumpAuthFallback option.OptionLayer
		activeStack                        map[string]bool
		hops                               []plan.HopSpec
		maxJumpDepth                       int
		allowDNSResolve                    bool
		allowFullAdHocTier4                bool
		probeDNSAddress                    bool
		dnsBudget                          *invresolve.DNSBudget
		trace                              domdns.ResolutionTrace
	}
	managedAuthBinding struct {
		endpoint netaddr.Endpoint
		user     option.Username
		auth     inventory.AuthMethod
	}
	resolvedHopInputs struct {
		nodeLabel            string
		origHost             option.OriginalHostSpec
		t4Host               option.OriginalHostSpec
		origin               inventory.NodeOrigin
		aliases              []inventory.Alias
		tags                 []inventory.Tag
		hostID               algebraic.Option[inventory.HostID]
		hostAliases          []inventory.Alias
		hostTags             []inventory.Tag
		nodeExecution        algebraic.Option[execution.LaunchProfile]
		privilege            algebraic.Option[inventory.PrivilegePolicy]
		privilegePasswordRef algebraic.Option[secret.Ref]
		defaultPort          uint16
		t1, t2, t4           option.OptionLayer
		cliOpts              option.OptionLayer
		auth                 inventory.AuthMethod
		managedBinding       algebraic.Option[managedAuthBinding]
	}
)

// ResolveTarget 将目标规格、CLI 选项层、可选托管资产图与可选 OpenSSH 只读配置解析为不可变
// ResolvedTarget 与多跳 Merkle plan.SealedConnectionPlan（带环路检测与跳板深度上限护栏）。
func (s *Service) ResolveTarget(ctx context.Context, req ResolveTargetRequest) (z ResolvedTarget, err error) {
	if err = s.validateResolveInputs(ctx, req); err != nil {
		return z, err
	}
	managedIdx, err := s.loadManagedGraphIndex(ctx)
	if err != nil {
		return z, err
	}
	return s.resolveTargetWithIndex(ctx, managedIdx, req)
}

// resolveTargetWithIndex 复用调用方已加载的单一资产图快照索引执行目标解析（消除批量选择 N+1 读盘与快照 TOCTOU）。
func (s *Service) resolveTargetWithIndex(ctx context.Context, managedIdx *invresolve.ManagedGraphIndex, req ResolveTargetRequest) (z ResolvedTarget, err error) {
	if err = s.validateResolveInputs(ctx, req); err != nil {
		return z, err
	}
	parsed, err := targetparse.ParseSpecWithManaged(req.Target, managedIdx.HasManagedSymbol, ErrInvalidTarget)
	if err != nil {
		return z, err
	}
	return s.finishResolve(ctx, parsed, managedIdx, req.CLIOptions, req.ExplicitOrigin, req.ExplicitAuth, req.AllowDNSResolve, req.AllowFullAdHocTier4, req.ProbeDNSAddress)
}

// ResolveStagedTarget 在内存叠加未落盘暂存 Host/Identity/Node 至当前资产图索引后，
// 复用 buildManagedHopInputs 与 expandUpstreamJumps 编译不可变多跳连接计划（严格只读、不写盘，支撑 INV-F2 首连探测）。
func (s *Service) ResolveStagedTarget(ctx context.Context, req ResolveStagedTargetRequest) (z ResolvedTarget, err error) {
	h, hasH := req.Host.Get()
	id, hasI := req.Identity.Get()
	if err = s.validateResolveInputs(ctx, ResolveTargetRequest{CLIOptions: req.CLIOptions, ExplicitAuth: req.ExplicitAuth}); err != nil {
		return z, err
	}
	if !req.Node.IsValid() || (hasH && !h.IsValid()) || (hasI && !id.IsValid()) {
		return z, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "staged_asset"))
	}
	managedIdx, err := s.loadManagedGraphIndex(ctx)
	if err != nil {
		return z, err
	}
	overlay := invresolve.OverlayStagedEntities(managedIdx, req.Host, req.Identity, req.Node)
	parsed, err := targetparse.ParseSpecWithManaged(req.Node.ID().String(), overlay.HasManagedSymbol, ErrInvalidTarget)
	if err != nil {
		return z, err
	}
	return s.finishResolve(ctx, parsed, overlay, req.CLIOptions, algebraic.None[option.OriginKind](), req.ExplicitAuth, false, false, false)
}

// ResolvePendingEnrollmentTarget 基于活跃首连暂存租约的未落盘资产快照，在锁外编译多跳连接计划（不写盘）。
func (s *Service) ResolvePendingEnrollmentTarget(ctx context.Context,
	//xops:borrowed
	lease *PendingEnrollmentLease,
	cliOpts option.OptionLayer,
) (z ResolvedTarget, err error) {
	if s == nil || !s.valid {
		return z, ErrServiceNotInitialized
	}
	if lease == nil || !lease.IsValid() {
		return z, ErrLeaseExpired
	}
	staged := leaseRead(lease, func(x *PendingEnrollmentLease) PendingEnrollmentRequest { return x.req })
	return s.ResolveStagedTarget(ctx, ResolveStagedTargetRequest{Host: staged.Host, Identity: staged.Identity, Node: staged.Node, CLIOptions: cliOpts})
}

func (s *Service) finishResolve(
	ctx context.Context,
	parsed targetparse.ParsedTarget,
	managedIdx *invresolve.ManagedGraphIndex,
	cliOpts option.OptionLayer,
	explicitOrigin algebraic.Option[option.OriginKind],
	explicitAuth inventory.AuthMethod,
	allowDNSResolve, allowFullAdHocTier4, probeDNSAddress bool,
) (z ResolvedTarget, err error) {
	vhIndex, err := s.loadLegacyVirtualHostIndex(ctx)
	if err != nil {
		return z, err
	}
	dnsBudget := invresolve.NewDNSBudget(s.clock, invresolve.DefaultDNSResolveBudget)
	defer dnsBudget.Close()
	st := &resolveState{
		managedIndex: managedIdx, virtualIndex: vhIndex,
		cliJumpPolicy: targetparse.ExtractCLIJumpPolicy(cliOpts), cliJumpAuthFallback: targetparse.ExtractCLIJumpAuthFallback(cliOpts),
		activeStack: make(map[string]bool), maxJumpDepth: s.maxJumpDepth,
		allowDNSResolve: allowDNSResolve, allowFullAdHocTier4: allowFullAdHocTier4, probeDNSAddress: probeDNSAddress,
		dnsBudget: dnsBudget, trace: domdns.EmptyResolutionTrace(),
	}
	meta, err := s.resolveHopRecursive(ctx, st, parsed, cliOpts, explicitOrigin, explicitAuth, 0, false)
	var sealed plan.SealedConnectionPlan
	if err == nil {
		sealed, err = plan.SealConnectionPlan(st.hops...)
	}
	if err != nil {
		return z, err
	}
	return resolver.NewResolvedTarget(resolver.ResolvedTargetSpec{
		NodeID: meta.nodeLabel, Origin: meta.origin, Aliases: meta.aliases, Tags: meta.tags,
		HostID: meta.hostID, HostAliases: meta.hostAliases, HostTags: meta.hostTags,
		NodeExecution: meta.nodeExecution, GlobalExecution: s.defaultExecution,
		Privilege: meta.privilege, PrivilegePasswordRef: meta.privilegePasswordRef,
		Policy: meta.policy, Plan: sealed, Trace: st.trace,
	}), nil
}

func (s *Service) validateResolveInputs(ctx context.Context, req ResolveTargetRequest) error {
	if err := s.checkCtxReady(ctx); err != nil {
		return err
	}
	if req.ExplicitAuth != nil && !req.ExplicitAuth.IsValid() {
		return domi18n.WrapSentinel(ErrNoAuthMethod, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExplicitAuth")))
	}
	if err := req.CLIOptions.Validate(); err != nil {
		return domi18n.WrapS(ErrInvalidTarget, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CLIOptions"))
	}
	if exp, ok := req.ExplicitOrigin.Get(); ok && !s.supportsExplicitOrigin(exp) {
		return domi18n.EF(ErrUnsupportedOrigin, domi18n.KeyUCInvOriginUnsupported, domi18n.Str("origin", exp.String()))
	}
	return nil
}

func (s *Service) supportsExplicitOrigin(exp option.OriginKind) bool {
	return exp == option.OriginAdHoc || exp == option.OriginOpenSSHVirtual || (s.store != nil && (exp == option.OriginManaged || exp == option.OriginOpenSSHDerived))
}

func (s *Service) loadManagedGraphIndex(ctx context.Context) (*invresolve.ManagedGraphIndex, error) {
	if s.store == nil {
		return nil, nil
	}
	snap, err := s.store.Load(ctx)
	if err != nil {
		return nil, err
	}
	return invresolve.BuildManagedGraphIndex(snap.Graph()), nil
}

func (s *Service) loadLegacyVirtualHostIndex(ctx context.Context) (map[string]ports.OpenSSHVirtualHost, error) {
	if s.openSSH == nil {
		return nil, nil
	}
	// 实现 ports.MatchingOpenSSHConfigSource 的生产源（internal/host/openssh）在单次折叠内完成字面量+通配符+Match 识别，免重复目录枚举。
	if _, isMatcher := s.openSSH.(ports.MatchingOpenSSHConfigSource); isMatcher {
		return nil, nil
	}
	hosts, err := s.openSSH.ListVirtualHosts(ctx)
	if err != nil {
		return nil, err
	}
	return invresolve.BuildVirtualHostIndex(hosts), nil
}
