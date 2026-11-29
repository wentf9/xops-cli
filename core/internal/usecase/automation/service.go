package automation

import (
	"context"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

// Service 是 XOps v2 自动化批量执行与 Playbook vNext 执行用例服务；零值恒未初始化并严格失败关闭。
//
//xops:opaque
//xops:failclosed
type Service struct {
	gate                 gate.Authorizer
	pool                 *pool.Pool
	clock                ports.Clock
	entropy              ports.Entropy
	env                  ports.EnvPort
	scopedFS             ports.ScopedRootFS
	operatorReadFS       ports.OperatorReadFS
	inventory            *ucinv.Service
	shellProbe           ports.ShellProbePort
	escalator            ports.PrivilegeEscalationPort
	vault                ports.SecretVault
	interaction          ports.InteractionPort
	bus                  *events.SystemBus
	diagSink             ports.DiagnosticSink
	disallowForwardAgent bool
	defaultExecution     algebraic.Option[execution.LaunchProfile]
	defaultConcurrency   int
	maxScriptBytes       int64
	maxTemplateBytes     int64
	maxCopyBytes         int64
	valid                bool
}

// NewService 严格校验必填出站依赖、可选全局执行配置与容量上下界，构造不可绕过能力门控的 automation.Service。
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Gate == nil || cfg.Pool == nil || cfg.Pool.IsClosed() || cfg.Clock == nil || cfg.Entropy == nil {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonMissingDep, domi18n.Str("component", "Gate/Pool/Clock/Entropy"))
	}
	if cfg.SystemBus != nil && cfg.SystemBus.IsClosed() {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "SystemBus"))
	}
	if prof, ok := cfg.DefaultExecution.Get(); ok && !prof.IsValid() {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "DefaultExecution"))
	}
	conc := autoplan.PickIf(cfg.DefaultConcurrency == 0, defaultConcurrency, cfg.DefaultConcurrency)
	maxScript := autoplan.PickIf(cfg.MaxScriptBytes == 0, defaultMaxScriptBytes, cfg.MaxScriptBytes)
	maxTmpl := autoplan.PickIf(cfg.MaxTemplateBytes == 0, defaultMaxTemplateSize, cfg.MaxTemplateBytes)
	maxCopy := autoplan.PickIf(cfg.MaxCopyBytes == 0, defaultMaxCopyBytes, cfg.MaxCopyBytes)
	if conc < 1 || conc > maxConcurrency ||
		maxScript <= 0 || maxScript > maxAllowedScriptBytes ||
		maxTmpl <= 0 || maxTmpl > maxAllowedTemplateSize ||
		maxCopy <= 0 || maxCopy > maxAllowedCopyBytes {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "concurrency/size_limits"))
	}
	return &Service{
		gate: cfg.Gate, pool: cfg.Pool, clock: cfg.Clock, entropy: cfg.Entropy,
		env: cfg.Env, scopedFS: cfg.ScopedFS, operatorReadFS: cfg.OperatorReadFS,
		inventory: cfg.Inventory, shellProbe: cfg.ShellProbe, escalator: cfg.Escalator, vault: cfg.Vault,
		interaction: cfg.Interaction, bus: cfg.SystemBus, diagSink: cfg.DiagnosticSink,
		disallowForwardAgent: cfg.DisallowForwardAgent, defaultExecution: cfg.DefaultExecution,
		defaultConcurrency: conc, maxScriptBytes: maxScript,
		maxTemplateBytes: maxTmpl, maxCopyBytes: maxCopy, valid: true,
	}, nil
}

func (s *Service) enforceStrictPaths() bool {
	return s.gate.Profile() != gate.PolicyProfileDirectOperator
}

func (s *Service) checkReady(ctx context.Context) error {
	if s == nil || !s.valid {
		return ErrServiceNotInitialized
	}
	if ctx == nil {
		return ErrNilContext
	}
	if s.gate.IsHalted() {
		return gate.ErrGateHalted
	}
	return ctx.Err()
}

func (s *Service) resolveConcurrency(requested int) (int, error) {
	c := autoplan.PickIf(requested == 0, s.defaultConcurrency, requested)
	if c < 1 || c > maxConcurrency {
		return 0, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRange, domi18n.Str("field", "concurrency"), domi18n.Int("value", requested), domi18n.Int("min", 1), domi18n.Int("max", maxConcurrency))
	}
	return c, nil
}

func toTargetMetas(targets []TargetNode) []autoplan.TargetMeta {
	metas := make([]autoplan.TargetMeta, len(targets))
	for i, t := range targets {
		metas[i] = autoplan.TargetMeta{
			NodeID:               t.nodeID,
			Plan:                 t.plan,
			Tags:                 t.tags,
			DefaultProfile:       t.defaultProfile,
			Privilege:            t.privilege,
			PrivilegePasswordRef: t.privilegePasswordRef,
		}
	}
	return metas
}

type targetResolveOpts struct {
	clipFA         bool
	allowDNS       bool
	allowFullAdHoc bool
	scopeAction    string
}

// resolvePlaybookTargets 在 Playbook 路径强制拒绝显式 ForwardAgent，并将配置继承的 ForwardAgent 裁剪为禁用并输出脱敏诊断告警（ADR-019 A2）。
func (s *Service) resolvePlaybookTargets(ctx context.Context, req PlaybookRequest) ([]TargetNode, error) {
	return s.resolveTargetsWithPolicy(ctx, req.Targets, algebraic.Some(req.Playbook.Target()), req.CLIOptions, nil, nil, targetResolveOpts{
		clipFA: true, allowDNS: req.AllowDNSResolve, allowFullAdHoc: req.AllowFullAdHocTier4, scopeAction: "playbook execution",
	})
}

// resolveBatchTargets 统一解析、去重、筛选并按 NodeID 确定性排序 BatchExec 目标节点集合，
// 保证门控绑定中的 NodeIDs 与连接计划集合摘要完全由显式输入确定（零随机/map 迭代漂移）。
func (s *Service) resolveBatchTargets(ctx context.Context, req BatchExecRequest) ([]TargetNode, error) {
	return s.resolveTargetsWithPolicy(ctx, req.Targets, req.Selector, req.CLIOptions, req.ExcludeNodes, req.ExcludeTags, targetResolveOpts{
		clipFA: s.disallowForwardAgent, allowDNS: req.AllowDNSResolve, allowFullAdHoc: req.AllowFullAdHocTier4, scopeAction: "batch_exec",
	})
}

func (s *Service) resolveTargetsWithPolicy(
	ctx context.Context,
	explicit []TargetNode,
	selector algebraic.Option[playbook.TargetSelector],
	cliOpts option.OptionLayer,
	excludeNodes []inventory.NodeID,
	excludeTags []inventory.Tag,
	opts targetResolveOpts,
) ([]TargetNode, error) {
	if s.disallowForwardAgent {
		// MCP / 受限自动化视图强制物理封禁 DNS 规范化与 AdHoc 全量 Tier-4 隐式升级（ADR-019 E1/E2）。
		opts.allowDNS = false
		opts.allowFullAdHoc = false
	}
	if err := cliOpts.Validate(); err != nil {
		return nil, domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CLIOptions"))
	}
	if opts.clipFA {
		if err := autoplan.RejectExplicitForwardAgent(cliOpts); err != nil {
			return nil, err
		}
	}
	exNodes, err := autoplan.CanonicalizeNodeIDs(excludeNodes)
	if err != nil {
		return nil, err
	}
	exTags, err := autoplan.CanonicalizeTags(excludeTags)
	if err != nil {
		return nil, err
	}
	sel, hasSel := selector.Get()
	if hasSel && !sel.IsValid() {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetSelector"))
	}
	candidates, err := s.gatherCandidateTargets(ctx, explicit, sel, hasSel, cliOpts, exNodes, exTags, opts)
	if err != nil {
		return nil, err
	}
	return filterAndSortTargets(candidates, sel, hasSel, exNodes, exTags)
}

func (s *Service) gatherCandidateTargets(
	ctx context.Context,
	explicit []TargetNode,
	sel playbook.TargetSelector,
	hasSel bool,
	cliOpts option.OptionLayer,
	exNodes []inventory.NodeID,
	exTags []inventory.Tag,
	opts targetResolveOpts,
) ([]TargetNode, error) {
	if len(explicit) > 0 {
		out := make([]TargetNode, len(explicit))
		for i, t := range explicit {
			if !t.IsValid() {
				return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "targets"), domi18n.Int("index", i))
			}
			if opts.clipFA && autoplan.PlanHasForwardAgent(t.plan) {
				autoplan.EmitForwardAgentClippedDiag(ctx, s.diagSink, t.nodeID.String(), opts.scopeAction)
				clippedPlan, cErr := t.plan.WithoutForwardAgent()
				if cErr != nil {
					return nil, domi18n.WrapSentinel(ErrInvalidRequest, cErr)
				}
				t.plan = clippedPlan
			}
			out[i] = t
		}
		return out, nil
	}
	if !hasSel {
		return nil, ErrNoTargets
	}
	return s.resolveTargetsFromInventory(ctx, sel, cliOpts, exNodes, exTags, opts)
}

func (s *Service) resolveTargetsFromInventory(
	ctx context.Context,
	sel playbook.TargetSelector,
	cliOpts option.OptionLayer,
	exNodes []inventory.NodeID,
	exTags []inventory.Tag,
	opts targetResolveOpts,
) ([]TargetNode, error) {
	if s.inventory == nil {
		return nil, ErrInventoryUnavailable
	}
	nodes, _, err := s.inventory.ListNodes(ctx, ucinv.QueryRequest{})
	if err != nil {
		return nil, err
	}
	matched := make([]TargetNode, 0, len(nodes))
	foundIDs := make(map[inventory.NodeID]bool, len(nodes))
	for _, n := range nodes {
		if !sel.Matches(n.ID(), n.Tags()) || autoplan.IsNodeExcluded(n.ID(), n.Tags(), exNodes, exTags) {
			continue
		}
		tn, err := s.resolveSingleTargetNode(ctx, n.ID(), n.Tags(), n.Execution(), n.Privilege(), n.PrivilegePasswordRef(), cliOpts, opts)
		if err != nil {
			return nil, err
		}
		foundIDs[n.ID()] = true
		matched = append(matched, tn)
	}
	return s.appendVirtualSelectorNodes(ctx, sel, foundIDs, exNodes, exTags, cliOpts, opts, matched)
}

// appendVirtualSelectorNodes 对显式节点名选择器（无 all/tags 筛选）中未命中托管表的条目回退 ResolveTarget，兼容 ~/.ssh/config 虚拟节点（ADR-004）。
func (s *Service) appendVirtualSelectorNodes(
	ctx context.Context,
	sel playbook.TargetSelector,
	foundIDs map[inventory.NodeID]bool,
	exNodes []inventory.NodeID,
	exTags []inventory.Tag,
	cliOpts option.OptionLayer,
	opts targetResolveOpts,
	matched []TargetNode,
) ([]TargetNode, error) {
	if sel.All() || len(sel.Tags()) > 0 {
		return matched, nil
	}
	for _, id := range sel.Nodes() {
		if foundIDs[id] || autoplan.IsNodeExcluded(id, nil, exNodes, exTags) {
			continue
		}
		tn, err := s.resolveSingleTargetNode(ctx, id, nil, algebraic.None[execution.LaunchProfile](), algebraic.None[inventory.PrivilegePolicy](), algebraic.None[secret.Ref](), cliOpts, opts)
		if err != nil {
			return nil, err
		}
		matched = append(matched, tn)
	}
	return matched, nil
}

func (s *Service) resolveSingleTargetNode(
	ctx context.Context,
	id inventory.NodeID,
	tags []inventory.Tag,
	execProf algebraic.Option[execution.LaunchProfile],
	priv algebraic.Option[inventory.PrivilegePolicy],
	privPassRef algebraic.Option[secret.Ref],
	cliOpts option.OptionLayer,
	opts targetResolveOpts,
) (TargetNode, error) {
	resolved, err := s.inventory.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: id.String(), CLIOptions: cliOpts,
		AllowDNSResolve: opts.allowDNS, AllowFullAdHocTier4: opts.allowFullAdHoc,
	})
	if err != nil {
		return TargetNode{}, domi18n.Wrap(err, domi18n.KeyUCAutoResolveTargetFailed, domi18n.BoundStr("target", id.String()))
	}
	if opts.clipFA && targetHasForwardAgent(resolved) {
		autoplan.EmitForwardAgentClippedDiag(ctx, s.diagSink, id.String(), opts.scopeAction)
		clipped, cErr := s.inventory.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
			Target:              id.String(),
			CLIOptions:          autoplan.ClipInheritedForwardAgentOption(cliOpts),
			AllowDNSResolve:     opts.allowDNS,
			AllowFullAdHocTier4: opts.allowFullAdHoc,
		})
		if cErr != nil {
			return TargetNode{}, domi18n.Wrap(cErr, domi18n.KeyUCAutoResolveTargetFailed, domi18n.BoundStr("target", id.String()))
		}
		resolved = clipped
	}
	return NewTargetNode(TargetNodeSpec{
		NodeID:               id,
		Plan:                 resolved.Plan(),
		Tags:                 tags,
		DefaultProfile:       execProf,
		Privilege:            priv,
		PrivilegePasswordRef: privPassRef,
	})
}

func targetHasForwardAgent(resolved ucinv.ResolvedTarget) bool {
	if resolved.Policy().ForwardAgentSpec().IsEnabled() {
		return true
	}
	return autoplan.PlanHasForwardAgent(resolved.Plan())
}

func (s *Service) canonicalizeNodeRemotePaths(ctx context.Context, connPlan plan.SealedConnectionPlan, paths []pathalg.RemotePath, out map[string]struct{}) error {
	if len(paths) == 0 {
		return nil
	}
	return s.pool.WithLease(ctx, connPlan, func(leaseCtx context.Context, lease *pool.Lease) error {
		rfs, err := lease.OpenRemoteFS(leaseCtx)
		if err != nil {
			return err
		}
		defer func() { _ = rfs.Close() }()
		for _, p := range paths {
			canon, err := autoplan.ResolveCanonicalRemotePath(leaseCtx, rfs, p)
			if err != nil {
				return err
			}
			out[canon.String()] = struct{}{}
		}
		return nil
	})
}

func filterAndSortTargets(candidates []TargetNode, sel playbook.TargetSelector, hasSel bool, exNodes []inventory.NodeID, exTags []inventory.Tag) ([]TargetNode, error) {
	seen := make(map[inventory.NodeID]bool, len(candidates))
	out := make([]TargetNode, 0, len(candidates))
	for _, t := range candidates {
		if seen[t.nodeID] {
			return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyUCAutoDupTargetNode, domi18n.BoundStr("node", t.nodeID.String()))
		}
		seen[t.nodeID] = true
		if (hasSel && !sel.Matches(t.nodeID, t.tags)) || autoplan.IsNodeExcluded(t.nodeID, t.tags, exNodes, exTags) {
			continue
		}
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil, ErrNoTargets
	}
	slices.SortFunc(out, func(a, b TargetNode) int { return a.nodeID.Compare(b.nodeID) })
	return out, nil
}
