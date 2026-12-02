package automation

import (
	"context"
	"errors"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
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
			PolicySubjects:       t.policySubjects,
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
	clipFA          bool
	allowDNS        bool
	allowAdHocRules bool
	scopeAction     string
}

type unifiedSelectionMergeInput struct {
	selection    resolver.SelectionRequest
	explicit     []TargetNode
	selector     algebraic.Option[playbook.TargetSelector]
	cliOptions   option.OptionLayer
	excludeNodes []inventory.NodeID
	excludeTags  []inventory.Tag
	opts         targetResolveOpts
}

// resolvePlaybookTargets 在 Playbook 路径强制拒绝显式 ForwardAgent，并将配置继承的 ForwardAgent 裁剪为禁用并输出脱敏诊断告警（ADR-019 A2）。
func (s *Service) resolvePlaybookTargets(ctx context.Context, req PlaybookRequest) ([]TargetNode, error) {
	opts := targetResolveOpts{
		clipFA: true, allowDNS: req.AllowDNSResolve, allowAdHocRules: req.AllowAdHocRules, scopeAction: "playbook execution",
	}
	if selReq, ok := req.Selection.Get(); ok {
		return s.resolveTargetsViaMergedSelection(ctx, unifiedSelectionMergeInput{
			selection: selReq, explicit: req.Targets, selector: algebraic.Some(req.Playbook.Target()),
			cliOptions: req.CLIOptions, opts: opts,
		})
	}
	return s.resolveTargetsWithPolicy(ctx, req.Targets, algebraic.Some(req.Playbook.Target()), req.CLIOptions, nil, nil, opts)
}

// resolveBatchTargets 统一解析、去重、筛选并按 NodeID 确定性排序 BatchExec 目标节点集合，
// 保证门控绑定中的 NodeIDs 与连接计划集合摘要完全由显式输入确定（零随机/map 迭代漂移）。
func (s *Service) resolveBatchTargets(ctx context.Context, req BatchExecRequest) ([]TargetNode, error) {
	opts := targetResolveOpts{
		clipFA: s.disallowForwardAgent, allowDNS: req.AllowDNSResolve, allowAdHocRules: req.AllowAdHocRules, scopeAction: "batch_exec",
	}
	if selReq, ok := req.Selection.Get(); ok {
		return s.resolveTargetsViaMergedSelection(ctx, unifiedSelectionMergeInput{
			selection: selReq, explicit: req.Targets, selector: req.Selector,
			cliOptions: req.CLIOptions, excludeNodes: req.ExcludeNodes, excludeTags: req.ExcludeTags, opts: opts,
		})
	}
	return s.resolveTargetsWithPolicy(ctx, req.Targets, req.Selector, req.CLIOptions, req.ExcludeNodes, req.ExcludeTags, opts)
}

func (s *Service) resolveTargetsViaMergedSelection(ctx context.Context, in unifiedSelectionMergeInput) ([]TargetNode, error) {
	merged, err := autoplan.MergeUnifiedSelectionRequest(autoplan.SelectionMergeSpec{
		Selection: in.selection, Selector: in.selector, CLIOptions: in.cliOptions,
		ExcludeNodes: in.excludeNodes, ExcludeTags: in.excludeTags,
		ClipForwardAgent: in.opts.clipFA, DisallowForwardAgent: s.disallowForwardAgent,
		AllowDNSResolve: in.opts.allowDNS, AllowAdHocRules: in.opts.allowAdHocRules,
	})
	if err != nil {
		return nil, err
	}
	if len(in.explicit) == 0 {
		return s.resolveTargetsViaInventorySelection(ctx, merged, in.opts)
	}
	explicit, err := s.validateAndClipExplicitTargets(ctx, in.explicit, in.opts)
	if err != nil {
		return nil, err
	}
	survivingExplicit, err := filterExplicitTargetsWithSelection(ctx, explicit, merged)
	if err != nil {
		return nil, err
	}
	var survivingInv []TargetNode
	if merged.All || len(merged.Nodes) > 0 || len(merged.Tags) > 0 || len(merged.Targets) > 0 {
		invTargets, invErr := s.resolveTargetsViaInventorySelection(ctx, merged, in.opts)
		if invErr != nil && !errors.Is(invErr, resolver.ErrNoTargets) && !errors.Is(invErr, ErrNoTargets) {
			return nil, invErr
		}
		survivingInv = invTargets
	}
	return mergeDeduplicatedTargets(survivingExplicit, survivingInv)
}

func (s *Service) resolveTargetsViaInventorySelection(ctx context.Context, req resolver.SelectionRequest, opts targetResolveOpts) ([]TargetNode, error) {
	if s.inventory == nil {
		return nil, ErrInventoryUnavailable
	}
	if s.disallowForwardAgent {
		// 纵深防线：MCP / 受限自动化视图在进入资产解析边界前恒强制关断 DNS 解析与 AdHocRules 自动路由（ADR-021 R-B4）。
		req.AllowDNSResolve = false
		req.AllowAdHocRules = false
	}
	selRes, err := s.inventory.ResolveSelection(ctx, req)
	if err != nil {
		return nil, err
	}
	return s.selectionItemsToTargetNodes(ctx, selRes.Items(), opts)
}

func (s *Service) validateAndClipExplicitTargets(ctx context.Context, explicit []TargetNode, opts targetResolveOpts) ([]TargetNode, error) {
	seen := make(map[inventory.NodeID]bool, len(explicit))
	out := make([]TargetNode, len(explicit))
	for i, t := range explicit {
		if !t.IsValid() {
			return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "targets"), domi18n.Int("index", i))
		}
		if seen[t.nodeID] {
			return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyUCAutoDupTargetNode, domi18n.BoundStr("node", t.nodeID.String()))
		}
		seen[t.nodeID] = true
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

func filterExplicitTargetsWithSelection(ctx context.Context, explicit []TargetNode, merged resolver.SelectionRequest) ([]TargetNode, error) {
	byID := make(map[string]TargetNode, len(explicit))
	ids := make([]string, len(explicit))
	for i, t := range explicit {
		id := t.nodeID.String()
		byID[id] = t
		ids[i] = id
	}
	selReq := resolver.SelectionRequest{
		Targets:          ids,
		ExcludeNodes:     merged.ExcludeNodes,
		ExcludeTags:      merged.ExcludeTags,
		PlaybookSelector: merged.PlaybookSelector,
	}
	res, err := resolver.ResolveSelection(ctx, autoplan.ZeroVal[inventory.Graph](), selReq, func(_ context.Context, spec string, _ option.OptionLayer, _, _ bool) (resolver.ResolvedTargetSummary, error) {
		t, ok := byID[spec]
		if !ok {
			return resolver.ResolvedTargetSummary{}, resolver.ErrAssetNotFound
		}
		return resolver.ResolvedTargetSummary{
			RawInput: spec, NodeLabel: t.nodeID.String(), OriginKind: option.OriginManaged,
			Aliases: t.aliases, Tags: t.tags, Plan: t.plan, Payload: t,
		}, nil
	})
	if err != nil {
		if errors.Is(err, resolver.ErrNoTargets) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]TargetNode, 0, len(res.Items()))
	for _, it := range res.Items() {
		if t, ok := it.Summary.Payload.(TargetNode); ok && t.IsValid() {
			out = append(out, t)
		}
	}
	return out, nil
}

func mergeDeduplicatedTargets(a, b []TargetNode) ([]TargetNode, error) {
	seen := make(map[inventory.NodeID]bool, len(a)+len(b))
	out := make([]TargetNode, 0, len(a)+len(b))
	for _, group := range [2][]TargetNode{a, b} {
		for _, t := range group {
			if seen[t.nodeID] {
				continue
			}
			seen[t.nodeID] = true
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil, ErrNoTargets
	}
	slices.SortFunc(out, func(x, y TargetNode) int { return x.nodeID.Compare(y.nodeID) })
	return out, nil
}

func (s *Service) selectionItemsToTargetNodes(ctx context.Context, items []resolver.SelectionItem, opts targetResolveOpts) ([]TargetNode, error) {
	out := make([]TargetNode, 0, len(items))
	for _, it := range items {
		rt, ok := it.Summary.Payload.(ucinv.ResolvedTarget)
		if !ok || !rt.IsValid() {
			return nil, ErrInvalidRequest
		}
		connPlan := rt.Plan()
		if opts.clipFA && targetHasForwardAgent(rt) {
			autoplan.EmitForwardAgentClippedDiag(ctx, s.diagSink, it.NodeID.String(), opts.scopeAction)
			clipped, cErr := connPlan.WithoutForwardAgent()
			if cErr != nil {
				return nil, domi18n.WrapSentinel(ErrInvalidRequest, cErr)
			}
			connPlan = clipped
		}
		tn, err := NewTargetNode(TargetNodeSpec{
			NodeID:               it.NodeID,
			PolicySubjects:       it.PolicySubjects,
			Aliases:              rt.Aliases(),
			Plan:                 connPlan,
			Tags:                 rt.EffectiveTags(),
			DefaultProfile:       rt.NodeExecution(),
			Privilege:            rt.Privilege(),
			PrivilegePasswordRef: rt.PrivilegePasswordRef(),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, tn)
	}
	return out, nil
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
		// MCP / 受限自动化视图强制物理封禁网络 DNS 解析与顶层只读 AdHocRules 自动路由（ADR-021 R-B4）。
		opts.allowDNS = false
		opts.allowAdHocRules = false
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
	// 显式 targets 未经 sel 筛选，需在 filterAndSortTargets 施加 sel 过滤；
	// 来自库存选择器的候选集已由 resolveTargetsViaInventorySelection 完成权威 sel 求值（含 Host 别名解析、Profile.Tags 与 sel 排除），不再二次反杀。
	applySelFilter := hasSel && len(explicit) > 0
	return filterAndSortTargets(candidates, sel, applySelFilter, exNodes, exTags)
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
		return s.validateAndClipExplicitTargets(ctx, explicit, opts)
	}
	if !hasSel {
		return nil, ErrNoTargets
	}
	selReq := autoplan.SelectionRequestFromSelector(sel, cliOpts, exNodes, exTags, opts.allowDNS, opts.allowAdHocRules)
	return s.resolveTargetsViaInventorySelection(ctx, selReq, opts)
}

func aliasesInNodeIDs(aliases []inventory.Alias, ids []inventory.NodeID) bool {
	if len(aliases) == 0 || len(ids) == 0 {
		return false
	}
	for _, a := range aliases {
		aStr := a.String()
		for _, id := range ids {
			if id.String() == aStr {
				return true
			}
		}
	}
	return false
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
		if (hasSel && !sel.MatchesNodeWithAliases(t.nodeID, t.aliases, t.tags)) || isTargetNodeExcluded(t, exNodes, exTags) {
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

func isTargetNodeExcluded(t TargetNode, exNodes []inventory.NodeID, exTags []inventory.Tag) bool {
	if autoplan.IsNodeExcluded(t.nodeID, t.tags, exNodes, exTags) {
		return true
	}
	return aliasesInNodeIDs(t.aliases, exNodes)
}
