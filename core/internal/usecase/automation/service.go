package automation

import (
	"cmp"
	"context"
	"errors"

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
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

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
	ensureStoresUnlocked func(ctx context.Context, stores []string, approver ports.ApprovalPort) error
	bus                  *events.SystemBus
	diagSink             ports.DiagnosticSink
	sandbox              autoplan.SandboxResolutionPolicy
	defaultExecution     algebraic.Option[execution.LaunchProfile]
	defaultConcurrency   int
	maxScriptBytes       int64
	maxTemplateBytes     int64
	maxCopyBytes         int64
	valid                bool
}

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
	conc := cmp.Or(cfg.DefaultConcurrency, defaultConcurrency)
	maxScript := cmp.Or(cfg.MaxScriptBytes, defaultMaxScriptBytes)
	maxTmpl := cmp.Or(cfg.MaxTemplateBytes, defaultMaxTemplateSize)
	maxCopy := cmp.Or(cfg.MaxCopyBytes, defaultMaxCopyBytes)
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
		interaction: cfg.Interaction, ensureStoresUnlocked: cfg.EnsureStoresUnlocked, bus: cfg.SystemBus, diagSink: cfg.DiagnosticSink,
		sandbox:            autoplan.NewSandboxResolutionPolicy(cfg.DisallowForwardAgent, cfg.DisallowForwardX11),
		defaultExecution:   cfg.DefaultExecution,
		defaultConcurrency: conc, maxScriptBytes: maxScript,
		maxTemplateBytes: maxTmpl, maxCopyBytes: maxCopy, valid: true,
	}, nil
}

func (s *Service) enforceStrictPaths() bool {
	return s.gate.Profile() != gate.PolicyProfileDirectOperator
}

func (s *Service) preUnlockTargetStores(ctx context.Context, targets []TargetNode, extraRef algebraic.Option[secret.Ref], approver ports.ApprovalPort) error {
	if s.ensureStoresUnlocked == nil || len(targets) == 0 {
		return nil
	}
	stores := autoplan.CollectTargetSecretStores(toTargetMetas(targets), extraRef)
	if len(stores) == 0 {
		return nil
	}
	return s.ensureStoresUnlocked(ctx, stores, approver)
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
	c := cmp.Or(requested, s.defaultConcurrency)
	if c < 1 || c > maxConcurrency {
		return 0, domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "concurrency"),
			domi18n.Int("value", requested),
			domi18n.Int("min", 1),
			domi18n.Int("max", maxConcurrency),
		)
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
	clipX11         bool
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

func (s *Service) resolvePlaybookTargets(ctx context.Context, req PlaybookRequest) ([]TargetNode, error) {
	opts := targetResolveOpts{
		clipFA: true, clipX11: true, allowDNS: req.AllowDNSResolve, allowAdHocRules: req.AllowAdHocRules, scopeAction: "playbook execution",
	}
	if selReq, ok := req.Selection.Get(); ok {
		return s.resolveTargetsViaMergedSelection(ctx, unifiedSelectionMergeInput{
			selection: selReq, explicit: req.Targets, selector: algebraic.Some(req.Playbook.Target()),
			cliOptions: req.CLIOptions, opts: opts,
		})
	}
	return s.resolveTargetsWithPolicy(ctx, req.Targets, algebraic.Some(req.Playbook.Target()), req.CLIOptions, nil, nil, opts)
}

func (s *Service) resolveBatchTargets(ctx context.Context, req BatchExecRequest) ([]TargetNode, error) {
	opts := targetResolveOpts{
		clipFA: s.sandbox.DisallowForwardAgent, clipX11: s.sandbox.DisallowForwardX11, allowDNS: req.AllowDNSResolve, allowAdHocRules: req.AllowAdHocRules, scopeAction: "batch_exec",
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
		ClipForwardAgent: in.opts.clipFA, ClipForwardX11: in.opts.clipX11, DisallowForwardAgent: s.sandbox.DisallowForwardAgent,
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
	callerHasInc := autoplan.HasCallerSelectionInclusion(in.selection)
	if !callerHasInc {
		if outerSel, hasOuter := in.selector.Get(); hasOuter {
			explicit = autoplan.FilterTargetsBySelector(explicit, outerSel, targetNodeFilterMeta)
		}
	}
	survivingExplicit, err := filterExplicitTargetsWithSelection(ctx, explicit, merged)
	if err != nil {
		return nil, err
	}
	var survivingInv []TargetNode
	if callerHasInc {
		invTargets, invErr := s.resolveTargetsViaInventorySelection(ctx, merged, in.opts)
		if invErr != nil && !errors.Is(invErr, resolver.ErrNoTargets) && !errors.Is(invErr, ErrNoTargets) {
			return nil, invErr
		}
		survivingInv = invTargets
	}
	return autoplan.MergeDeduplicatedTargets(survivingExplicit, survivingInv, targetNodeID)
}

func targetNodeID(t TargetNode) inventory.NodeID { return t.nodeID }

func targetNodeFilterMeta(t TargetNode) (inventory.NodeID, []inventory.Alias, []inventory.Tag) {
	return t.nodeID, t.aliases, t.tags
}

func (s *Service) resolveTargetsViaInventorySelection(ctx context.Context, req resolver.SelectionRequest, opts targetResolveOpts) ([]TargetNode, error) {
	if s.inventory == nil {
		return nil, ErrInventoryUnavailable
	}
	s.sandbox.ClampResolveFlags(&req.AllowDNSResolve, &req.AllowAdHocRules)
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
		if opts.clipX11 && autoplan.PlanHasForwardX11(t.plan) {
			autoplan.EmitForwardX11ClippedDiag(ctx, s.diagSink, t.nodeID.String(), opts.scopeAction)
			clippedPlan, cErr := t.plan.WithoutForwardX11()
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
	summaries := make([]resolver.ExplicitTargetSummary, len(explicit))
	for i, t := range explicit {
		summaries[i] = resolver.ExplicitTargetSummary{
			NodeID: t.nodeID, Aliases: t.aliases, HostID: t.hostID, HostAliases: t.hostAliases,
			Tags: t.tags, Plan: t.plan, Payload: t,
		}
	}
	surviving, err := resolver.FilterExplicitSummaries(ctx, summaries, merged.ExcludeNodes, merged.ExcludeTags)
	if err != nil {
		return nil, err
	}
	out := make([]TargetNode, 0, len(surviving))
	for _, it := range surviving {
		if t, ok := it.Payload.(TargetNode); ok && t.IsValid() {
			out = append(out, t)
		}
	}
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
		if opts.clipX11 && targetHasForwardX11(rt) {
			autoplan.EmitForwardX11ClippedDiag(ctx, s.diagSink, it.NodeID.String(), opts.scopeAction)
			clipped, cErr := connPlan.WithoutForwardX11()
			if cErr != nil {
				return nil, domi18n.WrapSentinel(ErrInvalidRequest, cErr)
			}
			connPlan = clipped
		}
		tn, err := NewTargetNode(TargetNodeSpec{
			NodeID:               it.NodeID,
			DisplayTarget:        resolveDisplayTarget(it.Summary.RawInput, rt.Aliases(), rt.HostAliases()),
			PolicySubjects:       it.PolicySubjects,
			Aliases:              rt.Aliases(),
			HostID:               rt.HostID(),
			HostAliases:          rt.HostAliases(),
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
	s.sandbox.ClampResolveFlags(&opts.allowDNS, &opts.allowAdHocRules)
	if err := cliOpts.Validate(); err != nil {
		return nil, domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CLIOptions"))
	}
	if opts.clipFA {
		if err := autoplan.RejectExplicitForwardAgent(cliOpts); err != nil {
			return nil, err
		}
	}
	if opts.clipX11 {
		if err := autoplan.RejectExplicitForwardX11(cliOpts); err != nil {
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
	applySelFilter := hasSel && len(explicit) > 0
	return autoplan.FilterAndSortTargets(candidates, sel, applySelFilter, exNodes, exTags, targetNodeFilterMeta)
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

func targetHasForwardAgent(resolved ucinv.ResolvedTarget) bool {
	if resolved.Policy().ForwardAgentSpec().IsEnabled() {
		return true
	}
	return autoplan.PlanHasForwardAgent(resolved.Plan())
}

func targetHasForwardX11(resolved ucinv.ResolvedTarget) bool {
	if resolved.Policy().ForwardX11() || resolved.Policy().ForwardX11Trusted() {
		return true
	}
	return autoplan.PlanHasForwardX11(resolved.Plan())
}

func autoCanonSentinels() remotecanon.Sentinels {
	return remotecanon.Sentinels{
		Invalid: ErrInvalidRequest,
		Symlink: ErrSymlinkPolicyDenied,
	}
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
		resolved, err := remotecanon.ResolveCanonicalList(leaseCtx, rfs, paths, "", nil, autoCanonSentinels())
		if err != nil {
			return err
		}
		for _, item := range resolved {
			out[item] = struct{}{}
		}
		return nil
	})
}
