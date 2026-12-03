package inventory

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invmutate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/ports"
)

// ServiceConfig 定义资产与目标解析用例服务 Service 的显式出站依赖配置（ADR-021）。
type ServiceConfig struct {
	Env                      ports.EnvPort
	GlobalOptions            option.OptionLayer
	DefaultExecution         algebraic.Option[execution.LaunchProfile] // 可选全局默认执行启动配置（7 级执行继承链 Global 层）
	AllowAdHocRules          bool                                      // ADR-021 R-B4：正向失败关闭开关（零值 false），仅显式 CLI/TUI/SFTP/Mux 入口可置 true
	AdHocRules               inventory.AdHocRuleSet                    // 可选顶层只读 adhoc_rules；零值视作空规则集
	LegacyConfigDetectedPath string                                    // 可选：由组合根经无条件文件名级只读 Lstat 双通道探测注入的旧版配置路径提示（纯数据，本包禁触旧文件）
	MaxJumpDepth             int
	Store                    ports.InventoryStore
	Gate                     gate.Authorizer
	Vault                    ports.SecretVault
	VaultControl             ports.VaultControlPort
	VaultControlRouter       ports.VaultControlRouter
	KeySigner                ports.KeySignerPort
	Interaction              ports.InteractionPort
	Credential               *credential.Service
	Clock                    ports.Clock
	Entropy                  ports.Entropy
	Importers                []ports.FormatImporter
	KnownStores              []string
	DefaultEnrollTTL         algebraic.Duration
	DNSResolver              ports.DNSResolverPort // 可选：全仓统一网络 DNS 解析端口（自定义 DNS → 系统 DNS）
	HasDNSOverride           bool                  // 是否启用运行期 --dns-server / XOPS_DNS_SERVERS 覆写（联动 INV-E2 凭据防线）
	DiagnosticSink           ports.DiagnosticSink  // 可选：ADR-019 C3 无锁脱敏诊断输出接收端口（nil 时零开销）
}

// pendingEnrollState 承载在原 Service 与 ForMCPSandbox() 沙箱视图间并发共享的活跃首连暂存租约状态。
type pendingEnrollState struct {
	mu                sync.Mutex
	activePins        map[security.OperationID][]inventory.PendingSecretRef
	activeEnrollNodes map[security.OperationID]inventory.NodeID
}

// Service 是 XOps v2 全量资产管理、目标解析与首连登记用例服务；
// 零值恒未初始化并失败关闭，同时实现 credential.PendingSecretRefProvider。
//
//xops:opaque
//xops:failclosed
type Service struct {
	env                      ports.EnvPort
	globalOptions            option.OptionLayer
	defaultExecution         algebraic.Option[execution.LaunchProfile]
	allowAdHocRules          bool
	adHocRules               inventory.AdHocRuleSet // 解析期规则集（ForMCPSandbox 强制锁死为空）
	guardAdHocRules          inventory.AdHocRuleSet // 变更守卫与 Doctor 观测的只读顶层 adhoc_rules（跨沙箱保留防投毒）
	mcpSandbox               bool
	legacyConfigDetectedPath string
	maxJumpDepth             int
	store                    ports.InventoryStore
	gate                     gate.Authorizer
	vault                    ports.SecretVault
	vaultControl             ports.VaultControlPort
	vaultControlRouter       ports.VaultControlRouter
	keySigner                ports.KeySignerPort
	interaction              ports.InteractionPort
	credSvc                  *credential.Service
	clock                    ports.Clock
	entropy                  ports.Entropy
	importers                map[string]ports.FormatImporter
	knownStores              []string
	hasKnownStores           bool
	defaultEnrollTTL         algebraic.Duration
	dnsResolver              ports.DNSResolverPort
	hasDNSOverride           bool
	diagSink                 ports.DiagnosticSink
	pending                  *pendingEnrollState
	valid                    bool
}

// NewService 校验配置项并构造资产与目标解析 Service。
func NewService(cfg ServiceConfig) (*Service, error) {
	if err := cfg.GlobalOptions.Validate(); err != nil {
		return nil, domi18n.WrapS(ErrInvalidConfig, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "GlobalOptions"))
	}
	if prof, ok := cfg.DefaultExecution.Get(); ok && !prof.IsValid() {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "DefaultExecution"))
	}
	maxDepth := invresolve.PickIf(cfg.MaxJumpDepth == 0, defaultMaxJumpDepth, cfg.MaxJumpDepth)
	if maxDepth < 0 || maxDepth > maxAllowedJumpDepth {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldRange, domi18n.Str("field", "MaxJumpDepth"), domi18n.Int("value", cfg.MaxJumpDepth), domi18n.Int("min", 0), domi18n.Int("max", maxAllowedJumpDepth))
	}
	if cfg.DefaultEnrollTTL.IsNegative() {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "DefaultEnrollTTL"))
	}
	importers, err := invresolve.BuildImporterRegistry(cfg.Importers)
	var knownStores []string
	if err == nil {
		knownStores, err = credential.NormalizeKnownStores(cfg.KnownStores, ErrInvalidConfig)
	}
	if err != nil {
		return nil, err
	}
	rules := invresolve.PickIf(cfg.AdHocRules.IsValid(), cfg.AdHocRules, inventory.EmptyAdHocRuleSet())
	svc := &Service{
		env: cfg.Env, globalOptions: cfg.GlobalOptions.Compose(option.UnsetOptionLayer()),
		defaultExecution: cfg.DefaultExecution, allowAdHocRules: cfg.AllowAdHocRules,
		adHocRules: rules, guardAdHocRules: rules,
		legacyConfigDetectedPath: strings.TrimSpace(cfg.LegacyConfigDetectedPath),
		maxJumpDepth:             maxDepth, store: cfg.Store, gate: cfg.Gate, vault: cfg.Vault, vaultControl: cfg.VaultControl,
		vaultControlRouter: cfg.VaultControlRouter,
		keySigner:          cfg.KeySigner, interaction: cfg.Interaction, credSvc: cfg.Credential, clock: cfg.Clock, entropy: cfg.Entropy,
		importers: importers, knownStores: knownStores, hasKnownStores: cfg.KnownStores != nil,
		defaultEnrollTTL: invresolve.PickIf(cfg.DefaultEnrollTTL.IsZero(), algebraic.FromStdDuration(defaultPendingEnrollTTL), cfg.DefaultEnrollTTL),
		dnsResolver:      cfg.DNSResolver, hasDNSOverride: cfg.HasDNSOverride,
		diagSink: cfg.DiagnosticSink,
		pending: &pendingEnrollState{
			activePins:        make(map[security.OperationID][]inventory.PendingSecretRef),
			activeEnrollNodes: make(map[security.OperationID]inventory.NodeID),
		},
		valid: true,
	}
	if svc.credSvc == nil && svc.gate != nil && svc.vault != nil && svc.clock != nil && svc.entropy != nil {
		if svc.credSvc, err = credential.NewService(credential.ServiceConfig{
			Gate: svc.gate, Vault: svc.vault, VaultControl: svc.vaultControl, VaultControlRouter: svc.vaultControlRouter, Store: svc.store,
			Interaction: svc.interaction, Clock: svc.clock, Entropy: svc.entropy, PendingRefs: svc, KnownStores: svc.knownStores,
		}); err != nil {
			return nil, domi18n.WrapS(ErrInvalidConfig, err, domi18n.KeyUCInvInitCredSvcFailed)
		}
	}
	return svc, nil
}

// ForMCPSandbox 返回共享底层存储、门控与活跃首连租约状态（pendingMu/activePins/activeEnrollNodes）的物理隔离 MCP 沙箱视图（ADR-021 R-B4）：
//   - 强制锁死 allowAdHocRules=false 与解析期 adHocRules=EmptyAdHocRuleSet()；
//   - 保留 guardAdHocRules 供 DeleteProfile / UpdateProfile 阻断跨界投毒人类 CLI；
//   - 将全部已注册 FormatImporter 经只实现 ports.FormatImporter 的窄包装器剥离 FileFormatImporter 能力；
//   - 标记 mcpSandbox=true 并置空 Interaction 与 DNSResolver，物理禁止文件导入、FollowIncludes、ImportSyncPrune 与 DNS 探测。
func (s *Service) ForMCPSandbox() *Service {
	if s == nil || !s.valid {
		return s
	}
	cp := *s
	cp.allowAdHocRules = false
	cp.adHocRules = inventory.EmptyAdHocRuleSet()
	cp.mcpSandbox = true
	cp.interaction = nil
	cp.dnsResolver = nil
	cp.importers = invresolve.WrapStreamOnlyImporters(s.importers)
	return &cp
}

// DefaultExecution 返回服务装配的全局默认执行启动配置（7 级执行继承链 Global 层）；未初始化时返回 None。
func (s *Service) DefaultExecution() algebraic.Option[execution.LaunchProfile] {
	if s == nil || !s.valid {
		return algebraic.None[execution.LaunchProfile]()
	}
	return s.defaultExecution
}

// ActivePendingSecretRefs 返回当前全部活跃或 Uncertain 首连暂存租约钉住的凭据引用快照（实现 credential.PendingSecretRefProvider）。
func (s *Service) ActivePendingSecretRefs() []inventory.PendingSecretRef {
	if s == nil || !s.valid {
		return nil
	}
	out, _ := s.mergePendingRefsExcluding(invresolve.ZeroVal[security.OperationID](), nil)
	return out
}

func (s *Service) mergePendingRefsExcluding(exclude security.OperationID, extra []inventory.PendingSecretRef) ([]inventory.PendingSecretRef, error) {
	if err := invresolve.ValidateExtraPending(extra); err != nil {
		return nil, err
	}
	var out []inventory.PendingSecretRef
	if s != nil && s.pending != nil {
		s.pending.mu.Lock()
		for leaseID, pins := range s.pending.activePins {
			if !exclude.IsValid() || !leaseID.Equal(exclude) {
				out = append(out, pins...)
			}
		}
		s.pending.mu.Unlock()
	}
	out = append(out, extra...)
	slices.SortFunc(out, func(a, b inventory.PendingSecretRef) int {
		return cmp.Or(cmp.Compare(a.OwnerID, b.OwnerID), a.Ref.Compare(b.Ref))
	})
	return out, nil
}

func (s *Service) checkCtxReady(ctx context.Context) error {
	switch {
	case s == nil || !s.valid:
		return ErrServiceNotInitialized
	case ctx == nil:
		return ErrNilContext
	default:
		return ctx.Err()
	}
}

func (s *Service) requireStoreAndGate(ctx context.Context, risk algebraic.Option[security.RiskLevel]) error {
	if err := s.checkCtxReady(ctx); err != nil {
		return err
	}
	switch {
	case s.store == nil:
		return ErrStoreUnavailable
	case s.gate == nil:
		return ErrGateUnavailable
	case risk.IsSome() && !risk.OrElse(invresolve.ZeroVal[security.RiskLevel]()).IsValid():
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel"))
	}
	return nil
}

func (s *Service) isStrictAgentOrMCP() bool {
	if s.mcpSandbox {
		return true
	}
	if s.gate == nil {
		return false
	}
	p := s.gate.Profile()
	return p == gate.PolicyProfileStrictAgent || !p.IsValid()
}

//xops:syncclosure
func runInspect[T any](ctx context.Context, s *Service, action, summary string, risk algebraic.Option[security.RiskLevel], approval algebraic.Option[gate.ApprovalSubmission], stream *events.OperationStream, fn func(context.Context) (T, error)) (out T, err error) {
	defer closeIfNonNil(stream)
	if err = s.requireStoreAndGate(ctx, risk); err != nil {
		return out, err
	}
	gateReq, err := credential.BuildGateRequest[security.CapInspect](security.CapabilityInspect, toolInventory, action, "", nil, risk.OrElse(security.RiskSafe), summary, approval, stream)
	if err != nil {
		return out, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	err = gate.WithAuthorized[security.CapInspect](ctx, s.gate, gateReq, func(c context.Context, _ gate.Authorized[security.CapInspect]) (rErr error) {
		out, rErr = fn(c)
		return rErr
	})
	return out, err // 保留受权回调返回的诊断结构体（如 ValidateDAG.Cycles）；门控拒绝时 out 保持零值
}

//xops:syncclosure
func runMutate[T any](ctx context.Context, s *Service, action string, target credential.GateTargetBinding, params map[string]string, summary string, risk algebraic.Option[security.RiskLevel], approval algebraic.Option[gate.ApprovalSubmission], stream *events.OperationStream, fn func(context.Context, invmutate.GuardInput) (T, string, string, error)) (out T, err error) {
	defer closeIfNonNil(stream)
	if err = s.requireStoreAndGate(ctx, risk); err != nil {
		return out, err
	}
	// 单调风险下界（Join-Semilattice）：资产写操作固有风险至少为 RiskModerate，调用方仅可抬升至 RiskDangerous，绝不可降级为 RiskSafe 绕过审批。
	effRisk := credential.EnforceMinRisk(security.RiskModerate, risk)
	gateReq, err := credential.BuildGateRequestWithTarget[security.CapMutate](security.CapabilityMutate, toolInventory, action, target, params, effRisk, summary, approval, stream)
	if err != nil {
		return out, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	err = gate.WithAuthorized[security.CapMutate](ctx, s.gate, gateReq, func(c context.Context, auth gate.Authorized[security.CapMutate]) (rErr error) {
		var unkCode, unkDetail string
		out, unkCode, unkDetail, rErr = fn(c, s.buildMutationGuardInput(auth.Baseline()))
		_ = credential.ReportOutcomeUnknown(auth, unkCode, unkDetail)
		return rErr
	})
	return out, err
}

// resolveAuthoritativeKnownStores 查询并聚合实时权威凭据存储白名单（knownStores ∪ vaultControl ∪ vaultControlRouter）。
func (s *Service) resolveAuthoritativeKnownStores(ctx context.Context, base inventory.Graph) ([]string, bool, error) {
	if !s.hasKnownStores && s.vaultControl == nil && s.vaultControlRouter == nil {
		fallback := base.KnownStores()
		return fallback, len(fallback) > 0, nil
	}
	vaultStores, err := credential.CollectLiveVaultKnownStores(ctx, s.vaultControl, s.vaultControlRouter)
	if err != nil {
		return nil, true, domi18n.Wrap(err, domi18n.KeyUCInvQueryStoresFailed)
	}
	return credential.MergeSortedUniqueStrings(s.knownStores, vaultStores), true, nil
}

// buildValidatedGraph 在写前重建并校验全图不变量（含 Profiles、DefaultIdentity、Tarjan DAG 与权威 6 位置凭据存储白名单）。
func (s *Service) buildValidatedGraph(
	ctx context.Context,
	base inventory.Graph,
	hosts []inventory.Host,
	idents []inventory.Identity,
	profiles []inventory.Profile,
	defaultIdent algebraic.Option[inventory.IdentityID],
	nodes []inventory.Node,
) (inventory.Graph, error) {
	knownStores, authoritative, err := s.resolveAuthoritativeKnownStores(ctx, base)
	if err != nil {
		return invresolve.ZeroVal[inventory.Graph](), err
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: hosts, Identities: idents, Profiles: profiles, DefaultIdentity: defaultIdent,
		Nodes: nodes, KnownStores: knownStores, MaxJumpDepth: s.maxJumpDepth,
	})
	if err != nil {
		return invresolve.ZeroVal[inventory.Graph](), err
	}
	if authoritative && len(knownStores) == 0 {
		if err := g.ValidateSecretStores(nil); err != nil {
			return invresolve.ZeroVal[inventory.Graph](), err
		}
	}
	return g, nil
}

func (s *Service) loadSnapshotAt(ctx context.Context, expRev algebraic.Option[ports.Revision]) (ports.InventorySnapshot, error) {
	snap, err := s.store.Load(ctx)
	if err != nil {
		return invresolve.ZeroVal[ports.InventorySnapshot](), err
	}
	if exp, ok := expRev.Get(); ok && !snap.Revision().Equal(exp) {
		return invresolve.ZeroVal[ports.InventorySnapshot](), ports.ErrRevisionConflict
	}
	return snap, nil
}

func (s *Service) commitGraphCAS(ctx context.Context, baseRev ports.Revision, nextGraph inventory.Graph, missingCode string) (fsm.DurabilityStatus, ports.Revision, ports.DurabilityOutcome, string, error) {
	status, newRev, out, reason, commitErr := credential.CommitGraphCAS(ctx, s.store, baseRev, nextGraph)
	switch status {
	case fsm.DurabilityCommitted:
		return status, newRev, out, "", nil
	case fsm.DurabilityNotApplied:
		if errors.Is(commitErr, ports.ErrRevisionConflict) {
			return status, invresolve.ZeroVal[ports.Revision](), out, "", commitErr
		}
		return status, invresolve.ZeroVal[ports.Revision](), out, "", invresolve.WrapCommitError(ErrCommitNotApplied, reason, commitErr)
	case fsm.DurabilityAppliedNotDurable:
		return status, invresolve.ZeroVal[ports.Revision](), out, "uncertain_durability", invresolve.WrapCommitError(ErrUncertainDurability, reason, commitErr)
	default:
		code := invresolve.PickIf(out.IsValid() && out.Status() == fsm.DurabilityCommitted && !newRev.IsValid(), missingCode, "commit_outcome_unknown")
		return fsm.DurabilityOutcomeUnknown, invresolve.ZeroVal[ports.Revision](), out, code, invresolve.WrapCommitError(ErrCommitOutcomeUnknown, reason, commitErr)
	}
}

func (s *Service) buildMutationGuardInput(baseline gate.AuthorizedBaseline) invmutate.GuardInput {
	s.pending.mu.Lock()
	defer s.pending.mu.Unlock()
	return invmutate.BuildGuardInput(baseline, s.globalOptions.Proxy(), s.guardAdHocRules, s.pending.activeEnrollNodes, s.mcpSandbox)
}

func (s *Service) snapshotActiveEnrollNodes() map[inventory.NodeID]bool {
	s.pending.mu.Lock()
	defer s.pending.mu.Unlock()
	if len(s.pending.activeEnrollNodes) == 0 {
		return nil
	}
	out := make(map[inventory.NodeID]bool, len(s.pending.activeEnrollNodes))
	for _, nid := range s.pending.activeEnrollNodes {
		if nid.IsValid() {
			out[nid] = true
		}
	}
	return out
}

func (s *Service) setActiveEnrollNode(leaseID security.OperationID, nodeID inventory.NodeID, active bool) {
	s.pending.mu.Lock()
	defer s.pending.mu.Unlock()
	if !active || !nodeID.IsValid() {
		delete(s.pending.activeEnrollNodes, leaseID)
		return
	}
	s.pending.activeEnrollNodes[leaseID] = nodeID
}
