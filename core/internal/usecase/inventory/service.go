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

type ServiceConfig struct {
	Env                      ports.EnvPort
	GlobalOptions            option.OptionLayer
	DefaultExecution         algebraic.Option[execution.LaunchProfile]
	AllowAdHocRules          bool
	AdHocRules               inventory.AdHocRuleSet
	LegacyConfigDetectedPath string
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
	DNSResolver              ports.DNSResolverPort
	HasDNSOverride           bool
	DiagnosticSink           ports.DiagnosticSink
}

type pendingEnrollState struct {
	mu                sync.Mutex
	activePins        map[security.OperationID][]inventory.PendingSecretRef
	activeEnrollNodes map[security.OperationID]inventory.NodeID
}

var _ credential.PendingSecretRefProvider = (*Service)(nil)

//xops:opaque
//xops:failclosed
type Service struct {
	env                      ports.EnvPort
	globalOptions            option.OptionLayer
	defaultExecution         algebraic.Option[execution.LaunchProfile]
	allowAdHocRules          bool
	adHocRules               inventory.AdHocRuleSet
	guardAdHocRules          inventory.AdHocRuleSet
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

func NewService(cfg ServiceConfig) (*Service, error) {
	if err := cfg.GlobalOptions.Validate(); err != nil {
		return nil, domi18n.WrapS(ErrInvalidConfig, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "GlobalOptions"))
	}
	if prof, ok := cfg.DefaultExecution.Get(); ok && !prof.IsValid() {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "DefaultExecution"))
	}
	maxDepth := cmp.Or(cfg.MaxJumpDepth, defaultMaxJumpDepth)
	if maxDepth < 0 || maxDepth > maxAllowedJumpDepth {
		return nil, domi18n.EF(
			ErrInvalidConfig,
			domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "MaxJumpDepth"),
			domi18n.Int("value", cfg.MaxJumpDepth),
			domi18n.Int("min", 0),
			domi18n.Int("max", maxAllowedJumpDepth),
		)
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
	rules := cfg.AdHocRules
	if !rules.IsValid() {
		rules = inventory.EmptyAdHocRuleSet()
	}
	enrollTTL := cfg.DefaultEnrollTTL
	if enrollTTL.IsZero() {
		enrollTTL = algebraic.FromStdDuration(defaultPendingEnrollTTL)
	}
	svc := &Service{
		env: cfg.Env, globalOptions: cfg.GlobalOptions.Compose(option.UnsetOptionLayer()),
		defaultExecution: cfg.DefaultExecution, allowAdHocRules: cfg.AllowAdHocRules,
		adHocRules: rules, guardAdHocRules: rules,
		legacyConfigDetectedPath: strings.TrimSpace(cfg.LegacyConfigDetectedPath),
		maxJumpDepth:             maxDepth, store: cfg.Store, gate: cfg.Gate, vault: cfg.Vault, vaultControl: cfg.VaultControl,
		vaultControlRouter: cfg.VaultControlRouter,
		keySigner:          cfg.KeySigner, interaction: cfg.Interaction, credSvc: cfg.Credential, clock: cfg.Clock, entropy: cfg.Entropy,
		importers: importers, knownStores: knownStores, hasKnownStores: cfg.KnownStores != nil,
		defaultEnrollTTL: enrollTTL,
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
			AdHocRules: svc.guardAdHocRules,
		}); err != nil {
			return nil, domi18n.WrapS(ErrInvalidConfig, err, domi18n.KeyUCInvInitCredSvcFailed)
		}
	}
	return svc, nil
}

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
	cp.keySigner = nil
	cp.importers = invresolve.WrapStreamOnlyImporters(s.importers)
	return &cp
}

func (s *Service) DefaultExecution() algebraic.Option[execution.LaunchProfile] {
	if s == nil || !s.valid {
		return algebraic.None[execution.LaunchProfile]()
	}
	return s.defaultExecution
}

func (s *Service) ActivePendingSecretRefs() []inventory.PendingSecretRef {
	if s == nil || !s.valid {
		return nil
	}
	out, _ := s.mergePendingRefsExcluding(algebraic.Zero[security.OperationID](), nil)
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
	case risk.IsSome() && !risk.OrElse(algebraic.Zero[security.RiskLevel]()).IsValid():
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
func runInspect[T any](
	ctx context.Context,
	s *Service,
	action, summary string,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
	stream *events.OperationStream,
	fn func(context.Context) (T, error),
) (out T, err error) {
	defer closeIfNonNil(stream)
	if err = s.requireStoreAndGate(ctx, risk); err != nil {
		return out, err
	}
	gateReq, err := credential.BuildGateRequest[security.CapInspect](security.CapabilityInspect, toolInventory, action, "", nil, risk.OrElse(security.RiskSafe), summary, approver, stream)
	if err != nil {
		return out, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	err = gate.WithAuthorized[security.CapInspect](ctx, s.gate, gateReq, func(c context.Context, _ gate.Authorized[security.CapInspect]) (rErr error) {
		out, rErr = fn(c)
		return rErr
	})
	return out, err
}

//xops:syncclosure
func runMutate[T any](
	ctx context.Context,
	s *Service,
	action string,
	target credential.GateTargetBinding,
	params map[string]string,
	summary string,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
	stream *events.OperationStream,
	fn func(context.Context, invmutate.GuardInput) (T, string, string, error),
) (out T, err error) {
	defer closeIfNonNil(stream)
	if err = s.requireStoreAndGate(ctx, risk); err != nil {
		return out, err
	}
	effRisk := credential.EnforceMinRisk(security.RiskModerate, risk)
	gateReq, err := credential.BuildGateRequestWithTarget[security.CapMutate](security.CapabilityMutate, toolInventory, action, target, params, effRisk, summary, approver, stream)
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
		return algebraic.Zero[inventory.Graph](), err
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: hosts, Identities: idents, Profiles: profiles, DefaultIdentity: defaultIdent,
		Nodes: nodes, KnownStores: knownStores, MaxJumpDepth: s.maxJumpDepth,
	})
	if err != nil {
		return algebraic.Zero[inventory.Graph](), err
	}
	if authoritative && len(knownStores) == 0 {
		if err := g.ValidateSecretStores(nil); err != nil {
			return algebraic.Zero[inventory.Graph](), err
		}
	}
	return g, nil
}

func (s *Service) loadSnapshotAt(ctx context.Context, expRev algebraic.Option[ports.Revision]) (ports.InventorySnapshot, error) {
	snap, err := s.store.Load(ctx)
	if err != nil {
		return algebraic.Zero[ports.InventorySnapshot](), err
	}
	if exp, ok := expRev.Get(); ok && !snap.Revision().Equal(exp) {
		return algebraic.Zero[ports.InventorySnapshot](), ports.ErrRevisionConflict
	}
	return snap, nil
}

func (s *Service) commitGraphCAS(
	ctx context.Context,
	baseRev ports.Revision,
	nextGraph inventory.Graph,
	missingCode string,
) (fsm.DurabilityStatus, ports.Revision, ports.DurabilityOutcome, string, error) {
	status, newRev, out, reason, commitErr := credential.CommitGraphCAS(ctx, s.store, baseRev, nextGraph)
	switch status {
	case fsm.DurabilityCommitted:
		return status, newRev, out, "", nil
	case fsm.DurabilityNotApplied:
		if errors.Is(commitErr, ports.ErrRevisionConflict) {
			return status, algebraic.Zero[ports.Revision](), out, "", commitErr
		}
		return status, algebraic.Zero[ports.Revision](), out, "", invresolve.WrapCommitError(ErrCommitNotApplied, reason, commitErr)
	case fsm.DurabilityAppliedNotDurable:
		return status, algebraic.Zero[ports.Revision](), out, "uncertain_durability", invresolve.WrapCommitError(ErrUncertainDurability, reason, commitErr)
	default:
		code := "commit_outcome_unknown"
		if out.IsValid() && out.Status() == fsm.DurabilityCommitted && !newRev.IsValid() {
			code = missingCode
		}
		return fsm.DurabilityOutcomeUnknown, algebraic.Zero[ports.Revision](), out, code, invresolve.WrapCommitError(ErrCommitOutcomeUnknown, reason, commitErr)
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
