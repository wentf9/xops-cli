package assembly

import (
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

type RememberOpSpec struct {
	Resolved            ucinv.ResolvedTarget
	CLIOptions          option.OptionLayer
	ModeOverride        algebraic.Option[inventory.RememberPromptedMode]
	AllowNonInteractive bool
	Alias               string
	Approver            ports.ApprovalPort
	Stream              *events.OperationStream
}

//xops:opaque
//xops:failclosed
type RememberOrchestrator struct {
	valid                     bool
	strictAgent               bool
	hasDNSOverride            bool
	defaultMode               inventory.RememberPromptedMode
	defaultVaultStore         string
	requireExplicitVaultStore bool
	knownStores               []string
	hasSingleVaultControl     bool
	hasVaultControlRouter     bool
	invStore                  ports.InventoryStore
	clock                     ports.Clock
	entropy                   ports.Entropy
	interaction               ports.InteractionPort
	diagSink                  ports.DiagnosticSink
	onNotice                  func(domi18n.Message)
	isMCPRestricted           func() bool

	mu          sync.Mutex
	bus         *events.SystemBus
	inventory   *ucinv.Service
	credential  *uccred.Service
	byTraceID   map[trace.TraceID][]*rememberOpEntry
	byHop       map[rememberHopKey][]rememberOpBinding
	activeOps   []*rememberOpEntry
	resolvedCLI []resolvedCLIEntry
	planFlags   map[string]uint8
}

func NewRememberOrchestrator(cfg Config, strictAgent bool, isMCPRestricted func() bool) *RememberOrchestrator {
	mode := cfg.Storage.RememberPrompted
	if mode.IsZero() {
		mode = inventory.RememberNever
	}
	return &RememberOrchestrator{
		valid:                     true,
		strictAgent:               strictAgent,
		hasDNSOverride:            cfg.Network.HasDNSOverride,
		defaultMode:               mode,
		defaultVaultStore:         strings.TrimSpace(cfg.Vault.DefaultStore),
		requireExplicitVaultStore: cfg.Vault.RequireExplicitStore,
		knownStores:               slices.Clone(cfg.Vault.KnownStores),
		hasSingleVaultControl:     cfg.Vault.Control != nil,
		hasVaultControlRouter:     cfg.Vault.ControlRouter != nil,
		invStore:                  cfg.Storage.InventoryStore,
		clock:                     cfg.Runtime.Clock,
		entropy:                   cfg.Runtime.Entropy,
		interaction:               cfg.Runtime.Interaction,
		diagSink:                  cfg.Runtime.DiagnosticSink,
		onNotice:                  cfg.Storage.OnRememberNotice,
		isMCPRestricted:           isMCPRestricted,
		byTraceID:                 make(map[trace.TraceID][]*rememberOpEntry),
		byHop:                     make(map[rememberHopKey][]rememberOpBinding),
		planFlags:                 make(map[string]uint8),
	}
}

func (o *RememberOrchestrator) BindRuntime(bus *events.SystemBus, inv *ucinv.Service, cred *uccred.Service) {
	if o == nil || !o.valid {
		return
	}
	o.mu.Lock()
	o.bus, o.inventory, o.credential = bus, inv, cred
	o.mu.Unlock()
}

func (o *RememberOrchestrator) runtimeServices() (*events.SystemBus, *ucinv.Service, *uccred.Service) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.bus, o.inventory, o.credential
}

func (o *RememberOrchestrator) resolveEffectiveMode(
	override algebraic.Option[inventory.RememberPromptedMode],
	allowNonInteractive bool,
	batchMode bool,
) inventory.RememberPromptedMode {
	if o == nil || !o.valid || o.strictAgent || batchMode {
		return inventory.RememberNever
	}
	if o.isMCPRestricted != nil && o.isMCPRestricted() {
		return inventory.RememberNever
	}
	if o.interaction == nil || !o.interaction.CanInteract() {
		if m, ok := override.Get(); ok && allowNonInteractive && m == inventory.RememberAlways {
			return inventory.RememberAlways
		}
		return inventory.RememberNever
	}
	if m, ok := override.Get(); ok && m.IsValid() {
		return m
	}
	if o.defaultMode.IsValid() {
		return o.defaultMode
	}
	return inventory.RememberNever
}

func isTargetBatchMode(resolved ucinv.ResolvedTarget) bool {
	if !resolved.IsValid() || resolved.Policy().BatchMode() {
		return true
	}
	leaf, ok := resolved.Plan().Target()
	return ok && leaf.Transport().BatchMode()
}

func (o *RememberOrchestrator) BeginOp(ctx context.Context, spec RememberOpSpec) (context.Context, func(bool), error) {
	alias, err := engineutil.ValidateRememberOverrides(spec.ModeOverride, spec.AllowNonInteractive, spec.Alias)
	if err != nil {
		return nil, nil, err
	}
	batchMode := isTargetBatchMode(spec.Resolved)
	if o == nil || !o.valid || o.invStore == nil || !spec.Resolved.IsValid() {
		return ctx, func(bool) {}, nil
	}
	if o.resolveEffectiveMode(spec.ModeOverride, spec.AllowNonInteractive, batchMode) == inventory.RememberNever {
		return ctx, func(bool) {}, nil
	}
	opCtx, tid, err := o.ensureTraceContext(ctx, spec.Stream)
	if err != nil {
		return nil, nil, err
	}
	cliOpts := spec.CLIOptions
	if cliOpts.IsUnset() {
		cliOpts = o.lookupResolvedCLIOptions(spec.Resolved)
	}
	entry := &rememberOpEntry{
		resolved: spec.Resolved, cliOptions: cliOpts, modeOverride: spec.ModeOverride,
		allowNonInteractive: spec.AllowNonInteractive,
		alias:               alias, approver: spec.Approver, batchMode: batchMode,
	}
	hopKeys, hopNodeIDs := collectPlanHopKeys(spec.Resolved)
	o.registerEntry(tid, hopKeys, hopNodeIDs, entry)
	return opCtx, func(opSucceeded bool) {
		o.unregisterEntry(tid, hopKeys, entry)
		o.maybeFinishExplicitCacheHit(opCtx, entry, opSucceeded)
	}, nil
}

func (o *RememberOrchestrator) ensureTraceContext(ctx context.Context, stream *events.OperationStream) (context.Context, trace.TraceID, error) {
	if stream != nil && stream.TraceID().IsValid() {
		return ctx, stream.TraceID(), nil
	}
	if tid, ok := trace.TraceIDFromContext(ctx); ok {
		return ctx, tid, nil
	}
	tid, err := trace.NewTraceIDFrom(o.entropy)
	if err != nil {
		return nil, algebraic.Zero[trace.TraceID](), err
	}
	tracedCtx, err := trace.WithTrace(ctx, tid, algebraic.Zero[trace.OpID]())
	if err != nil {
		return nil, algebraic.Zero[trace.TraceID](), err
	}
	return tracedCtx, tid, nil
}

func collectPlanHopKeys(resolved ucinv.ResolvedTarget) ([]rememberHopKey, []string) {
	pl := resolved.Plan()
	n := pl.Len()
	keys, nodeIDs := make([]rememberHopKey, 0, n), make([]string, 0, n)
	for i := range n {
		if hop, ok := pl.HopAt(i); ok {
			keys = append(keys, rememberHopKey{
				endpoint: hop.Endpoint().String(),
				user:     hop.Username().String(),
				isAdHoc:  hop.Origin() == option.OriginAdHoc,
			})
			nodeIDs = append(nodeIDs, hop.NodeID())
		}
	}
	return keys, nodeIDs
}

func (o *RememberOrchestrator) registerEntry(tid trace.TraceID, hopKeys []rememberHopKey, hopNodeIDs []string, entry *rememberOpEntry) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.byTraceID[tid] = append(o.byTraceID[tid], entry)
	o.activeOps = append(o.activeOps, entry)
	for i, hk := range hopKeys {
		o.byHop[hk] = append(o.byHop[hk], rememberOpBinding{
			entry: entry, hopNodeID: hopNodeIDs[i], isLeaf: i == len(hopKeys)-1,
		})
	}
}

func (o *RememberOrchestrator) unregisterEntry(tid trace.TraceID, hopKeys []rememberHopKey, entry *rememberOpEntry) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if list := removeLastMatch(o.byTraceID[tid], func(e *rememberOpEntry) bool { return e == entry }); len(list) == 0 {
		delete(o.byTraceID, tid)
	} else {
		o.byTraceID[tid] = list
	}
	o.activeOps = removeLastMatch(o.activeOps, func(e *rememberOpEntry) bool { return e == entry })
	for _, hk := range hopKeys {
		if list := removeLastMatch(o.byHop[hk], func(b rememberOpBinding) bool { return b.entry == entry }); len(list) == 0 {
			delete(o.byHop, hk)
		} else {
			o.byHop[hk] = list
		}
	}
}

func removeLastMatch[T any](list []T, match func(T) bool) []T {
	for i := len(list) - 1; i >= 0; i-- {
		if match(list[i]) {
			return append(list[:i], list[i+1:]...)
		}
	}
	return list
}

func (o *RememberOrchestrator) lookupHopBinding(meta ports.VerifiedConnectionMeta) (rememberOpBinding, bool) {
	key := rememberHopKey{endpoint: meta.Endpoint.String(), user: meta.User.String(), isAdHoc: meta.IsAdHoc}
	o.mu.Lock()
	defer o.mu.Unlock()
	list := o.byHop[key]
	if len(list) == 0 {
		return rememberOpBinding{}, false
	}
	if !meta.IsAdHoc {
		return matchHopBindingExactNode(list, meta.NodeID)
	}
	if b, ok := matchHopBindingExactNode(list, meta.NodeID); ok {
		return b, true
	}
	return list[len(list)-1], true
}

func matchHopBindingExactNode(list []rememberOpBinding, nodeID string) (rememberOpBinding, bool) {
	if nodeID == "" {
		return rememberOpBinding{}, false
	}
	for i := len(list) - 1; i >= 0; i-- {
		if list[i].hopNodeID == nodeID || (list[i].isLeaf && list[i].entry.resolved.NodeID() == nodeID) {
			return list[i], true
		}
	}
	return rememberOpBinding{}, false
}

func (o *RememberOrchestrator) lookupOpByTraceOrNode(ctx context.Context, nodeID string) (*rememberOpEntry, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if tid, ok := trace.TraceIDFromContext(ctx); ok {
		if found := matchEntryByNodeID(o.byTraceID[tid], nodeID); found != nil {
			return found, true
		}
	}
	if found := matchEntryByNodeID(o.activeOps, nodeID); found != nil {
		return found, true
	}
	return nil, false
}

func matchEntryByNodeID(list []*rememberOpEntry, nodeID string) *rememberOpEntry {
	if len(list) == 0 || nodeID == "" {
		return nil
	}
	for i := len(list) - 1; i >= 0; i-- {
		if list[i].resolved.NodeID() == nodeID || list[i].getSavedNodeID() == nodeID {
			return list[i]
		}
	}
	return nil
}

//xops:syncclosure
//xops:borrowed
func (o *RememberOrchestrator) OnVerifiedConnection(
	ctx context.Context,
	meta ports.VerifiedConnectionMeta,
	//xops:borrowed
	secretBox *secret.SecretBox,
) error {
	if o == nil || !o.valid || o.invStore == nil {
		return nil
	}
	binding, ok := o.lookupHopBinding(meta)
	if !ok {
		return nil
	}
	if binding.isLeaf {
		binding.entry.markLeafVerified(meta.HostKeyVerified)
		if !meta.HostKeyVerified {
			o.markPlanFlag(binding.entry.resolved.Plan().PlanDigest(), planFlagUntrusted)
		}
	}
	if !meta.HostKeyVerified || meta.BatchMode {
		return nil
	}
	effMode := o.resolveEffectiveMode(binding.entry.modeOverride, binding.entry.allowNonInteractive, binding.entry.batchMode || meta.BatchMode)
	if effMode == inventory.RememberNever {
		return nil
	}
	if meta.IsAdHoc {
		o.handleVerifiedAdHoc(ctx, effMode, binding, meta, secretBox)
		return nil
	}
	if meta.HasSavedNode && secretBox != nil && secretBox.IsValid() {
		o.handleVerifiedManagedCredential(ctx, effMode, binding.entry, meta, secretBox)
	}
	return nil
}

//xops:syncclosure
//xops:borrowed
func (o *RememberOrchestrator) OnVerifiedPrivilegeSecret(
	ctx context.Context,
	nodeID string,
	method ports.PrivilegeMethod,
	targetUser algebraic.Option[option.Username],
	//xops:borrowed
	secretBox *secret.SecretBox,
) error {
	if o == nil || !o.valid || o.invStore == nil || secretBox == nil || !secretBox.IsValid() || !method.IsValid() {
		return nil
	}
	if isNonRootSuTarget(method, targetUser) {
		return nil
	}
	entry, ok := o.lookupOpByTraceOrNode(ctx, nodeID)
	if !ok {
		return nil
	}
	effMode, targetNodeID := o.resolveEffectiveMode(entry.modeOverride, entry.allowNonInteractive, entry.batchMode), resolvePrivilegeTargetNodeID(entry)
	if effMode == inventory.RememberNever || targetNodeID == "" || !o.isPrivilegeHostTrusted(entry) {
		return nil
	}
	if inScope, sErr := o.checkPrivilegeManagedScope(ctx, entry, targetNodeID); sErr != nil {
		o.emitWarnFailed(ctx, targetNodeID, sErr)
		return nil
	} else if !inScope {
		o.emitScopeMismatchNotice(ctx, targetNodeID, "auto_remember_privilege")
		return nil
	}
	targetLabel := resolvePrivilegeTargetLabel(entry, targetNodeID)
	if approved, cErr := o.confirmIfAsk(ctx, effMode, targetLabel, buildPrivPromptMessage(method, targetLabel)); cErr != nil {
		o.handleConfirmFailure(ctx, targetLabel, cErr)
		return nil
	} else if !approved {
		return nil
	}
	if err := o.saveNodePrivilegeSecret(ctx, entry, targetNodeID, method, secretBox); err != nil {
		o.emitWarnFailed(ctx, targetNodeID, err)
		return nil
	}
	o.emitSavedNotice(ctx, targetNodeID, method.String())
	return nil
}

func isNonRootSuTarget(method ports.PrivilegeMethod, targetUser algebraic.Option[option.Username]) bool {
	if method != ports.PrivilegeMethodSu {
		return false
	}
	u, ok := targetUser.Get()
	return ok && (!u.IsValid() || u.String() != "root")
}

func (o *RememberOrchestrator) isPrivilegeHostTrusted(entry *rememberOpEntry) bool {
	_, untrusted := entry.leafStatus()
	return !untrusted && o.isLeafHostKeyTrusted(entry.resolved)
}

func (o *RememberOrchestrator) isLeafHostKeyTrusted(resolved ucinv.ResolvedTarget) bool {
	if !resolved.IsValid() || resolved.Policy().StrictHostKeyChecking() == option.StrictHostKeyCheckingNo {
		return false
	}
	leaf, ok := resolved.Plan().Target()
	return ok && leaf.Transport().StrictHostKeyChecking() != option.StrictHostKeyCheckingNo && !o.hasPlanFlag(resolved.Plan().PlanDigest(), planFlagUntrusted)
}

func resolvePrivilegeTargetNodeID(entry *rememberOpEntry) string {
	if saved := entry.getSavedNodeID(); saved != "" {
		return saved
	}
	if entry.resolved.OriginKind().IsPersistedInventory() {
		return entry.resolved.NodeID()
	}
	return ""
}

func (o *RememberOrchestrator) confirmIfAsk(ctx context.Context, mode inventory.RememberPromptedMode, subject string, msg domi18n.Message) (bool, error) {
	if mode != inventory.RememberAsk {
		return true, nil
	}
	return o.confirmRemember(ctx, subject, msg)
}

func (o *RememberOrchestrator) checkPrivilegeManagedScope(ctx context.Context, entry *rememberOpEntry, targetNodeID string) (bool, error) {
	if entry.getSavedNodeID() != "" {
		return true, nil
	}
	leaf, ok := entry.resolved.Plan().Target()
	if !ok {
		return false, nil
	}
	return o.checkManagedNodeScope(ctx, targetNodeID, leaf.Endpoint(), leaf.Username())
}

func (o *RememberOrchestrator) checkManagedNodeScope(ctx context.Context, nodeID string, ep netaddr.Endpoint, user option.Username) (bool, error) {
	snap, err := o.invStore.Load(ctx)
	if err != nil {
		return false, err
	}
	_, _, inScope, err := engineutil.ManagedCredentialScopeMatches(snap.Graph(), nodeID, ep, user, o.hasDNSOverride)
	return inScope, err
}

func (o *RememberOrchestrator) emitScopeMismatchNotice(ctx context.Context, nodeID, action string) {
	msg := domi18n.NewMessage(domi18n.KeyCommonStateForbidden, domi18n.Str("action", action), domi18n.Str("state", "scope_overridden"))
	o.deliverNotice(ctx, events.SeverityWarn, "auto_remember_scope_mismatch", nodeID, msg)
}

func mergeDistinctStoreNames(a, b []string) []string {
	out := make([]string, 0, len(a)+len(b))
	seen := make(map[string]bool, len(a)+len(b))
	for _, group := range [2][]string{a, b} {
		for _, raw := range group {
			name := strings.TrimSpace(raw)
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

func ensureSingleControlUnlockedForStore(ctx context.Context, cred *uccred.Service, store string, approver ports.ApprovalPort) error {
	st, err := cred.Status(ctx, uccred.StatusRequest{Approver: approver})
	if err != nil {
		return err
	}
	if statusStores := mergeDistinctStoreNames(st.KnownStores(), nil); len(statusStores) > 0 && !slices.Contains(statusStores, store) {
		return nil
	}
	if st.State() == ports.VaultStateUnlocked {
		return nil
	}
	return cred.EnsureVaultUnlockedInteractiveWithApprover(ctx, "", approver)
}
