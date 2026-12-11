package assembly

import (
	"context"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	maxRememberCacheEntries       = 64
	planFlagSaved           uint8 = 1 << iota
	planFlagUntrusted
)

type rememberHopKey struct {
	endpoint string
	user     string
	isAdHoc  bool
}

type rememberOpBinding struct {
	entry     *rememberOpEntry
	hopNodeID string
	isLeaf    bool
}

type resolvedCLIEntry struct {
	planDigest plan.PlanDigest
	policy     option.EffectivePolicy
	cliOptions option.OptionLayer
}

type rememberOpEntry struct {
	mu                  sync.Mutex
	resolved            ucinv.ResolvedTarget
	cliOptions          option.OptionLayer
	modeOverride        algebraic.Option[inventory.RememberPromptedMode]
	allowNonInteractive bool
	alias               string
	approver            ports.ApprovalPort
	batchMode           bool
	savedNodeID         string
	leafVerifiedFired   bool
	hostKeyUntrusted    bool
}

func (e *rememberOpEntry) setSavedNodeID(id string) {
	if e == nil || id == "" {
		return
	}
	e.mu.Lock()
	e.savedNodeID = id
	e.mu.Unlock()
}

func (e *rememberOpEntry) getSavedNodeID() string {
	if e == nil {
		return ""
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.savedNodeID
}

func (e *rememberOpEntry) markLeafVerified(hostKeyVerified bool) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.leafVerifiedFired = true
	if !hostKeyVerified {
		e.hostKeyUntrusted = true
	}
	e.mu.Unlock()
}

func (e *rememberOpEntry) leafStatus() (verifiedFired, untrusted bool) {
	if e == nil {
		return false, true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.leafVerifiedFired, e.hostKeyUntrusted
}

func (o *RememberOrchestrator) RecordResolvedCLIOptions(resolved ucinv.ResolvedTarget, cliOpts option.OptionLayer) {
	if o == nil || !o.valid || !resolved.IsValid() {
		return
	}
	dig, pol := resolved.Plan().PlanDigest(), resolved.Policy()
	o.mu.Lock()
	defer o.mu.Unlock()
	for i := range o.resolvedCLI {
		if o.resolvedCLI[i].planDigest.Equal(dig) && o.resolvedCLI[i].policy.Equal(pol) {
			o.resolvedCLI[i].cliOptions = cliOpts
			return
		}
	}
	if len(o.resolvedCLI) >= maxRememberCacheEntries {
		o.resolvedCLI = o.resolvedCLI[1:]
	}
	o.resolvedCLI = append(o.resolvedCLI, resolvedCLIEntry{planDigest: dig, policy: pol, cliOptions: cliOpts})
}

func (o *RememberOrchestrator) lookupResolvedCLIOptions(resolved ucinv.ResolvedTarget) option.OptionLayer {
	dig, pol := resolved.Plan().PlanDigest(), resolved.Policy()
	o.mu.Lock()
	defer o.mu.Unlock()
	for i := len(o.resolvedCLI) - 1; i >= 0; i-- {
		if o.resolvedCLI[i].planDigest.Equal(dig) && o.resolvedCLI[i].policy.Equal(pol) {
			return o.resolvedCLI[i].cliOptions
		}
	}
	return option.UnsetOptionLayer()
}

func (o *RememberOrchestrator) markPlanFlag(dig plan.PlanDigest, flag uint8) {
	key := dig.Hex()
	if key == "" {
		return
	}
	o.mu.Lock()
	if len(o.planFlags) >= maxRememberCacheEntries {
		clear(o.planFlags)
	}
	o.planFlags[key] |= flag
	o.mu.Unlock()
}

func (o *RememberOrchestrator) hasPlanFlag(dig plan.PlanDigest, flag uint8) bool {
	key := dig.Hex()
	if key == "" {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.planFlags[key]&flag != 0
}

func (o *RememberOrchestrator) maybeFinishExplicitCacheHit(ctx context.Context, entry *rememberOpEntry, opSucceeded bool) {
	if !opSucceeded || entry == nil || ctx.Err() != nil || !o.canRememberExplicitCacheHit(entry) {
		return
	}
	leaf, ok := entry.resolved.Plan().Target()
	if !ok {
		return
	}
	meta := ports.VerifiedConnectionMeta{
		Endpoint:        leaf.Endpoint(),
		User:            leaf.Username(),
		NodeID:          leaf.NodeID(),
		IsAdHoc:         true,
		HostKeyVerified: true,
		AuthKind:        ports.VerifiedAuthNone,
	}
	binding := rememberOpBinding{entry: entry, hopNodeID: leaf.NodeID(), isLeaf: true}
	savedID, err := o.saveNewAdHocNodeWithoutSecret(ctx, binding, meta)
	if err != nil {
		o.emitWarnFailed(ctx, meta.User.String()+"@"+meta.Endpoint.String(), err)
		return
	}
	entry.setSavedNodeID(savedID)
	o.markPlanFlag(entry.resolved.Plan().PlanDigest(), planFlagSaved)
	o.emitSavedNotice(ctx, savedID, "node")
}

func (o *RememberOrchestrator) canRememberExplicitCacheHit(entry *rememberOpEntry) bool {
	if mode, ok := entry.modeOverride.Get(); !ok || mode != inventory.RememberAlways {
		return false
	}
	verifiedFired, untrusted := entry.leafStatus()
	if verifiedFired || untrusted || entry.resolved.OriginKind().IsPersistedInventory() {
		return false
	}
	if o.resolveEffectiveMode(entry.modeOverride, entry.allowNonInteractive, entry.batchMode) != inventory.RememberAlways {
		return false
	}
	if !o.isLeafHostKeyTrusted(entry.resolved) || o.hasPlanFlag(entry.resolved.Plan().PlanDigest(), planFlagSaved) {
		return false
	}
	leaf, ok := entry.resolved.Plan().Target()
	return ok && !leaf.Transport().BatchMode()
}

func findBindingHopAuth(binding rememberOpBinding, meta ports.VerifiedConnectionMeta) inventory.AuthMethod {
	pl := binding.entry.resolved.Plan()
	if binding.isLeaf {
		if leaf, ok := pl.Target(); ok {
			return leaf.Auth()
		}
		return nil
	}
	for i := range pl.Len() {
		if hop, ok := pl.HopAt(i); ok && hop.Endpoint().Equal(meta.Endpoint) && hop.Username().Equal(meta.User) {
			return hop.Auth()
		}
	}
	return nil
}
