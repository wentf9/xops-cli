package creddoctor

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

type OrphanPruneDeps struct {
	Store               ports.InventoryStore
	AdHocRules          inventory.AdHocRuleSet
	ResolveKnownStores  func(ctx context.Context, baseKnown []string) ([]string, bool, error)
	UncertainDurability error
	OutcomeUnknownErr   error
	ExpectedRevision    algebraic.Option[ports.Revision]
	DryRun              bool
}

type OrphanPrunePlan struct {
	KeptHosts        []inventory.Host
	KeptIdentities   []inventory.Identity
	KeptProfiles     []inventory.Profile
	PrunedHosts      []inventory.HostID
	PrunedIdentities []inventory.IdentityID
	PrunedProfiles   []inventory.ProfileID
}

func (p OrphanPrunePlan) HasPruned() bool {
	return len(p.PrunedHosts) > 0 || len(p.PrunedIdentities) > 0 || len(p.PrunedProfiles) > 0
}

func PlanOrphanPrune(g inventory.Graph, adHocRules inventory.AdHocRuleSet) OrphanPrunePlan {
	rules := adHocRules
	if !rules.IsValid() {
		rules = inventory.EmptyAdHocRuleSet()
	}
	var plan OrphanPrunePlan
	for _, p := range g.Profiles() {
		if len(g.FindProfileReferences(p.ID(), rules)) == 0 {
			plan.PrunedProfiles = append(plan.PrunedProfiles, p.ID())
			continue
		}
		plan.KeptProfiles = append(plan.KeptProfiles, p)
	}
	for _, h := range g.Hosts() {
		if len(g.FindHostReferences(h.ID())) == 0 {
			plan.PrunedHosts = append(plan.PrunedHosts, h.ID())
			continue
		}
		plan.KeptHosts = append(plan.KeptHosts, h)
	}
	usedIdents := collectUsedIdentityIDs(g, plan.KeptProfiles)
	for _, ident := range g.Identities() {
		if !usedIdents[ident.ID()] {
			plan.PrunedIdentities = append(plan.PrunedIdentities, ident.ID())
			continue
		}
		plan.KeptIdentities = append(plan.KeptIdentities, ident)
	}
	return plan
}

func collectUsedIdentityIDs(g inventory.Graph, keptProfiles []inventory.Profile) map[inventory.IdentityID]bool {
	used := make(map[inventory.IdentityID]bool)
	if defID, ok := g.DefaultIdentity().Get(); ok {
		used[defID] = true
	}
	for _, p := range keptProfiles {
		if iid, ok := p.IdentityRef().Get(); ok {
			used[iid] = true
		}
	}
	for _, n := range g.Nodes() {
		if iid, ok := n.IdentityRef().Get(); ok {
			used[iid] = true
		}
	}
	return used
}

func ExecuteOrphanPrune(
	ctx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps OrphanPruneDeps,
	rep *DoctorFixReport,
) (algebraic.Option[execution.ExecutionOutcome], error) {
	if deps.Store == nil {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassOrphanPrune, DoctorFixStatusSkipped, "inventory_store",
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixSkipped, domi18n.Str("kind", "orphan_prune"), domi18n.BoundStr("subject", "inventory_store")), nil))
		return algebraic.None[execution.ExecutionOutcome](), nil
	}
	snap, err := deps.Store.Load(ctx)
	if err != nil {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassOrphanPrune, DoctorFixStatusFailed, "inventory_store",
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixFailed, domi18n.Str("kind", "orphan_prune"), domi18n.BoundStr("subject", "inventory_store")), err))
		return algebraic.None[execution.ExecutionOutcome](), nil
	}
	if expRev, ok := deps.ExpectedRevision.Get(); ok && !snap.Revision().Equal(expRev) {
		return algebraic.None[execution.ExecutionOutcome](), ports.ErrRevisionConflict
	}
	plan := PlanOrphanPrune(snap.Graph(), deps.AdHocRules)
	if !plan.HasPruned() {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassOrphanPrune, DoctorFixStatusNoOp, "orphan_prune",
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixSkipped, domi18n.Str("kind", "orphan_prune"), domi18n.BoundStr("subject", "none")), nil))
		return algebraic.None[execution.ExecutionOutcome](), nil
	}
	if deps.DryRun {
		recordOrphanPruneActions(rep, DoctorFixStatusPlanned, plan)
		return algebraic.None[execution.ExecutionOutcome](), nil
	}
	return commitDoctorOrphanPruneGraph(ctx, auth, deps, snap, plan, rep)
}

func commitDoctorOrphanPruneGraph(
	ctx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps OrphanPruneDeps,
	snap ports.InventorySnapshot,
	plan OrphanPrunePlan,
	rep *DoctorFixReport,
) (algebraic.Option[execution.ExecutionOutcome], error) {
	knownStores, _, err := deps.ResolveKnownStores(ctx, snap.Graph().KnownStores())
	if err != nil {
		return algebraic.None[execution.ExecutionOutcome](), err
	}
	nextGraph, err := credutil.RebuildGraphEntities(snap.Graph(), plan.KeptHosts, plan.KeptIdentities, plan.KeptProfiles, knownStores)
	if err != nil {
		return algebraic.None[execution.ExecutionOutcome](), err
	}
	if err := credutil.CheckGraphMutationBaseline(snap.Graph(), nextGraph, nil, auth.Baseline()); err != nil {
		return algebraic.None[execution.ExecutionOutcome](), err
	}
	status, newRev, _, _, commitErr := credutil.CommitGraphCAS(ctx, deps.Store, snap.Revision(), nextGraph)
	switch status {
	case fsm.DurabilityCommitted:
		rep.NewRevision = algebraic.Some(newRev)
		recordOrphanPruneActions(rep, DoctorFixStatusApplied, plan)
		return algebraic.None[execution.ExecutionOutcome](), nil
	case fsm.DurabilityNotApplied:
		if errors.Is(commitErr, ports.ErrRevisionConflict) {
			return algebraic.None[execution.ExecutionOutcome](), commitErr
		}
		return algebraic.None[execution.ExecutionOutcome](), domi18n.WrapSentinel(credutil.ErrInvalidRequest, commitErr)
	case fsm.DurabilityAppliedNotDurable:
		unk := credutil.ReportOutcomeUnknown(auth, "doctor_fix_uncertain_durability", errText(commitErr))
		return unk, domi18n.WrapSentinel(deps.UncertainDurability, commitErr)
	default:
		unk := credutil.ReportOutcomeUnknown(auth, "doctor_fix_commit_unknown", errText(commitErr))
		return unk, domi18n.WrapSentinel(deps.OutcomeUnknownErr, commitErr)
	}
}

func recordOrphanPruneActions(rep *DoctorFixReport, status DoctorFixStatus, plan OrphanPrunePlan) {
	rep.PrunedHosts = plan.PrunedHosts
	rep.PrunedIdentities = plan.PrunedIdentities
	rep.PrunedProfiles = plan.PrunedProfiles
	for _, id := range plan.PrunedHosts {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassOrphanPrune, status, "host:"+id.String(),
			domi18n.NewMessage(domi18n.KeyUCDoctorUnusedHost), nil))
	}
	for _, id := range plan.PrunedIdentities {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassOrphanPrune, status, "identity:"+id.String(),
			domi18n.NewMessage(domi18n.KeyUCDoctorUnusedIdentity), nil))
	}
	for _, id := range plan.PrunedProfiles {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassOrphanPrune, status, "profile:"+id.String(),
			domi18n.NewMessage(domi18n.KeyUCDoctorUnusedProfile), nil))
	}
}
