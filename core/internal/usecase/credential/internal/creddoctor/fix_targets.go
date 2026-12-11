package creddoctor

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

type DoctorFixRequest struct {
	DryRun                  bool
	Classes                 []DoctorFixClass
	Store                   string
	KeyFingerprintBackfills []KeyFingerprintBackfillTarget
	ExpectedRevision        algebraic.Option[ports.Revision]
	ScopeSummary            string
	Risk                    algebraic.Option[security.RiskLevel]
	Approver                ports.ApprovalPort
	OperationStream         *events.OperationStream
}

func ValidateDoctorFixPaths(
	homeDir algebraic.Option[pathalg.LocalDir],
	configFile algebraic.Option[pathalg.LocalRootedDest],
	runDir algebraic.Option[pathalg.LocalDir],
	vaultDirs []VaultDirSpec,
	baseErr error,
) ([]VaultDirSpec, error) {
	if d, ok := homeDir.Get(); ok && !d.IsValid() {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "HomeDir"))
	}
	if f, ok := configFile.Get(); ok && !f.IsValid() {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ConfigFile"))
	}
	if d, ok := runDir.Get(); ok && !d.IsValid() {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RunDir"))
	}
	return ValidateVaultDirSpecs(vaultDirs, baseErr)
}

type KeyFingerprintBackfillDeps struct {
	Store               ports.InventoryStore
	KeySigner           ports.KeySignerPort
	ResolveKnownStores  func(ctx context.Context, baseKnown []string) ([]string, bool, error)
	UncertainDurability error
	OutcomeUnknownErr   error
	ExpectedRevision    algebraic.Option[ports.Revision]
	DryRun              bool
	ExplicitTargets     map[inventory.IdentityID]secret.Ref
}

func ExecuteKeyFingerprintBackfill(
	ctx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps KeyFingerprintBackfillDeps,
	rep *DoctorFixReport,
) (algebraic.Option[execution.ExecutionOutcome], error) {
	if deps.Store == nil || deps.KeySigner == nil {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassKeyFingerprint, DoctorFixStatusSkipped, "key_fingerprint",
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixSkipped, domi18n.Str("kind", "key_fingerprint"), domi18n.BoundStr("subject", "store/key_signer")), nil))
		return algebraic.None[execution.ExecutionOutcome](), nil
	}
	snap, err := deps.Store.Load(ctx)
	if err != nil {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassKeyFingerprint, DoctorFixStatusFailed, "inventory_store",
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixFailed, domi18n.Str("kind", "key_fingerprint"), domi18n.BoundStr("subject", "inventory_store")), err))
		return algebraic.None[execution.ExecutionOutcome](), nil
	}
	if expRev, ok := deps.ExpectedRevision.Get(); ok && !snap.Revision().Equal(expRev) {
		return algebraic.None[execution.ExecutionOutcome](), ports.ErrRevisionConflict
	}
	nextIdents, updatedIDs := PlanKeyFingerprintBackfills(ctx, snap.Graph(), deps.KeySigner, deps.ExplicitTargets, rep)
	if len(updatedIDs) == 0 {
		rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassKeyFingerprint, DoctorFixStatusNoOp, "",
			domi18n.NewMessage(domi18n.KeyUCCredDoctorFixFingerprint, domi18n.BoundStr("identity", "none")), nil))
		return algebraic.None[execution.ExecutionOutcome](), nil
	}
	if deps.DryRun {
		for _, id := range updatedIDs {
			rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassKeyFingerprint, DoctorFixStatusPlanned, id.String(),
				domi18n.NewMessage(domi18n.KeyUCCredDoctorFixFingerprint, domi18n.BoundStr("identity", id.String())), nil))
		}
		rep.UpdatedIdentities = updatedIDs
		return algebraic.None[execution.ExecutionOutcome](), nil
	}
	return commitDoctorFingerprintGraph(ctx, auth, deps, snap, nextIdents, updatedIDs, rep)
}

func commitDoctorFingerprintGraph(
	ctx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps KeyFingerprintBackfillDeps,
	snap ports.InventorySnapshot,
	nextIdents []inventory.Identity,
	updatedIDs []inventory.IdentityID,
	rep *DoctorFixReport,
) (algebraic.Option[execution.ExecutionOutcome], error) {
	knownStores, _, err := deps.ResolveKnownStores(ctx, snap.Graph().KnownStores())
	if err != nil {
		return algebraic.None[execution.ExecutionOutcome](), err
	}
	nextGraph, err := credutil.RebuildGraphWithIdentities(snap.Graph(), nextIdents, knownStores)
	if err != nil {
		return algebraic.None[execution.ExecutionOutcome](), err
	}
	if err := credutil.CheckGraphMutationBaseline(snap.Graph(), nextGraph, nil, auth.Baseline()); err != nil {
		return algebraic.None[execution.ExecutionOutcome](), err
	}
	status, newRev, _, _, commitErr := credutil.CommitGraphCAS(ctx, deps.Store, snap.Revision(), nextGraph)
	switch status {
	case fsm.DurabilityCommitted:
		rep.UpdatedIdentities = updatedIDs
		rep.NewRevision = algebraic.Some(newRev)
		for _, id := range updatedIDs {
			rep.RecordAction(NewLocalizedDoctorFixAction(DoctorFixClassKeyFingerprint, DoctorFixStatusApplied, id.String(),
				domi18n.NewMessage(domi18n.KeyUCCredDoctorFixFingerprint, domi18n.BoundStr("identity", id.String())), nil))
		}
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

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func CollectPruneTargets(
	rawStore string,
	defaultStore string,
	defaultCtrl ports.VaultControlPort,
	router ports.VaultControlRouter,
	resolveNamed func(string) (ports.VaultControlPort, string, error),
) []PruneTarget {
	if store := strings.TrimSpace(rawStore); store != "" {
		return collectNamedPruneTarget(store, resolveNamed)
	}
	targets, seen := collectRoutedPruneTargets(router)
	return appendDefaultPruneTarget(targets, seen, defaultStore, defaultCtrl)
}

func collectNamedPruneTarget(store string, resolveNamed func(string) (ports.VaultControlPort, string, error)) []PruneTarget {
	ctrl, resolved, err := resolveNamed(store)
	if err != nil || ctrl == nil {
		return nil
	}
	if maint, ok := ctrl.(ports.VaultMaintenancePort); ok {
		return []PruneTarget{{StoreName: resolved, Maint: maint}}
	}
	return nil
}

func collectRoutedPruneTargets(router ports.VaultControlRouter) ([]PruneTarget, map[string]bool) {
	seen := make(map[string]bool)
	if router == nil {
		return nil, seen
	}
	var targets []PruneTarget
	for _, name := range credutil.MergeSortedUniqueStrings(router.ControlledStores(), nil) {
		ctrl, err := router.ControlFor(name)
		if err != nil || ctrl == nil {
			continue
		}
		if maint, ok := ctrl.(ports.VaultMaintenancePort); ok {
			targets = append(targets, PruneTarget{StoreName: name, Maint: maint})
			seen[name] = true
		}
	}
	return targets, seen
}

func appendDefaultPruneTarget(targets []PruneTarget, seen map[string]bool, defaultStore string, defaultCtrl ports.VaultControlPort) []PruneTarget {
	if defaultCtrl == nil {
		return targets
	}
	label := defaultStore
	if label == "" {
		label = "default"
	}
	if seen[label] {
		return targets
	}
	if maint, ok := defaultCtrl.(ports.VaultMaintenancePort); ok {
		return append(targets, PruneTarget{StoreName: label, Maint: maint})
	}
	return targets
}

func BuildDoctorFixGateParams(
	dryRun bool,
	store string,
	classes []DoctorFixClass,
	explicitBackfills map[inventory.IdentityID]secret.Ref,
) map[string]string {
	params := map[string]string{"dry_run": strconv.FormatBool(dryRun)}
	if s := strings.TrimSpace(store); s != "" {
		params["store"] = s
	}
	if len(classes) > 0 {
		names := make([]string, 0, len(classes))
		for _, c := range classes {
			names = append(names, c.String())
		}
		slices.Sort(names)
		params["classes"] = strings.Join(names, ",")
	}
	if len(explicitBackfills) > 0 {
		pairs := make([]string, 0, len(explicitBackfills))
		for id, ref := range explicitBackfills {
			pairs = append(pairs, id.String()+"="+ref.String())
		}
		slices.Sort(pairs)
		params["key_fingerprint_backfills"] = strings.Join(pairs, ",")
	}
	return params
}
