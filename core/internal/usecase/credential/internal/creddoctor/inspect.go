package creddoctor

import (
	"context"
	"errors"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

type vaultDoctorState struct {
	knownStores       []string
	unlocked          bool
	liveAuthoritative bool
	statusFailed      bool
	lockedStores      map[string]bool
	storeStatuses     map[string]ports.VaultStatus
}

func InspectVaultAndSecrets(ctx context.Context, spec VaultSecretCheckSpec) VaultSecretCheckResult {
	var res VaultSecretCheckResult
	var vState vaultDoctorState
	if spec.VaultControlRouter != nil {
		vState = inspectRoutedVaultControls(ctx, spec.VaultControlRouter, spec.VaultControl, spec.Vault != nil, spec.ProbeSecrets, &res)
	} else {
		vState = checkVaultControlStatus(ctx, spec.VaultControl, spec.Vault != nil, spec.ProbeSecrets, &res)
	}
	authoritativeStores := credutil.MergeSortedUniqueStrings(spec.ExtraKnownStores, vState.knownStores)
	hasAuthSource := spec.HasExtraKnownStores || spec.ExtraKnownStores != nil || vState.liveAuthoritative
	if !hasAuthSource && !vState.statusFailed {
		authoritativeStores = credutil.MergeSortedUniqueStrings(spec.GraphKnownStores, nil)
	}
	enforceEmpty := hasAuthSource && !vState.statusFailed
	checkUnknownSecretStores(spec.AllRefs, authoritativeStores, enforceEmpty, &res)
	if !spec.ProbeSecrets {
		return res
	}
	if spec.Vault == nil {
		appendVaultFinding(&res, DoctorSeverityWarn, "vault_unavailable", "", domi18n.NewMessage(domi18n.KeyUCDoctorVaultUnavailable), nil)
		return res
	}
	if vState.unlocked {
		probeDistinctSecrets(ctx, spec.Vault, credutil.FilterUnlockedSecretRefs(credutil.CollectDistinctRefs(spec.AllRefs), vState.lockedStores), &res)
	}
	return res
}

func checkVaultControlStatus(ctx context.Context, ctrl ports.VaultControlPort, hasVault, probeSecrets bool, res *VaultSecretCheckResult) vaultDoctorState {
	if ctrl == nil {
		return vaultDoctorState{unlocked: hasVault}
	}
	st, err := ctrl.Status(ctx)
	if err != nil {
		appendVaultFinding(res, DoctorSeverityError, "vault_status_failed", "", domi18n.NewMessage(domi18n.KeyUCDoctorVaultStatusFailed), err)
		return vaultDoctorState{statusFailed: true}
	}
	switch st.State() {
	case ports.VaultStateUnlocked:
		res.VaultStatus = algebraic.Some(st)
		return vaultDoctorState{knownStores: st.KnownStores(), unlocked: true, liveAuthoritative: true}
	case ports.VaultStateLocked:
		res.VaultStatus = algebraic.Some(st)
		if probeSecrets {
			appendVaultFinding(res, DoctorSeverityWarn, "vault_locked", "", domi18n.NewMessage(domi18n.KeyUCDoctorVaultLockedSkip), nil)
		}
		return vaultDoctorState{knownStores: st.KnownStores(), liveAuthoritative: true}
	case ports.VaultStateUninitialized:
		res.VaultStatus = algebraic.Some(st)
		appendVaultFinding(res, DoctorSeverityWarn, "vault_uninitialized", "", domi18n.NewMessage(domi18n.KeyUCDoctorVaultUninit), nil)
		return vaultDoctorState{knownStores: st.KnownStores(), liveAuthoritative: true}
	default:
		appendVaultFinding(res, DoctorSeverityError, "vault_state_invalid", "", domi18n.NewMessage(domi18n.KeyUCDoctorVaultStateInvalid), nil)
		return vaultDoctorState{statusFailed: true}
	}
}

func inspectRoutedVaultControls(
	ctx context.Context,
	router ports.VaultControlRouter,
	defaultCtrl ports.VaultControlPort,
	hasVault, probeSecrets bool,
	res *VaultSecretCheckResult,
) vaultDoctorState {
	stores := credutil.MergeSortedUniqueStrings(router.ControlledStores(), nil)
	if len(stores) == 0 {
		state := checkVaultControlStatus(ctx, defaultCtrl, hasVault, probeSecrets, res)
		if defaultCtrl == nil {
			state.liveAuthoritative = true
		}
		return state
	}
	state := vaultDoctorState{
		unlocked:          hasVault,
		liveAuthoritative: true,
		lockedStores:      make(map[string]bool),
		storeStatuses:     make(map[string]ports.VaultStatus, len(stores)),
	}
	var known []string
	for _, storeName := range stores {
		known = append(known, storeName)
		ctrl, err := router.ControlFor(storeName)
		if err != nil || ctrl == nil {
			state.lockedStores[storeName] = true
			state.statusFailed = true
			appendVaultFinding(res, DoctorSeverityError, "vault_status_failed", storeName, domi18n.NewMessage(domi18n.KeyUCDoctorVaultStatusFailed), err)
			continue
		}
		st, stErr := ctrl.Status(ctx)
		if stErr != nil {
			state.lockedStores[storeName] = true
			state.statusFailed = true
			appendVaultFinding(res, DoctorSeverityError, "vault_status_failed", storeName, domi18n.NewMessage(domi18n.KeyUCDoctorVaultStatusFailed), stErr)
			continue
		}
		if recordStoreVaultState(storeName, st, probeSecrets, &state, res) {
			state.storeStatuses[storeName] = st
			known = append(known, st.KnownStores()...)
		}
	}
	if len(state.storeStatuses) > 0 {
		res.StoreStatuses = state.storeStatuses
	}
	populatePrimaryVaultStatus(ctx, defaultCtrl, stores, state.storeStatuses, &known, &state, res)
	state.knownStores = credutil.MergeSortedUniqueStrings(known, nil)
	return state
}

func recordStoreVaultState(storeName string, st ports.VaultStatus, probeSecrets bool, state *vaultDoctorState, res *VaultSecretCheckResult) bool {
	switch st.State() {
	case ports.VaultStateUnlocked:
		return true
	case ports.VaultStateLocked:
		state.lockedStores[storeName] = true
		if probeSecrets {
			appendVaultFinding(res, DoctorSeverityWarn, "vault_locked", storeName, domi18n.NewMessage(domi18n.KeyUCDoctorVaultLockedSkip), nil)
		}
		return true
	case ports.VaultStateUninitialized:
		state.lockedStores[storeName] = true
		appendVaultFinding(res, DoctorSeverityWarn, "vault_uninitialized", storeName, domi18n.NewMessage(domi18n.KeyUCDoctorVaultUninit), nil)
		return true
	default:
		state.lockedStores[storeName] = true
		state.statusFailed = true
		appendVaultFinding(res, DoctorSeverityError, "vault_state_invalid", storeName, domi18n.NewMessage(domi18n.KeyUCDoctorVaultStateInvalid), nil)
		return false
	}
}

func populatePrimaryVaultStatus(
	ctx context.Context,
	defaultCtrl ports.VaultControlPort,
	stores []string,
	storeStatuses map[string]ports.VaultStatus,
	known *[]string,
	state *vaultDoctorState,
	res *VaultSecretCheckResult,
) {
	if defaultCtrl != nil {
		st, err := defaultCtrl.Status(ctx)
		if err != nil {
			state.statusFailed = true
			appendVaultFinding(res, DoctorSeverityError, "vault_status_failed", "", domi18n.NewMessage(domi18n.KeyUCDoctorVaultStatusFailed), err)
			return
		}
		if !st.IsValid() {
			state.statusFailed = true
			appendVaultFinding(res, DoctorSeverityError, "vault_state_invalid", "", domi18n.NewMessage(domi18n.KeyUCDoctorVaultStateInvalid), nil)
			return
		}
		res.VaultStatus = algebraic.Some(st)
		*known = append(*known, st.KnownStores()...)
		return
	}
	if len(stores) == 1 {
		if st, ok := storeStatuses[stores[0]]; ok {
			res.VaultStatus = algebraic.Some(st)
		}
	}
}

func checkUnknownSecretStores(allRefs []inventory.SecretReference, knownStores []string, enforceEmpty bool, res *VaultSecretCheckResult) {
	if len(knownStores) == 0 && !enforceEmpty {
		return
	}
	for _, sr := range allRefs {
		if !slices.Contains(knownStores, sr.Ref.Store()) {
			appendVaultFinding(res, DoctorSeverityError, "unknown_secret_store", sr.Ref.String(),
				domi18n.NewMessage(domi18n.KeyUCDoctorUnknownStore,
					domi18n.BoundStr("owner", sr.OwnerID),
					domi18n.BoundStr("location", sr.Location.String()),
					domi18n.BoundStr("store", sr.Ref.Store()),
				), nil)
		}
	}
}

func probeDistinctSecrets(ctx context.Context, vault ports.SecretVault, distinct []secret.Ref, res *VaultSecretCheckResult) {
	for _, ref := range distinct {
		err := vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
			if !box.IsValid() {
				return ports.ErrCorruptData
			}
			return nil
		})
		switch {
		case err == nil:
		case errors.Is(err, ports.ErrSecretNotFound):
			appendVaultFinding(res, DoctorSeverityError, "secret_not_found", ref.String(), domi18n.NewMessage(domi18n.KeyUCDoctorSecretNotFound), nil)
		case errors.Is(err, ports.ErrVaultLocked):
			appendVaultFinding(res, DoctorSeverityWarn, "vault_locked", ref.String(), domi18n.NewMessage(domi18n.KeyUCDoctorVaultLockedProbe), nil)
		default:
			appendVaultFinding(res, DoctorSeverityError, "secret_probe_failed", ref.String(), domi18n.NewMessage(domi18n.KeyUCDoctorSecretProbeFailed), err)
		}
	}
}

func appendVaultFinding(res *VaultSecretCheckResult, sev DoctorSeverity, code, subject string, msg domi18n.Message, cause error) {
	res.Findings = append(res.Findings, NewLocalizedDoctorFinding(sev, code, subject, msg, cause))
}

func RunDoctor(ctx context.Context, deps RunDoctorDeps) DoctorReport {
	rep := DoctorReport{
		Healthy:            true,
		ActivePendingCount: len(deps.Pending),
	}
	allRefs, graphStores := doctorLoadGraphRefs(ctx, deps.Store, deps.Pending, &rep)
	rep.ReferencedCount = len(allRefs)
	rep.DistinctRefCount = len(credutil.CollectDistinctRefs(allRefs))
	checkRes := InspectVaultAndSecrets(ctx, VaultSecretCheckSpec{
		Vault:               deps.Vault,
		VaultControl:        deps.VaultControl,
		VaultControlRouter:  deps.VaultControlRouter,
		AllRefs:             allRefs,
		GraphKnownStores:    graphStores,
		ExtraKnownStores:    deps.KnownStores,
		HasExtraKnownStores: deps.HasKnownStores,
		ProbeSecrets:        !deps.SkipSecretProbe,
	})
	rep.VaultStatus = checkRes.VaultStatus
	rep.StoreStatuses = checkRes.StoreStatuses
	for _, f := range checkRes.Findings {
		rep.Findings = append(rep.Findings, f)
		if f.Severity == DoctorSeverityError {
			rep.Healthy = false
		}
	}
	return rep
}

func doctorLoadGraphRefs(
	ctx context.Context,
	store ports.InventoryStore,
	pending []inventory.PendingSecretRef,
	rep *DoctorReport,
) ([]inventory.SecretReference, []string) {
	if store == nil {
		return credutil.PendingToSecretRefs(pending), nil
	}
	snap, err := store.Load(ctx)
	if err != nil {
		addDoctorFinding(rep, DoctorSeverityError, "store_load_failed", "", domi18n.NewMessage(domi18n.KeyUCDoctorStoreLoadGraph), err)
		return credutil.PendingToSecretRefs(pending), nil
	}
	return snap.Graph().AllSecretReferences(pending...), snap.Graph().KnownStores()
}

func addDoctorFinding(rep *DoctorReport, sev DoctorSeverity, code, subject string, msg domi18n.Message, cause error) {
	rep.Findings = append(rep.Findings, NewLocalizedDoctorFinding(sev, code, subject, msg, cause))
	if sev == DoctorSeverityError {
		rep.Healthy = false
	}
}
