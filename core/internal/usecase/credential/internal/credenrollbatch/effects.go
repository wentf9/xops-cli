package credenrollbatch

import (
	"cmp"
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

type enrollStageState struct {
	refMap      map[secret.Ref]secret.Ref
	written     []secret.Ref
	replacedOld []secret.Ref
	enrolled    int
	reused      int
}

func loadEnrollmentPayload(
	ctx context.Context,
	imp ports.FormatImporter,
	req EnrollBatchRequest,
	tabOpts ports.TabularImportOptions,
) (ports.PasswordEnrollmentPayload, algebraic.Option[inventory.SyncScope], error) {
	ei, ok := imp.(ports.PasswordEnrollFormatImporter)
	if !ok {
		return ports.PasswordEnrollmentPayload{}, algebraic.None[inventory.SyncScope](),
			domi18n.EF(ports.ErrUnsupported, domi18n.KeyUCCredEnrollBatchImporterNA, domi18n.BoundStr("format", req.Format))
	}
	fp, hasFile := req.FilePath.Get()
	if !hasFile {
		streamSource := ""
		if sc, hasSC := req.SyncScope.Get(); hasSC {
			streamSource = sc.SourceKey()
		}
		payload, err := ei.ImportWithPasswordEnroll(ctx, streamSource, req.Reader, tabOpts)
		return payload, req.SyncScope, err
	}
	syncScope := req.SyncScope
	syncKey := ""
	if sc, hasSC := syncScope.Get(); hasSC {
		syncKey = sc.SourceKey()
	} else if req.SyncMode != inventory.ImportSyncAddOnly {
		sc, err := inventory.NewSyncScope(req.Format, fp.String())
		if err != nil {
			return ports.PasswordEnrollmentPayload{}, algebraic.None[inventory.SyncScope](), domi18n.WrapSentinel(credutil.ErrInvalidRequest, err)
		}
		syncScope = algebraic.Some(sc)
		syncKey = sc.SourceKey()
	}
	fileOpts, err := ports.NewFileImportOptions(ports.FileImportOptionsSpec{
		SyncSourceKey: syncKey,
		SymlinkPolicy: req.SymlinkPolicy,
	})
	if err != nil {
		return ports.PasswordEnrollmentPayload{}, algebraic.None[inventory.SyncScope](), domi18n.WrapSentinel(credutil.ErrInvalidRequest, err)
	}
	payload, err := ei.ImportFileWithPasswordEnroll(ctx, fp, fileOpts, tabOpts)
	return payload, syncScope, err
}

func buildGraphWithStores(
	base inventory.Graph,
	hosts []inventory.Host,
	idents []inventory.Identity,
	nodes []inventory.Node,
	knownStores []string,
	maxJumpDepth int,
) (inventory.Graph, error) {
	depth := cmp.Or(maxJumpDepth, inventory.DefaultMaxJumpDepth)
	return inventory.NewGraph(inventory.GraphSpec{
		Hosts:           hosts,
		Identities:      idents,
		Profiles:        base.Profiles(),
		DefaultIdentity: base.DefaultIdentity(),
		Nodes:           nodes,
		KnownStores:     knownStores,
		MaxJumpDepth:    depth,
	})
}

func rewriteBundlePasswordRefs(bundle inventory.ImportBundle, refMap map[secret.Ref]secret.Ref) (inventory.ImportBundle, error) {
	if len(refMap) == 0 {
		return bundle, nil
	}
	idents := bundle.Identities()
	nextIdents := make([]inventory.Identity, len(idents))
	for i, id := range idents {
		pw, ok := id.Auth().(*inventory.AuthPassword)
		if !ok {
			nextIdents[i] = id
			continue
		}
		oldRef, hasRef := pw.PasswordRef().Get()
		if !hasRef {
			nextIdents[i] = id
			continue
		}
		nextRef, hit := refMap[oldRef]
		if !hit {
			nextIdents[i] = id
			continue
		}
		nextAuth, err := inventory.NewAuthPassword(nextRef)
		if err != nil {
			return algebraic.Zero[inventory.ImportBundle](), err
		}
		updated, err := inventory.NewIdentity(inventory.IdentitySpec{
			ID: id.ID(), User: id.User(), Auth: nextAuth, Description: id.Description(),
			Tags: id.Tags(), SyncSource: id.SyncSource(),
		})
		if err != nil {
			return algebraic.Zero[inventory.ImportBundle](), err
		}
		nextIdents[i] = updated
	}
	return inventory.NewImportBundle(inventory.ImportBundleSpec{
		SourceFormat:               bundle.SourceFormat(),
		Hosts:                      bundle.Hosts(),
		Identities:                 nextIdents,
		Nodes:                      bundle.Nodes(),
		Warnings:                   bundle.Warnings(),
		PreferProfileIdentityNodes: bundle.PreferProfileIdentityNodes(),
	})
}

func hasUnresolvedPlaceholder(bundle inventory.ImportBundle, placeholders map[secret.Ref]bool) bool {
	if len(placeholders) == 0 {
		return false
	}
	for _, id := range bundle.Identities() {
		if pw, ok := id.Auth().(*inventory.AuthPassword); ok {
			if ref, has := pw.PasswordRef().Get(); has && placeholders[ref] {
				return true
			}
		}
	}
	return false
}

func filterActiveSecrets(
	all []ports.PasswordEnrollSecret,
	previewRefMap map[secret.Ref]secret.Ref,
	planIdents []inventory.Identity,
) []ports.PasswordEnrollSecret {
	if len(all) == 0 {
		return nil
	}
	presentPreviewRefs := make(map[secret.Ref]bool, len(planIdents))
	for _, id := range planIdents {
		if pw, ok := id.Auth().(*inventory.AuthPassword); ok {
			if ref, has := pw.PasswordRef().Get(); has {
				presentPreviewRefs[ref] = true
			}
		}
	}
	var out []ports.PasswordEnrollSecret
	for _, s := range all {
		if pRef, ok := previewRefMap[s.PlaceholderRef]; ok && presentPreviewRefs[pRef] {
			out = append(out, s)
		}
	}
	return out
}

func checkGraphMutationGuard(
	existing, next inventory.Graph,
	affected []inventory.NodeID,
	activeEnroll map[inventory.NodeID]bool,
	baseline gate.AuthorizedBaseline,
) error {
	for _, nid := range affected {
		if activeEnroll[nid] {
			return domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyCommonStateForbidden,
				domi18n.Str("action", "import_enroll_passwords"), domi18n.Str("state", "active_enroll"))
		}
	}
	return credutil.CheckGraphMutationBaseline(existing, next, nil, baseline)
}

type syncIdentOriginKey struct {
	format     string
	sourceKey  string
	externalID string
}

type existingIdentIndex struct {
	byID      map[inventory.IdentityID]inventory.Identity
	byOrigin  map[syncIdentOriginKey]inventory.Identity
	ambiguous map[syncIdentOriginKey]bool
	incoming  map[inventory.IdentityID]inventory.Identity
}

func enrollAllSecrets(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps EnrollBatchDeps,
	req EnrollBatchRequest,
	targetStore string,
	pf *preflightState,
	spec *EnrollBatchResultSpec,
) (enrollStageState, algebraic.Option[execution.ExecutionOutcome], error) {
	st := enrollStageState{refMap: make(map[secret.Ref]secret.Ref, len(pf.activeSecrets))}
	if len(pf.activeSecrets) == 0 {
		return st, algebraic.None[execution.ExecutionOutcome](), nil
	}
	if err := deps.EnsureStoreUnlocked(authCtx, targetStore, req.Approver); err != nil {
		return st, algebraic.None[execution.ExecutionOutcome](), err
	}
	pending, err := deps.CollectPendingRefs(req.ExtraPending)
	if err != nil {
		return st, algebraic.None[execution.ExecutionOutcome](), err
	}
	occupied := make(map[secret.Ref]bool, len(pending)+len(pf.activeSecrets))
	for _, sr := range pf.snap.Graph().AllSecretReferences(pending...) {
		occupied[sr.Ref] = true
	}
	idx := buildExistingIdentIndex(pf.snap.Graph().Identities(), pf.payload.Bundle.Identities())
	for i := range pf.activeSecrets {
		if ctxErr := authCtx.Err(); ctxErr != nil {
			termOut, cErr := compensateRefs(authCtx, auth, deps, spec, st.written, "", ctxErr)
			return st, termOut, cErr
		}
		entry := &pf.activeSecrets[i]
		termOut, eErr := enrollOneSecret(authCtx, auth, deps, req, targetStore, pf.syncScope, idx, occupied, entry, &st, spec)
		if eErr != nil {
			return st, termOut, eErr
		}
	}
	return st, algebraic.None[execution.ExecutionOutcome](), nil
}

func buildExistingIdentIndex(existing, incoming []inventory.Identity) existingIdentIndex {
	idx := existingIdentIndex{
		byID:      make(map[inventory.IdentityID]inventory.Identity, len(existing)),
		byOrigin:  make(map[syncIdentOriginKey]inventory.Identity, len(existing)),
		ambiguous: make(map[syncIdentOriginKey]bool),
		incoming:  make(map[inventory.IdentityID]inventory.Identity, len(incoming)),
	}
	for _, id := range existing {
		idx.byID[id.ID()] = id
		if ss, ok := id.SyncSource().Get(); ok && ss.IsValid() {
			k := syncIdentOriginKey{format: ss.Format(), sourceKey: ss.SourceKey(), externalID: ss.ExternalID()}
			if _, dup := idx.byOrigin[k]; dup {
				idx.ambiguous[k] = true
			} else {
				idx.byOrigin[k] = id
			}
		}
	}
	for _, id := range incoming {
		idx.incoming[id.ID()] = id
	}
	return idx
}

func enrollOneSecret(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps EnrollBatchDeps,
	req EnrollBatchRequest,
	targetStore string,
	syncScope algebraic.Option[inventory.SyncScope],
	idx existingIdentIndex,
	occupied map[secret.Ref]bool,
	entry *ports.PasswordEnrollSecret,
	st *enrollStageState,
	spec *EnrollBatchResultSpec,
) (algebraic.Option[execution.ExecutionOutcome], error) {
	oldRef, hasOld := findSyncPasswordRef(req.SyncMode, syncScope, idx, entry.IdentityID)
	crossStore := hasOld && oldRef.Store() != targetStore
	if crossStore {
		if err := deps.EnsureStoreUnlocked(authCtx, oldRef.Store(), req.Approver); err != nil {
			return compensateRefs(authCtx, auth, deps, spec, st.written, "", err)
		}
	}
	var (
		putAttempted bool
		putSucceeded bool
		reusedOld    bool
		dstRef       secret.Ref
	)
	opErr := secret.WithBytes(entry.Raw, func(box *secret.SecretBox) error {
		if !box.IsValid() {
			return deps.ErrInvalidSecretBox
		}
		if hasOld && !crossStore {
			matched, foundOld, cmpErr := compareExistingPassword(authCtx, deps.Vault, oldRef, box)
			if cmpErr != nil {
				return cmpErr
			}
			if matched {
				reusedOld = true
				return nil
			}
			if foundOld {
				st.replacedOld = append(st.replacedOld, oldRef)
			}
		} else if crossStore {
			st.replacedOld = append(st.replacedOld, oldRef)
		}
		var aErr error
		dstRef, aErr = allocateUniqueRef(deps, targetStore, occupied)
		if aErr != nil {
			return aErr
		}
		occupied[dstRef] = true
		putAttempted = true
		if putErr := deps.Vault.PutAndVerify(authCtx, dstRef, box); putErr != nil {
			return putErr
		}
		putSucceeded = true
		return verifyTargetReadback(authCtx, deps.Vault, dstRef, box)
	})
	if opErr != nil {
		return handleEnrollWriteFailure(authCtx, auth, deps, spec, st.written, dstRef, putAttempted, putSucceeded, opErr)
	}
	if reusedOld {
		st.refMap[entry.PlaceholderRef] = oldRef
		st.reused++
		return algebraic.None[execution.ExecutionOutcome](), nil
	}
	st.written = append(st.written, dstRef)
	st.refMap[entry.PlaceholderRef] = dstRef
	st.enrolled++
	return algebraic.None[execution.ExecutionOutcome](), nil
}

func findSyncPasswordRef(
	syncMode inventory.ImportSyncMode,
	syncScope algebraic.Option[inventory.SyncScope],
	idx existingIdentIndex,
	identID inventory.IdentityID,
) (secret.Ref, bool) {
	if syncMode == inventory.ImportSyncAddOnly {
		return algebraic.Zero[secret.Ref](), false
	}
	sc, hasScope := syncScope.Get()
	if !hasScope {
		return algebraic.Zero[secret.Ref](), false
	}
	prev, ok := matchExistingSyncedIdentity(sc, idx, identID)
	if !ok {
		return algebraic.Zero[secret.Ref](), false
	}
	pw, ok := prev.Auth().(*inventory.AuthPassword)
	if !ok {
		return algebraic.Zero[secret.Ref](), false
	}
	ref, ok := pw.PasswordRef().Get()
	return ref, ok && ref.IsValid()
}

func matchExistingSyncedIdentity(sc inventory.SyncScope, idx existingIdentIndex, identID inventory.IdentityID) (inventory.Identity, bool) {
	if inc, hasInc := idx.incoming[identID]; hasInc {
		if ss, hasSS := inc.SyncSource().Get(); hasSS && sc.Matches(ss) {
			k := syncIdentOriginKey{format: ss.Format(), sourceKey: ss.SourceKey(), externalID: ss.ExternalID()}
			if idx.ambiguous[k] {
				return algebraic.Zero[inventory.Identity](), false
			}
			if prev, hit := idx.byOrigin[k]; hit {
				return prev, true
			}
		}
	}
	prev, ok := idx.byID[identID]
	if !ok {
		return algebraic.Zero[inventory.Identity](), false
	}
	ss, hasSS := prev.SyncSource().Get()
	if !hasSS || !sc.Matches(ss) {
		return algebraic.Zero[inventory.Identity](), false
	}
	return prev, true
}

func compareExistingPassword(
	ctx context.Context,
	vault ports.SecretVault,
	oldRef secret.Ref,
	//xops:borrowed
	candidate *secret.SecretBox,
) (matched, found bool, err error) {
	err = vault.WithSecret(ctx, oldRef, func(existing *secret.SecretBox) error {
		matched = existing.IsValid() && existing.Equal(candidate)
		return nil
	})
	if errors.Is(err, ports.ErrSecretNotFound) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	return matched, true, nil
}

func allocateUniqueRef(deps EnrollBatchDeps, targetStore string, occupied map[secret.Ref]bool) (secret.Ref, error) {
	for range maxAllocAttempts {
		cand, err := deps.AllocateRandomRef(targetStore)
		if err != nil {
			return algebraic.Zero[secret.Ref](), err
		}
		if !occupied[cand] {
			return cand, nil
		}
	}
	return algebraic.Zero[secret.Ref](), domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyUCCredGenItemFailed)
}

func verifyTargetReadback(
	ctx context.Context,
	vault ports.SecretVault,
	dstRef secret.Ref,
	//xops:borrowed
	expected *secret.SecretBox,
) error {
	matched := false
	if err := vault.WithSecret(ctx, dstRef, func(got *secret.SecretBox) error {
		matched = got.IsValid() && got.Equal(expected)
		return nil
	}); err != nil {
		return err
	}
	if !matched {
		return ports.ErrSecretVerifyFailed
	}
	return nil
}

func handleEnrollWriteFailure(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps EnrollBatchDeps,
	spec *EnrollBatchResultSpec,
	written []secret.Ref,
	currentDst secret.Ref,
	putAttempted, putSucceeded bool,
	writeErr error,
) (algebraic.Option[execution.ExecutionOutcome], error) {
	canCompensate := !putAttempted ||
		(!putSucceeded && (credutil.ClassifyVaultWriteError(writeErr) == fsm.SideEffectFailedNotApplied || errors.Is(writeErr, ports.ErrUnsupported)))
	if canCompensate {
		return compensateRefs(authCtx, auth, deps, spec, written, "", writeErr)
	}
	if putSucceeded && credutil.ClassifyReadbackError(writeErr) == fsm.SideEffectFailedNotApplied {
		toClean := make([]secret.Ref, len(written)+1)
		copy(toClean, written)
		toClean[len(written)] = currentDst
		return compensateRefs(authCtx, auth, deps, spec, toClean, "", writeErr)
	}
	spec.DoNotRetry = true
	termOut := credutil.ReportOutcomeUnknown(auth, "import_enroll_write_uncertain", writeErr.Error())
	return termOut, domi18n.WrapSentinel(deps.ErrSagaUncertain, writeErr)
}

func compensateRefs(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps EnrollBatchDeps,
	spec *EnrollBatchResultSpec,
	targets []secret.Ref,
	reason string,
	causeErr error,
) (algebraic.Option[execution.ExecutionOutcome], error) {
	if len(targets) == 0 {
		return algebraic.None[execution.ExecutionOutcome](), credutil.WrapSagaTerminalError(deps.ErrSagaRolledBack, reason, causeErr)
	}
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(authCtx), cleanupEffectTimeout)
	defer cancel()
	var compErr error
	for _, ref := range targets {
		delErr := deps.Vault.Delete(cleanCtx, ref)
		if delErr == nil || errors.Is(delErr, ports.ErrSecretNotFound) {
			continue
		}
		compErr = joinErrors(compErr, delErr)
	}
	if compErr != nil {
		spec.DoNotRetry = true
		termOut := credutil.ReportOutcomeUnknown(auth, "import_enroll_compensate_failed", compErr.Error())
		return termOut, credutil.WrapSagaTerminalError(deps.ErrSagaUncertain, reason, joinErrors(causeErr, compErr))
	}
	spec.Compensated = true
	return algebraic.None[execution.ExecutionOutcome](), credutil.WrapSagaTerminalError(deps.ErrSagaRolledBack, reason, causeErr)
}

func gcReplacedOldRefs(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps EnrollBatchDeps,
	extraPending []inventory.PendingSecretRef,
	oldRefs []secret.Ref,
	spec *EnrollBatchResultSpec,
) (algebraic.Option[execution.ExecutionOutcome], error) {
	if len(oldRefs) == 0 {
		return algebraic.None[execution.ExecutionOutcome](), nil
	}
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(authCtx), cleanupEffectTimeout)
	defer cancel()
	postSnap, err := deps.Store.Load(cleanCtx)
	if err != nil {
		return recordOldGCErr(auth, spec, 0, err)
	}
	livePending, err := deps.CollectPendingRefs(extraPending)
	if err != nil {
		return recordOldGCErr(auth, spec, 0, err)
	}
	gcRes, gcErr := credutil.GCUnreferencedOnGraph(cleanCtx, deps.Vault, postSnap.Graph(), oldRefs, livePending)
	spec.OldSecretsDeleted = len(gcRes.Deleted)
	spec.OldSecretsRetained = gcRes.Retained
	if gcErr != nil {
		return recordOldGCErr(auth, spec, len(gcRes.Deleted), gcErr)
	}
	return algebraic.None[execution.ExecutionOutcome](), nil
}

func recordOldGCErr(
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	spec *EnrollBatchResultSpec,
	deletedCount int,
	err error,
) (algebraic.Option[execution.ExecutionOutcome], error) {
	var termOut algebraic.Option[execution.ExecutionOutcome]
	if deletedCount > 0 || credutil.ClassifyVaultDeleteError(err) == fsm.SideEffectOutcomeUnknown {
		spec.DoNotRetry = true
		termOut = credutil.ReportOutcomeUnknown(auth, "import_enroll_gc_old_failed", err.Error())
	}
	return termOut, domi18n.Wrap(err, domi18n.KeyUCCredOldSecretGCFailed)
}
