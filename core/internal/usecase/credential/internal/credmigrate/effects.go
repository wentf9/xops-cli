package credmigrate

import (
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

func allocateTargetPairs(
	deps MigrateDeps,
	disc discoveredMigration,
	toStore string,
	pending []inventory.PendingSecretRef,
) ([]migratePair, error) {
	occupied := make(map[secret.Ref]bool, len(disc.distinctSrc)+len(pending))
	for _, sr := range disc.snap.Graph().AllSecretReferences(pending...) {
		occupied[sr.Ref] = true
	}
	pairs := make([]migratePair, 0, len(disc.distinctSrc))
	for _, srcRef := range disc.distinctSrc {
		dstRef, err := allocateUniqueTargetRef(deps, toStore, occupied)
		if err != nil {
			return nil, err
		}
		occupied[dstRef] = true
		pairs = append(pairs, migratePair{
			src:      srcRef,
			dst:      dstRef,
			refCount: disc.refCounts[srcRef],
		})
	}
	return pairs, nil
}

func allocateUniqueTargetRef(deps MigrateDeps, toStore string, occupied map[secret.Ref]bool) (secret.Ref, error) {
	for range maxAllocAttempts {
		cand, err := deps.AllocateRandomRef(toStore)
		if err != nil {
			return algebraic.Zero[secret.Ref](), err
		}
		if !occupied[cand] {
			return cand, nil
		}
	}
	return algebraic.Zero[secret.Ref](), domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyUCCredGenItemFailed)
}

func copyAndVerifyAll(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps MigrateDeps,
	spec *MigrateSecretsResultSpec,
	pairs []migratePair,
) ([]secret.Ref, algebraic.Option[execution.ExecutionOutcome], error) {
	written := make([]secret.Ref, 0, len(pairs))
	for i, p := range pairs {
		if ctxErr := authCtx.Err(); ctxErr != nil {
			termOut, err := compensateTargets(authCtx, auth, deps, spec, written, "", ctxErr)
			return written, termOut, err
		}
		putAttempted, putSucceeded, copyErr := copyAndVerifyOne(authCtx, deps, p.src, p.dst)
		if copyErr == nil {
			written = append(written, p.dst)
			spec.Items[i].TargetRef = algebraic.Some(p.dst)
			spec.Items[i].Copied = true
			continue
		}
		termOut, finalErr := handleCopyFailure(authCtx, auth, deps, spec, written, p.dst, putAttempted, putSucceeded, copyErr)
		return written, termOut, finalErr
	}
	return written, algebraic.None[execution.ExecutionOutcome](), nil
}

func copyAndVerifyOne(
	ctx context.Context,
	deps MigrateDeps,
	srcRef, dstRef secret.Ref,
) (putAttempted, putSucceeded bool, err error) {
	err = deps.Vault.WithSecret(ctx, srcRef, func(box *secret.SecretBox) error {
		if !box.IsValid() {
			return deps.ErrInvalidSecretBox
		}
		putAttempted = true
		if putErr := deps.Vault.PutAndVerify(ctx, dstRef, box); putErr != nil {
			return putErr
		}
		putSucceeded = true
		return verifyTargetReadback(ctx, deps.Vault, dstRef, box)
	})
	return putAttempted, putSucceeded, err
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

func handleCopyFailure(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps MigrateDeps,
	spec *MigrateSecretsResultSpec,
	written []secret.Ref,
	currentDst secret.Ref,
	putAttempted, putSucceeded bool,
	copyErr error,
) (algebraic.Option[execution.ExecutionOutcome], error) {
	canCompensate := !putAttempted ||
		(!putSucceeded && (credutil.ClassifyVaultWriteError(copyErr) == fsm.SideEffectFailedNotApplied || errors.Is(copyErr, ports.ErrUnsupported)))
	if canCompensate {
		return compensateTargets(authCtx, auth, deps, spec, written, "", copyErr)
	}
	if putSucceeded && credutil.ClassifyReadbackError(copyErr) == fsm.SideEffectFailedNotApplied {
		toClean := append(written, currentDst)
		return compensateTargets(authCtx, auth, deps, spec, toClean, "", copyErr)
	}
	spec.DoNotRetry = true
	termOut := credutil.ReportOutcomeUnknown(auth, "vault_migrate_copy_uncertain", copyErr.Error())
	return termOut, domi18n.WrapSentinel(deps.ErrSagaUncertain, copyErr)
}

func compensateTargets(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps MigrateDeps,
	spec *MigrateSecretsResultSpec,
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
	deletedSet := make(map[secret.Ref]bool, len(targets))
	for _, ref := range targets {
		delErr := deps.Vault.Delete(cleanCtx, ref)
		if delErr == nil || errors.Is(delErr, ports.ErrSecretNotFound) {
			deletedSet[ref] = true
			continue
		}
		compErr = joinErrors(compErr, delErr)
	}
	for i := range spec.Items {
		if tr, ok := spec.Items[i].TargetRef.Get(); ok && deletedSet[tr] {
			spec.Items[i].Copied = false
		}
	}
	if compErr != nil {
		spec.DoNotRetry = true
		termOut := credutil.ReportOutcomeUnknown(auth, "vault_migrate_compensate_failed", compErr.Error())
		return termOut, credutil.WrapSagaTerminalError(deps.ErrSagaUncertain, reason, joinErrors(causeErr, compErr))
	}
	spec.Compensated = true
	return algebraic.None[execution.ExecutionOutcome](), credutil.WrapSagaTerminalError(deps.ErrSagaRolledBack, reason, causeErr)
}

func buildMigratedGraph(
	disc discoveredMigration,
	fromStore string,
	pairs []migratePair,
	baseline gate.AuthorizedBaseline,
) (inventory.Graph, int, error) {
	replacements := make(map[secret.Ref]secret.Ref, len(pairs))
	for _, p := range pairs {
		replacements[p.src] = p.dst
	}
	mutateSnap := disc.snap
	if disc.authoritative {
		mutateSnap = credutil.PrepareMutateSnapshot(disc.snap, disc.knownStores)
	}
	nextGraph, rewrittenCount, err := credutil.ReplaceSecretRefsInGraph(mutateSnap.Graph(), replacements, credutil.ErrInvalidRequest)
	if err != nil {
		return algebraic.Zero[inventory.Graph](), 0, err
	}
	if disc.authoritative {
		nextGraph, err = credutil.EnforceGraphKnownStores(nextGraph, disc.knownStores)
		if err != nil {
			return algebraic.Zero[inventory.Graph](), 0, err
		}
	}
	if len(nextGraph.FindStoreReferences(fromStore)) != 0 {
		return algebraic.Zero[inventory.Graph](), 0, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonStateForbidden,
			domi18n.Str("action", "vault_migrate"), domi18n.Str("state", "residual_source_refs"))
	}
	if err := credutil.CheckGraphMutationBaseline(disc.snap.Graph(), nextGraph, nil, baseline); err != nil {
		return algebraic.Zero[inventory.Graph](), 0, err
	}
	return nextGraph, rewrittenCount, nil
}

func runPostCommitEffects(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps MigrateDeps,
	req MigrateSecretsRequest,
	toStore string,
	distinctSrc []secret.Ref,
	spec *MigrateSecretsResultSpec,
) (algebraic.Option[execution.ExecutionOutcome], error) {
	var (
		termOut     algebraic.Option[execution.ExecutionOutcome]
		delPostErr  error
		syncPostErr error
	)
	if req.DeleteSource {
		delTerm, err := deleteMigratedSources(authCtx, auth, deps, req.ExtraPending, distinctSrc, spec)
		if delTerm.IsSome() {
			termOut = delTerm
		}
		delPostErr = err
	}
	if req.SetDefault {
		if syncErr := deps.DefaultStoreSyncer.SyncVaultDefaultStore(authCtx, toStore); syncErr != nil {
			spec.ConfigSynced = false
			spec.DefaultStore = ""
			spec.DoNotRetry = true
			if unk := credutil.ReportOutcomeUnknown(auth, "vault_migrate_config_sync_failed", syncErr.Error()); unk.IsSome() {
				termOut = unk
			}
			syncPostErr = domi18n.WrapS(deps.ErrVaultConfigSyncFail, syncErr, domi18n.KeyUCCredVaultDefaultSyncFailed, domi18n.BoundStr("store", toStore))
		} else {
			spec.ConfigSynced = true
			spec.DefaultStore = toStore
		}
	}
	return termOut, joinErrors(delPostErr, syncPostErr)
}

func deleteMigratedSources(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps MigrateDeps,
	extraPending []inventory.PendingSecretRef,
	distinctSrc []secret.Ref,
	spec *MigrateSecretsResultSpec,
) (algebraic.Option[execution.ExecutionOutcome], error) {
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(authCtx), cleanupEffectTimeout)
	defer cancel()
	postSnap, err := deps.Store.Load(cleanCtx)
	if err != nil {
		return recordDeleteSourceError(auth, spec, 0, err)
	}
	livePending, err := deps.CollectPendingRefs(extraPending)
	if err != nil {
		return recordDeleteSourceError(auth, spec, 0, err)
	}
	gcRes, gcErr := credutil.GCUnreferencedOnGraph(cleanCtx, deps.Vault, postSnap.Graph(), distinctSrc, livePending)
	applySourceGCResult(spec, gcRes)
	if gcErr != nil {
		return recordDeleteSourceError(auth, spec, len(gcRes.Deleted), gcErr)
	}
	return algebraic.None[execution.ExecutionOutcome](), nil
}

func applySourceGCResult(spec *MigrateSecretsResultSpec, gcRes credutil.GCUnreferencedResult) {
	spec.SourceDeletedCount = len(gcRes.Deleted)
	spec.SourceRetained = gcRes.Retained
	spec.SourceMissing = gcRes.Missing
	if len(gcRes.Deleted) == 0 {
		return
	}
	deleted := make(map[secret.Ref]bool, len(gcRes.Deleted))
	for _, ref := range gcRes.Deleted {
		deleted[ref] = true
	}
	for i := range spec.Items {
		if deleted[spec.Items[i].SourceRef] {
			spec.Items[i].SourceDeleted = true
		}
	}
}

func recordDeleteSourceError(
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	spec *MigrateSecretsResultSpec,
	deletedCount int,
	err error,
) (algebraic.Option[execution.ExecutionOutcome], error) {
	var termOut algebraic.Option[execution.ExecutionOutcome]
	if deletedCount > 0 || credutil.ClassifyVaultDeleteError(err) == fsm.SideEffectOutcomeUnknown {
		spec.DoNotRetry = true
		termOut = credutil.ReportOutcomeUnknown(auth, "vault_migrate_delete_source_failed", err.Error())
	}
	return termOut, domi18n.Wrap(err, domi18n.KeyUCCredOldSecretGCFailed)
}
