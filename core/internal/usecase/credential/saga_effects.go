package credential

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

func (s *Service) runEffectWriteNew(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	newSecret *secret.SecretBox,
	rs *sagaRunState,
) (fsm.VaultSagaInput, error) {
	err := s.vault.PutAndVerify(ctx, ref, newSecret)
	if err == nil {
		return fsm.VaultInputWriteNewResult(fsm.SideEffectSucceeded, "")
	}
	rs.causeErr = err
	return fsm.VaultInputWriteNewResult(credutil.ClassifyVaultWriteError(err), err.Error())
}

func (s *Service) runEffectVerifyReadback(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	expected *secret.SecretBox,
	verifyNewRef NewSecretVerifier,
	rs *sagaRunState,
) (fsm.VaultSagaInput, error) {
	matched := false
	err := s.vault.WithSecret(ctx, ref, func(got *secret.SecretBox) error {
		matched = got.IsValid() && got.Equal(expected)
		return nil
	})
	if err != nil {
		rs.causeErr = err
		return fsm.VaultInputReadbackResult(credutil.ClassifyReadbackError(err), false, err.Error())
	}
	if !matched {
		rs.causeErr = ports.ErrSecretVerifyFailed
		return fsm.VaultInputReadbackResult(fsm.SideEffectSucceeded, false, "readback secret mismatch")
	}
	if verifyNewRef != nil {
		if vErr := verifyNewRef(ctx, ref); vErr != nil {
			rs.causeErr = vErr
			return fsm.VaultInputReadbackResult(credutil.ClassifyVerifyHookError(vErr), false, vErr.Error())
		}
	}
	return fsm.VaultInputReadbackResult(fsm.SideEffectSucceeded, true, "")
}

func CommitGraphCAS(
	ctx context.Context,
	store ports.InventoryStore,
	baseRev ports.Revision,
	nextGraph inventory.Graph,
) (status fsm.DurabilityStatus, newRev ports.Revision, out ports.DurabilityOutcome, reason string, err error) {
	return credutil.CommitGraphCAS(ctx, store, baseRev, nextGraph)
}

func (s *Service) runEffectCommitConfigCAS(
	ctx context.Context,
	newRef secret.Ref,
	req VaultSagaRequest,
	baseline gate.AuthorizedBaseline,
	rs *sagaRunState,
) (fsm.VaultSagaInput, error) {
	snap, err := s.store.Load(ctx)
	if err != nil {
		rs.causeErr = err
		return fsm.VaultInputCommitCASResult(fsm.DurabilityNotApplied, "load snapshot failed: "+err.Error())
	}
	if expRev, hasExp := req.ExpectedRevision.Get(); hasExp && !snap.Revision().Equal(expRev) {
		rs.causeErr = ports.ErrRevisionConflict
		return fsm.VaultInputCommitCASResult(fsm.DurabilityNotApplied, "expected revision mismatch")
	}
	nextGraph, err := s.buildNextSagaGraph(ctx, snap, newRef, req.MutateGraph)
	if err != nil {
		rs.causeErr = err
		return fsm.VaultInputCommitCASResult(fsm.DurabilityNotApplied, err.Error())
	}
	if err := credutil.CheckGraphMutationBaseline(snap.Graph(), nextGraph, nil, baseline); err != nil {
		rs.causeErr = err
		return fsm.VaultInputCommitCASResult(fsm.DurabilityNotApplied, err.Error())
	}
	status, rev, out, reason, commitErr := CommitGraphCAS(ctx, s.store, snap.Revision(), nextGraph)
	if out.IsValid() {
		rs.durability = algebraic.Some(out)
	}
	if rev.IsValid() {
		rs.revision = algebraic.Some(rev)
	}
	if commitErr != nil {
		rs.causeErr = commitErr
	}
	return fsm.VaultInputCommitCASResult(status, reason)
}

func (s *Service) buildNextSagaGraph(
	ctx context.Context,
	snap ports.InventorySnapshot,
	newRef secret.Ref,
	mutate GraphMutator,
) (inventory.Graph, error) {
	knownStores, authoritative, err := s.resolveAuthoritativeKnownStores(ctx, snap.Graph().KnownStores())
	if err != nil {
		return algebraic.Zero[inventory.Graph](), err
	}
	mutateSnap := snap
	if authoritative {
		mutateSnap = credutil.PrepareMutateSnapshot(snap, knownStores)
	}
	nextGraph, err := mutate(ctx, mutateSnap, newRef)
	if err != nil {
		return algebraic.Zero[inventory.Graph](), err
	}
	if authoritative {
		return credutil.EnforceGraphKnownStores(nextGraph, knownStores)
	}
	return nextGraph, nil
}

func (s *Service) runEffectCheckOldRefs(
	ctx context.Context,
	oldRef secret.Ref,
	extraPending []inventory.PendingSecretRef,
	rs *sagaRunState,
) (fsm.VaultSagaInput, error) {
	snap, err := s.store.Load(ctx)
	if err != nil {
		rs.causeErr = err
		return fsm.VaultInputOldRefsResult(false, 0, err.Error())
	}
	pending, err := s.collectPendingRefs(extraPending)
	if err != nil {
		rs.causeErr = err
		return fsm.VaultInputOldRefsResult(false, 0, err.Error())
	}
	refs := snap.Graph().FindSecretReferences(oldRef, pending...)
	return fsm.VaultInputOldRefsResult(true, len(refs), "")
}

func (s *Service) runEffectDeleteVaultSecret(
	ctx context.Context,
	ref secret.Ref,
	build func(fsm.SideEffectOutcome, string) (fsm.VaultSagaInput, error),
	rs *sagaRunState,
) (fsm.VaultSagaInput, error) {
	err := s.vault.Delete(ctx, ref)
	if err == nil || errors.Is(err, ports.ErrSecretNotFound) {
		return build(fsm.SideEffectSucceeded, "")
	}
	if rs.causeErr == nil {
		rs.causeErr = err
	} else {
		rs.causeErr = errors.Join(rs.causeErr, err)
	}
	return build(credutil.ClassifyVaultDeleteError(err), err.Error())
}
