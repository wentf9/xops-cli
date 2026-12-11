package credutil

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

func BuildSagaGateParams(newRef secret.Ref, targetStore string, oldRef algebraic.Option[secret.Ref]) map[string]string {
	params := make(map[string]string, 2)
	if newRef.IsValid() {
		params["new_ref"] = newRef.String()
	} else {
		params["target_store"] = targetStore
	}
	if old, ok := oldRef.Get(); ok {
		params["old_ref"] = old.String()
	}
	return params
}

func WrapSagaTerminalError(sentinel error, reason string, cause error) error {
	if cause != nil {
		if reason != "" && !strings.Contains(cause.Error(), reason) {
			return domi18n.WrapSentinelDetail(sentinel, cause, reason)
		}
		return domi18n.WrapSentinel(sentinel, cause)
	}
	if reason != "" {
		return domi18n.WrapSentinelDetail(sentinel, nil, reason)
	}
	return sentinel
}

func ClassifyVaultWriteError(err error) fsm.SideEffectOutcome {
	switch {
	case errors.Is(err, ports.ErrVaultLocked), errors.Is(err, ports.ErrInvalidArgument), errors.Is(err, ports.ErrPermissionDenied),
		errors.Is(err, ports.ErrAlreadyExists), errors.Is(err, ports.ErrLimitExceeded), errors.Is(err, ports.ErrSecretVerifyFailed):
		return fsm.SideEffectFailedNotApplied
	default:
		return fsm.SideEffectOutcomeUnknown
	}
}

func ClassifyReadbackError(err error) fsm.SideEffectOutcome {
	if errors.Is(err, ports.ErrSecretNotFound) || errors.Is(err, ports.ErrSecretVerifyFailed) || errors.Is(err, ports.ErrCorruptData) {
		return fsm.SideEffectFailedNotApplied
	}
	return fsm.SideEffectOutcomeUnknown
}

func ClassifyVerifyHookError(_ error) fsm.SideEffectOutcome { return fsm.SideEffectFailedNotApplied }

func ClassifyCommitCASError(err error) fsm.DurabilityStatus {
	switch {
	case errors.Is(err, ports.ErrRevisionConflict), errors.Is(err, ports.ErrInvalidArgument), errors.Is(err, ports.ErrInvalidRevision),
		errors.Is(err, ports.ErrPermissionDenied), errors.Is(err, ports.ErrLimitExceeded), errors.Is(err, ports.ErrNotFound), errors.Is(err, ports.ErrAlreadyExists):
		return fsm.DurabilityNotApplied
	default:
		return fsm.DurabilityOutcomeUnknown
	}
}

func ClassifyVaultDeleteError(err error) fsm.SideEffectOutcome {
	if errors.Is(err, ports.ErrVaultLocked) || errors.Is(err, ports.ErrInvalidArgument) || errors.Is(err, ports.ErrPermissionDenied) {
		return fsm.SideEffectFailedNotApplied
	}
	return fsm.SideEffectOutcomeUnknown
}

func PrepareSagaPreWrite(
	ctx context.Context,
	snap ports.InventorySnapshot,
	newRef secret.Ref,
	expRev algebraic.Option[ports.Revision],
	staticOld algebraic.Option[secret.Ref],
	resolveOld func(context.Context, ports.InventorySnapshot) (algebraic.Option[secret.Ref], []secret.Ref, error),
	pending []inventory.PendingSecretRef,
) (
	primary algebraic.Option[secret.Ref],
	extra []secret.Ref,
	nextExp algebraic.Option[ports.Revision],
	liveRefs []inventory.SecretReference,
	err error,
) {
	if exp, hasExp := expRev.Get(); hasExp && !snap.Revision().Equal(exp) {
		return algebraic.None[secret.Ref](), nil, expRev, nil, ports.ErrRevisionConflict
	}
	primary, nextExp = staticOld, expRev
	if resolveOld != nil {
		if primary, extra, err = invokeResolveOldRefs(ctx, snap, resolveOld); err != nil {
			return algebraic.None[secret.Ref](), nil, expRev, nil, err
		}
		if nextExp.IsNone() && snap.Revision().IsValid() {
			nextExp = algebraic.Some(snap.Revision())
		}
	}
	liveRefs, err = checkSagaNewRefConflicts(snap.Graph(), newRef, primary, extra, pending)
	if len(liveRefs) > 0 || err != nil {
		return algebraic.None[secret.Ref](), nil, expRev, liveRefs, err
	}
	return primary, extra, nextExp, nil, nil
}

func invokeResolveOldRefs(
	ctx context.Context,
	snap ports.InventorySnapshot,
	resolveOld func(context.Context, ports.InventorySnapshot) (algebraic.Option[secret.Ref], []secret.Ref, error),
) (algebraic.Option[secret.Ref], []secret.Ref, error) {
	primary, extra, err := resolveOld(ctx, snap)
	if err != nil {
		return algebraic.None[secret.Ref](), nil, err
	}
	if p, ok := primary.Get(); ok && !p.IsValid() {
		return algebraic.None[secret.Ref](), nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "primary_ref"))
	}
	uniqExtra, err := CanonicalizeSecretRefs(extra, ErrInvalidRequest)
	if err != nil {
		return algebraic.None[secret.Ref](), nil, err
	}
	return primary, uniqExtra, nil
}

func checkSagaNewRefConflicts(
	g inventory.Graph,
	newRef secret.Ref,
	primary algebraic.Option[secret.Ref],
	extra []secret.Ref,
	pending []inventory.PendingSecretRef,
) ([]inventory.SecretReference, error) {
	if refs := g.FindSecretReferences(newRef, pending...); len(refs) > 0 {
		return refs, nil
	}
	if p, ok := primary.Get(); ok && p.Equal(newRef) {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "NewRef"))
	}
	if slices.ContainsFunc(extra, newRef.Equal) {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "NewRef"))
	}
	return nil, nil
}
