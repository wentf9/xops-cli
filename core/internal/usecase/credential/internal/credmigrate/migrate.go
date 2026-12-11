package credmigrate

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"time"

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

type discoveredMigration struct {
	snap          ports.InventorySnapshot
	knownStores   []string
	authoritative bool
	allFromRefs   []inventory.SecretReference
	distinctSrc   []secret.Ref
	refCounts     map[secret.Ref]int
}

type migratePair struct {
	src      secret.Ref
	dst      secret.Ref
	refCount int
}

func Execute(ctx context.Context, deps MigrateDeps, req MigrateSecretsRequest) (MigrateSecretsResult, error) {
	fromStore, toStore, err := validateMigrateRequest(deps, req)
	if err != nil {
		return MigrateSecretsResult{}, err
	}
	params := map[string]string{
		"from_store":    fromStore,
		"to_store":      toStore,
		"delete_source": strconv.FormatBool(req.DeleteSource),
		"set_default":   strconv.FormatBool(req.SetDefault),
		"dry_run":       strconv.FormatBool(req.DryRun),
	}
	summary := req.ScopeSummary
	if summary == "" {
		prefix := "migrate secrets "
		if req.DryRun {
			prefix = "plan migrate secrets "
		}
		summary = prefix + fromStore + " -> " + toStore
	}
	if req.DryRun {
		return executeDryRun(ctx, deps, req, fromStore, toStore, params, summary)
	}
	return executeLive(ctx, deps, req, fromStore, toStore, params, summary)
}

func validateMigrateRequest(deps MigrateDeps, req MigrateSecretsRequest) (string, string, error) {
	if deps.Store == nil {
		return "", "", deps.ErrStoreUnavailable
	}
	fromStore, toStore, err := validateStorePair(req.FromStore, req.ToStore)
	if err != nil {
		return "", "", err
	}
	if rev, ok := req.ExpectedRevision.Get(); ok && !rev.IsValid() {
		return "", "", domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExpectedRevision"))
	}
	for i, p := range req.ExtraPending {
		if !p.Ref.IsValid() {
			return "", "", domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "ExtraPending"), domi18n.Int("index", i))
		}
	}
	return fromStore, toStore, nil
}

func executeDryRun(
	ctx context.Context,
	deps MigrateDeps,
	req MigrateSecretsRequest,
	fromStore, toStore string,
	params map[string]string,
	summary string,
) (MigrateSecretsResult, error) {
	gateReq, err := credutil.BuildGateRequestWithTarget[security.CapInspect](
		security.CapabilityInspect, toolCredential, "vault_migrate", credutil.GlobalGateTarget(),
		params, req.Risk.OrElse(security.RiskSafe), summary, req.Approver, req.OperationStream,
	)
	if err != nil {
		return MigrateSecretsResult{}, domi18n.WrapSentinel(credutil.ErrInvalidRequest, err)
	}
	var out MigrateSecretsResult
	err = gate.WithAuthorized[security.CapInspect](ctx, deps.Gate, gateReq, func(authCtx context.Context, _ gate.Authorized[security.CapInspect]) error {
		disc, dErr := discoverMigration(authCtx, deps, req.ExpectedRevision, fromStore, toStore)
		if dErr != nil {
			return dErr
		}
		items := make([]MigratedSecretItem, 0, len(disc.distinctSrc))
		for _, srcRef := range disc.distinctSrc {
			items = append(items, MigratedSecretItem{
				SourceRef: srcRef,
				RefCount:  disc.refCounts[srcRef],
			})
		}
		res, rErr := NewMigrateSecretsResult(MigrateSecretsResultSpec{
			FromStore:             fromStore,
			ToStore:               toStore,
			DryRun:                true,
			DeleteSourceRequested: req.DeleteSource,
			SetDefaultRequested:   req.SetDefault,
			SourceRefCount:        len(disc.distinctSrc),
			RewrittenRefCount:     len(disc.allFromRefs),
			BaseRevision:          optionalRevision(disc.snap.Revision()),
			Items:                 items,
		})
		if rErr != nil {
			return rErr
		}
		out = res
		return nil
	})
	return out, err
}

func executeLive(
	ctx context.Context,
	deps MigrateDeps,
	req MigrateSecretsRequest,
	fromStore, toStore string,
	params map[string]string,
	summary string,
) (result MigrateSecretsResult, gateErr error) {
	effRisk := credutil.EnforceMinRisk(security.RiskDangerous, req.Risk)
	gateReq, err := credutil.BuildGateRequestWithTarget[security.CapMutate](
		security.CapabilityMutate, toolCredential, "vault_migrate", credutil.GlobalGateTarget(),
		params, effRisk, summary, req.Approver, req.OperationStream,
	)
	if err != nil {
		return MigrateSecretsResult{}, domi18n.WrapSentinel(credutil.ErrInvalidRequest, err)
	}
	var (
		emitter          *credutil.OpEmitter
		startedAt        time.Time
		termOutcome      algebraic.Option[execution.ExecutionOutcome]
		returnedNormally bool
	)
	defer func() {
		emitter.EmitFinal(ctx, security.CapabilityMutate, startedAt, termOutcome, returnedNormally, "vault migrate panicked", gateErr)
	}()
	gateErr = gate.WithAuthorized[security.CapMutate](ctx, deps.Gate, gateReq, func(authCtx context.Context, auth gate.Authorized[security.CapMutate]) error {
		startedAt = deps.Clock.Now().UTC().Round(0)
		emitter = credutil.NewOpEmitter(req.OperationStream, deps.Clock, toolCredential, auth.TraceID(), auth.OperationID(), "", deps.ClassifyOpErrorCode)
		emitter.EmitStarted(authCtx, security.CapabilityMutate, "vault_migrate", summary)
		var runErr error
		result, termOutcome, runErr = runLiveAuthorized(authCtx, auth, deps, req, fromStore, toStore)
		return runErr
	})
	returnedNormally = true
	return result, gateErr
}

func discoverMigration(
	authCtx context.Context,
	deps MigrateDeps,
	expRev algebraic.Option[ports.Revision],
	fromStore, toStore string,
) (discoveredMigration, error) {
	snap, err := deps.Store.Load(authCtx)
	if err != nil {
		return discoveredMigration{}, err
	}
	if exp, ok := expRev.Get(); ok && !snap.Revision().Equal(exp) {
		return discoveredMigration{}, ports.ErrRevisionConflict
	}
	knownStores, authoritative, err := deps.ResolveKnownStores(authCtx, snap.Graph().KnownStores())
	if err != nil {
		return discoveredMigration{}, err
	}
	if authoritative {
		for _, storeName := range [2]string{fromStore, toStore} {
			if !slices.Contains(knownStores, storeName) {
				return discoveredMigration{}, domi18n.EF(inventory.ErrUnknownSecretStore, domi18n.KeyUCCredStoreUnknown, domi18n.BoundStr("store", storeName))
			}
		}
	}
	allFromRefs := snap.Graph().FindStoreReferences(fromStore)
	distinctSrc := credutil.CollectDistinctRefs(allFromRefs)
	refCounts := make(map[secret.Ref]int, len(distinctSrc))
	for _, sr := range allFromRefs {
		refCounts[sr.Ref]++
	}
	return discoveredMigration{
		snap:          snap,
		knownStores:   knownStores,
		authoritative: authoritative,
		allFromRefs:   allFromRefs,
		distinctSrc:   distinctSrc,
		refCounts:     refCounts,
	}, nil
}

func runLiveAuthorized(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps MigrateDeps,
	req MigrateSecretsRequest,
	fromStore, toStore string,
) (MigrateSecretsResult, algebraic.Option[execution.ExecutionOutcome], error) {
	disc, err := discoverMigration(authCtx, deps, req.ExpectedRevision, fromStore, toStore)
	if err != nil {
		return MigrateSecretsResult{}, algebraic.None[execution.ExecutionOutcome](), err
	}
	if req.SetDefault && deps.DefaultStoreSyncer == nil {
		return MigrateSecretsResult{}, algebraic.None[execution.ExecutionOutcome](), domi18n.EF(ports.ErrUnsupported, domi18n.KeyUCCredVaultDefaultSyncUnavail)
	}
	if len(disc.distinctSrc) == 0 {
		return runZeroRefsFastPath(authCtx, auth, deps, req, fromStore, toStore, disc.snap.Revision())
	}
	if err := deps.EnsureStoreUnlocked(authCtx, fromStore, req.Approver); err != nil {
		return MigrateSecretsResult{}, algebraic.None[execution.ExecutionOutcome](), err
	}
	if err := deps.EnsureStoreUnlocked(authCtx, toStore, req.Approver); err != nil {
		return MigrateSecretsResult{}, algebraic.None[execution.ExecutionOutcome](), err
	}
	pending, err := deps.CollectPendingRefs(req.ExtraPending)
	if err != nil {
		return MigrateSecretsResult{}, algebraic.None[execution.ExecutionOutcome](), err
	}
	pairs, err := allocateTargetPairs(deps, disc, toStore, pending)
	if err != nil {
		return MigrateSecretsResult{}, algebraic.None[execution.ExecutionOutcome](), err
	}
	spec := buildInitialLiveSpec(req, fromStore, toStore, disc.snap.Revision(), pairs)
	written, termOut, copyErr := copyAndVerifyAll(authCtx, auth, deps, &spec, pairs)
	if copyErr != nil {
		res, buildErr := NewMigrateSecretsResult(spec)
		return res, termOut, joinErrors(copyErr, buildErr)
	}
	return commitAndFinalize(authCtx, auth, deps, req, disc, fromStore, toStore, pairs, written, &spec)
}

func runZeroRefsFastPath(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps MigrateDeps,
	req MigrateSecretsRequest,
	fromStore, toStore string,
	rev ports.Revision,
) (MigrateSecretsResult, algebraic.Option[execution.ExecutionOutcome], error) {
	spec := MigrateSecretsResultSpec{
		FromStore:             fromStore,
		ToStore:               toStore,
		DryRun:                false,
		DeleteSourceRequested: req.DeleteSource,
		SetDefaultRequested:   req.SetDefault,
		BaseRevision:          optionalRevision(rev),
		Revision:              optionalRevision(rev),
	}
	var (
		termOut algebraic.Option[execution.ExecutionOutcome]
		syncErr error
	)
	if req.SetDefault {
		if err := deps.DefaultStoreSyncer.SyncVaultDefaultStore(authCtx, toStore); err != nil {
			termOut = credutil.ReportOutcomeUnknown(auth, "vault_migrate_config_sync_failed", err.Error())
			syncErr = domi18n.WrapS(deps.ErrVaultConfigSyncFail, err, domi18n.KeyUCCredVaultDefaultSyncFailed, domi18n.BoundStr("store", toStore))
		} else {
			spec.ConfigSynced = true
			spec.DefaultStore = toStore
		}
	}
	res, buildErr := NewMigrateSecretsResult(spec)
	return res, termOut, joinErrors(syncErr, buildErr)
}

func buildInitialLiveSpec(
	req MigrateSecretsRequest,
	fromStore, toStore string,
	baseRev ports.Revision,
	pairs []migratePair,
) MigrateSecretsResultSpec {
	items := make([]MigratedSecretItem, len(pairs))
	for i, p := range pairs {
		items[i] = MigratedSecretItem{
			SourceRef: p.src,
			RefCount:  p.refCount,
		}
	}
	return MigrateSecretsResultSpec{
		FromStore:             fromStore,
		ToStore:               toStore,
		DryRun:                false,
		DeleteSourceRequested: req.DeleteSource,
		SetDefaultRequested:   req.SetDefault,
		SourceRefCount:        len(pairs),
		BaseRevision:          optionalRevision(baseRev),
		Items:                 items,
	}
}

func commitAndFinalize(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps MigrateDeps,
	req MigrateSecretsRequest,
	disc discoveredMigration,
	fromStore, toStore string,
	pairs []migratePair,
	written []secret.Ref,
	spec *MigrateSecretsResultSpec,
) (MigrateSecretsResult, algebraic.Option[execution.ExecutionOutcome], error) {
	nextGraph, rewrittenCount, prepErr := buildMigratedGraph(disc, fromStore, pairs, auth.Baseline())
	if prepErr != nil {
		termOut, finalErr := compensateTargets(authCtx, auth, deps, spec, written, "", prepErr)
		res, buildErr := NewMigrateSecretsResult(*spec)
		return res, termOut, joinErrors(finalErr, buildErr)
	}
	status, newRev, out, reason, commitErr := credutil.CommitGraphCAS(authCtx, deps.Store, disc.snap.Revision(), nextGraph)
	if out.IsValid() {
		spec.Durability = algebraic.Some(out)
	}
	if newRev.IsValid() {
		spec.Revision = algebraic.Some(newRev)
	}
	switch status {
	case fsm.DurabilityCommitted:
		spec.Committed = true
		spec.Revision = algebraic.Some(newRev)
		spec.MigratedCount = len(pairs)
		spec.RewrittenRefCount = rewrittenCount
		for i, p := range pairs {
			spec.Items[i].TargetRef = algebraic.Some(p.dst)
			spec.Items[i].Copied = true
		}
		termOut, postErr := runPostCommitEffects(authCtx, auth, deps, req, toStore, disc.distinctSrc, spec)
		res, buildErr := NewMigrateSecretsResult(*spec)
		return res, termOut, joinErrors(postErr, buildErr)
	case fsm.DurabilityNotApplied:
		termOut, finalErr := compensateTargets(authCtx, auth, deps, spec, written, reason, commitErr)
		res, buildErr := NewMigrateSecretsResult(*spec)
		return res, termOut, joinErrors(finalErr, buildErr)
	case fsm.DurabilityAppliedNotDurable:
		spec.UncertainDurability = true
		spec.DoNotRetry = true
		detail := formatCommitDetail(commitErr, reason, "commit applied with uncertain durability")
		termOut := credutil.ReportOutcomeUnknown(auth, "uncertain_durability", detail)
		res, buildErr := NewMigrateSecretsResult(*spec)
		return res, termOut, joinErrors(credutil.WrapSagaTerminalError(deps.ErrUncertainDurability, reason, commitErr), buildErr)
	default:
		spec.DoNotRetry = true
		detail := formatCommitDetail(commitErr, reason, "commit outcome unknown")
		termOut := credutil.ReportOutcomeUnknown(auth, "saga_uncertain", detail)
		res, buildErr := NewMigrateSecretsResult(*spec)
		return res, termOut, joinErrors(credutil.WrapSagaTerminalError(deps.ErrSagaUncertain, reason, commitErr), buildErr)
	}
}

func formatCommitDetail(commitErr error, reason, fallback string) string {
	if commitErr != nil {
		return fmt.Sprint(commitErr)
	}
	if reason != "" {
		return reason
	}
	return fallback
}
