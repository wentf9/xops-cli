package credenrollbatch

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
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

type preflightState struct {
	payload       ports.PasswordEnrollmentPayload
	snap          ports.InventorySnapshot
	knownStores   []string
	authoritative bool
	enriched      inventory.Graph
	syncScope     algebraic.Option[inventory.SyncScope]
	planOpts      inventory.ImportPlanOptions
	previewPlan   inventory.ImportPlanResult
	activeSecrets []ports.PasswordEnrollSecret
	placeholders  map[secret.Ref]bool
}

func Execute(ctx context.Context, deps EnrollBatchDeps, hooks ImportHooks, req EnrollBatchRequest) (EnrollBatchResult, error) {
	if hooks.StrictAgentOrMCP {
		return EnrollBatchResult{}, domi18n.EF(gate.ErrAuthorizationDenied, domi18n.KeyUCCredEnrollBatchForbidden)
	}
	if deps.Gate.IsHalted() {
		return EnrollBatchResult{}, gate.ErrGateHalted
	}
	format, targetStore, tabOpts, err := validateRequest(deps, hooks, req)
	if err != nil {
		return EnrollBatchResult{}, err
	}
	summary := req.ScopeSummary
	if summary == "" {
		if req.PlanOnly || req.DryRun {
			summary = "plan import enroll passwords " + format + " -> " + targetStore
		} else {
			summary = "import enroll passwords " + format + " -> " + targetStore
		}
	}
	if req.PlanOnly || req.DryRun {
		params := buildGateParams(format, targetStore, req)
		return executePreview(ctx, deps, hooks, req, format, targetStore, tabOpts, params, summary)
	}
	return executeLive(ctx, deps, hooks, req, format, targetStore, tabOpts, summary)
}

func validateRequest(
	deps EnrollBatchDeps,
	hooks ImportHooks,
	req EnrollBatchRequest,
) (format, targetStore string, tabOpts ports.TabularImportOptions, err error) {
	if deps.Store == nil {
		return "", "", tabOpts, deps.ErrStoreUnavailable
	}
	format = strings.ToLower(strings.TrimSpace(req.Format))
	if format != "csv" && format != "xlsx" {
		return "", "", tabOpts, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyUCCredEnrollBatchFormat, domi18n.BoundStr("format", format))
	}
	if !req.SyncMode.IsValid() {
		return "", "", tabOpts, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SyncMode"))
	}
	if req.FilePath.IsNone() && req.Reader == nil {
		return "", "", tabOpts, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "FilePath/Reader"))
	}
	if req.FilePath.IsSome() && req.Reader != nil {
		return "", "", tabOpts, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive,
			domi18n.Str("first", "FilePath"), domi18n.Str("second", "Reader"))
	}
	if fp, ok := req.FilePath.Get(); ok && !fp.IsValid() {
		return "", "", tabOpts, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "FilePath"))
	}
	if !req.SymlinkPolicy.AllowsOperatorRead() {
		return "", "", tabOpts, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SymlinkPolicy"))
	}
	if rev, ok := req.ExpectedRevision.Get(); ok && !rev.IsValid() {
		return "", "", tabOpts, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExpectedRevision"))
	}
	targetStore = strings.TrimSpace(req.TargetStore)
	if targetStore == "" {
		targetStore = strings.TrimSpace(deps.DefaultVaultStore)
	}
	if targetStore == "" {
		return "", "", tabOpts, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "TargetStore"))
	}
	if strings.EqualFold(targetStore, "none") {
		return "", "", tabOpts, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyUCCredEnrollBatchTargetNone)
	}
	if _, err = secret.NewRef(targetStore, "item"); err != nil {
		return "", "", tabOpts, domi18n.WrapS(credutil.ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetStore"))
	}
	if _, ok := hooks.Importers[format]; !ok {
		return "", "", tabOpts, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyUCCredEnrollBatchImporterNA, domi18n.BoundStr("format", format))
	}
	tabOpts, err = ports.NewTabularImportOptions(ports.TabularImportOptionsSpec{
		IgnoreUnknownColumns: req.IgnoreUnknownColumns,
		ColumnMap:            req.ColumnMap,
		DefaultProfiles:      req.DefaultProfiles,
		DefaultIdentity:      req.DefaultIdentity,
		DefaultAuthKind:      req.DefaultAuthKind,
		DefaultUser:          req.DefaultUser,
		Sheet:                req.Sheet,
	})
	if err != nil {
		return "", "", tabOpts, domi18n.WrapSentinel(credutil.ErrInvalidRequest, err)
	}
	return format, targetStore, tabOpts, nil
}

func executePreview(
	ctx context.Context,
	deps EnrollBatchDeps,
	hooks ImportHooks,
	req EnrollBatchRequest,
	format, targetStore string,
	tabOpts ports.TabularImportOptions,
	params map[string]string,
	summary string,
) (EnrollBatchResult, error) {
	gateReq, err := credutil.BuildGateRequestWithTarget[security.CapInspect](
		security.CapabilityInspect, toolCredential, "import_enroll_passwords_plan", credutil.GlobalGateTarget(),
		params, req.Risk.OrElse(security.RiskSafe), summary, req.Approver, req.OperationStream,
	)
	if err != nil {
		return EnrollBatchResult{}, domi18n.WrapSentinel(credutil.ErrInvalidRequest, err)
	}
	var out EnrollBatchResult
	err = gate.WithAuthorized[security.CapInspect](ctx, deps.Gate, gateReq, func(authCtx context.Context, _ gate.Authorized[security.CapInspect]) error {
		payload, syncScope, lErr := loadEnrollmentPayload(authCtx, hooks.Importers[format], req, tabOpts)
		if lErr != nil {
			return lErr
		}
		defer payload.Clear()
		pf, pErr := runPreflightWithPayload(authCtx, deps, hooks, req, targetStore, payload, syncScope)
		if pErr != nil {
			return pErr
		}
		res, bErr := NewEnrollBatchResult(EnrollBatchResultSpec{
			TargetStore:       targetStore,
			PlanOnly:          req.PlanOnly,
			DryRun:            req.DryRun,
			BaseRevision:      optionalRevision(pf.snap.Revision()),
			Revision:          optionalRevision(pf.snap.Revision()),
			Report:            pf.previewPlan.Report,
			PasswordsToEnroll: len(pf.activeSecrets),
		})
		if bErr != nil {
			return bErr
		}
		out = res
		if req.DryRun && pf.previewPlan.Report.HasConflicts() {
			return domi18n.EF(hooks.ErrImportConflict, domi18n.KeyUCInvImportConflicts, domi18n.Int("count", pf.previewPlan.Report.ConflictCount))
		}
		return nil
	})
	return out, err
}

func executeLive(
	ctx context.Context,
	deps EnrollBatchDeps,
	hooks ImportHooks,
	req EnrollBatchRequest,
	format, targetStore string,
	tabOpts ports.TabularImportOptions,
	summary string,
) (result EnrollBatchResult, gateErr error) {
	payload, syncScope, loadErr := loadEnrollmentPayload(ctx, hooks.Importers[format], req, tabOpts)
	if loadErr != nil {
		return EnrollBatchResult{}, loadErr
	}
	defer payload.Clear()

	effRisk := credutil.EnforceMinRisk(security.RiskDangerous, req.Risk)
	params, target := buildEnrollGateParamsAndTarget(payload.Bundle, format, targetStore, req, deps.Gate.Policy(), effRisk)
	gateReq, err := credutil.BuildGateRequestWithTarget[security.CapMutate](
		security.CapabilityMutate, toolCredential, "import_enroll_passwords", target,
		params, effRisk, summary, req.Approver, req.OperationStream,
	)
	if err != nil {
		return EnrollBatchResult{}, domi18n.WrapSentinel(credutil.ErrInvalidRequest, err)
	}
	var (
		emitter          *credutil.OpEmitter
		startedAt        time.Time
		termOutcome      algebraic.Option[execution.ExecutionOutcome]
		returnedNormally bool
	)
	defer func() {
		emitter.EmitFinal(ctx, security.CapabilityMutate, startedAt, termOutcome, returnedNormally, "import enroll passwords panicked", gateErr)
	}()
	gateErr = gate.WithAuthorized[security.CapMutate](ctx, deps.Gate, gateReq, func(authCtx context.Context, auth gate.Authorized[security.CapMutate]) error {
		startedAt = deps.Clock.Now().UTC().Round(0)
		emitter = credutil.NewOpEmitter(req.OperationStream, deps.Clock, toolCredential, auth.TraceID(), auth.OperationID(), "", deps.ClassifyOpErrorCode)
		emitter.EmitStarted(authCtx, security.CapabilityMutate, "import_enroll_passwords", summary)
		var runErr error
		result, termOutcome, runErr = runLiveAuthorized(authCtx, auth, deps, hooks, req, targetStore, payload, syncScope)
		return runErr
	})
	returnedNormally = true
	return result, gateErr
}

func runPreflightWithPayload(
	authCtx context.Context,
	deps EnrollBatchDeps,
	hooks ImportHooks,
	req EnrollBatchRequest,
	targetStore string,
	payload ports.PasswordEnrollmentPayload,
	syncScope algebraic.Option[inventory.SyncScope],
) (pf preflightState, err error) {
	snap, err := deps.Store.Load(authCtx)
	if err != nil {
		return pf, err
	}
	if exp, ok := req.ExpectedRevision.Get(); ok && !snap.Revision().Equal(exp) {
		return pf, ports.ErrRevisionConflict
	}
	knownStores, authoritative, err := deps.ResolveKnownStores(authCtx, snap.Graph().KnownStores())
	if err != nil {
		return pf, err
	}
	if authoritative && !slices.Contains(knownStores, targetStore) {
		return pf, domi18n.EF(inventory.ErrUnknownSecretStore, domi18n.KeyUCCredStoreUnknown, domi18n.BoundStr("store", targetStore))
	}
	enriched, err := buildGraphWithStores(snap.Graph(), snap.Graph().Hosts(), snap.Graph().Identities(), snap.Graph().Nodes(), knownStores, hooks.MaxJumpDepth)
	if err != nil {
		return pf, err
	}
	placeholders := make(map[secret.Ref]bool, len(payload.Secrets))
	previewRefMap := make(map[secret.Ref]secret.Ref, len(payload.Secrets))
	for i, s := range payload.Secrets {
		placeholders[s.PlaceholderRef] = true
		pRef, pErr := secret.NewRef(targetStore, "xops-preview-"+strconv.Itoa(i+1))
		if pErr != nil {
			return pf, pErr
		}
		previewRefMap[s.PlaceholderRef] = pRef
	}
	previewBundle, err := rewriteBundlePasswordRefs(payload.Bundle, previewRefMap)
	if err != nil {
		return pf, err
	}
	var activeEnroll map[inventory.NodeID]bool
	if hooks.ActiveEnrollNodes != nil {
		activeEnroll = hooks.ActiveEnrollNodes()
	}
	var adHocOpt algebraic.Option[inventory.AdHocRuleSet]
	if hooks.AdHocRules.IsValid() {
		adHocOpt = algebraic.Some(hooks.AdHocRules)
	}
	planOpts := inventory.ImportPlanOptions{
		SyncMode:                 req.SyncMode,
		SyncScope:                syncScope,
		MaxJumpDepth:             hooks.MaxJumpDepth,
		GlobalProxy:              hooks.GlobalProxy,
		ActiveEnrollNodes:        activeEnroll,
		AdHocRules:               adHocOpt,
		MergePolicy:              req.MergePolicy,
		AllowPasswordRefRotation: true,
	}
	previewPlan, err := inventory.ComputeImportPlan(enriched, previewBundle, planOpts)
	if err != nil {
		return pf, err
	}
	activeSecrets := filterActiveSecrets(payload.Secrets, previewRefMap, previewPlan.Identities)
	return preflightState{
		payload:       payload,
		snap:          snap,
		knownStores:   knownStores,
		authoritative: authoritative,
		enriched:      enriched,
		syncScope:     syncScope,
		planOpts:      planOpts,
		previewPlan:   previewPlan,
		activeSecrets: activeSecrets,
		placeholders:  placeholders,
	}, nil
}

func runLiveAuthorized(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps EnrollBatchDeps,
	hooks ImportHooks,
	req EnrollBatchRequest,
	targetStore string,
	payload ports.PasswordEnrollmentPayload,
	syncScope algebraic.Option[inventory.SyncScope],
) (EnrollBatchResult, algebraic.Option[execution.ExecutionOutcome], error) {
	pf, err := runPreflightWithPayload(authCtx, deps, hooks, req, targetStore, payload, syncScope)
	if err != nil {
		return EnrollBatchResult{}, algebraic.None[execution.ExecutionOutcome](), err
	}

	spec := EnrollBatchResultSpec{
		TargetStore:       targetStore,
		BaseRevision:      optionalRevision(pf.snap.Revision()),
		Revision:          optionalRevision(pf.snap.Revision()),
		Report:            pf.previewPlan.Report,
		PasswordsToEnroll: len(pf.activeSecrets),
	}
	if pf.previewPlan.Report.HasConflicts() {
		res, bErr := NewEnrollBatchResult(spec)
		return res, algebraic.None[execution.ExecutionOutcome](),
			joinErrors(domi18n.EF(hooks.ErrImportConflict, domi18n.KeyUCInvImportConflicts, domi18n.Int("count", pf.previewPlan.Report.ConflictCount)), bErr)
	}
	if !pf.previewPlan.Report.HasChanges() && len(pf.activeSecrets) == 0 {
		res, bErr := NewEnrollBatchResult(spec)
		return res, algebraic.None[execution.ExecutionOutcome](), bErr
	}
	if pf.previewPlan.Report.HasChanges() {
		previewNext, pErr := buildGraphWithStores(pf.snap.Graph(), pf.previewPlan.Hosts, pf.previewPlan.Identities, pf.previewPlan.Nodes, pf.knownStores, pf.planOpts.MaxJumpDepth)
		if pErr != nil {
			res, bErr := NewEnrollBatchResult(spec)
			return res, algebraic.None[execution.ExecutionOutcome](), joinErrors(pErr, bErr)
		}
		if gErr := checkGraphMutationGuard(pf.snap.Graph(), previewNext, pf.previewPlan.AffectedNodeIDs, pf.planOpts.ActiveEnrollNodes, auth.Baseline()); gErr != nil {
			res, bErr := NewEnrollBatchResult(spec)
			return res, algebraic.None[execution.ExecutionOutcome](), joinErrors(gErr, bErr)
		}
	}
	st, termOut, writeErr := enrollAllSecrets(authCtx, auth, deps, req, targetStore, &pf, &spec)
	if writeErr != nil {
		res, bErr := NewEnrollBatchResult(spec)
		return res, termOut, joinErrors(writeErr, bErr)
	}
	return commitAndFinalize(authCtx, auth, deps, hooks, req, &pf, st, &spec)
}

func commitAndFinalize(
	authCtx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	deps EnrollBatchDeps,
	hooks ImportHooks,
	req EnrollBatchRequest,
	pf *preflightState,
	st enrollStageState,
	spec *EnrollBatchResultSpec,
) (EnrollBatchResult, algebraic.Option[execution.ExecutionOutcome], error) {
	finalBundle, err := rewriteBundlePasswordRefs(pf.payload.Bundle, st.refMap)
	if err != nil {
		termOut, finalErr := compensateRefs(authCtx, auth, deps, spec, st.written, "", err)
		res, bErr := NewEnrollBatchResult(*spec)
		return res, termOut, joinErrors(finalErr, bErr)
	}
	if hasUnresolvedPlaceholder(finalBundle, pf.placeholders) {
		leakErr := domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyUCCredEnrollBatchPlaceholder)
		termOut, finalErr := compensateRefs(authCtx, auth, deps, spec, st.written, "", leakErr)
		res, bErr := NewEnrollBatchResult(*spec)
		return res, termOut, joinErrors(finalErr, bErr)
	}
	finalPlan, err := inventory.ComputeImportPlan(pf.enriched, finalBundle, pf.planOpts)
	if err != nil {
		termOut, finalErr := compensateRefs(authCtx, auth, deps, spec, st.written, "", err)
		res, bErr := NewEnrollBatchResult(*spec)
		return res, termOut, joinErrors(finalErr, bErr)
	}
	spec.Report = finalPlan.Report
	if finalPlan.Report.HasConflicts() {
		confErr := domi18n.EF(hooks.ErrImportConflict, domi18n.KeyUCInvImportConflicts, domi18n.Int("count", finalPlan.Report.ConflictCount))
		termOut, finalErr := compensateRefs(authCtx, auth, deps, spec, st.written, "", confErr)
		res, bErr := NewEnrollBatchResult(*spec)
		return res, termOut, joinErrors(finalErr, bErr)
	}
	if !finalPlan.Report.HasChanges() {
		if len(st.written) > 0 {
			noopErr := domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonStateForbidden,
				domi18n.Str("action", "import_enroll_passwords"), domi18n.Str("state", "written_without_changes"))
			termOut, finalErr := compensateRefs(authCtx, auth, deps, spec, st.written, "", noopErr)
			res, bErr := NewEnrollBatchResult(*spec)
			return res, termOut, joinErrors(finalErr, bErr)
		}
		spec.ReusedPasswords = st.reused
		res, bErr := NewEnrollBatchResult(*spec)
		return res, algebraic.None[execution.ExecutionOutcome](), bErr
	}
	nextGraph, err := buildGraphWithStores(pf.snap.Graph(), finalPlan.Hosts, finalPlan.Identities, finalPlan.Nodes, pf.knownStores, hooks.MaxJumpDepth)
	if err != nil {
		termOut, finalErr := compensateRefs(authCtx, auth, deps, spec, st.written, "", err)
		res, bErr := NewEnrollBatchResult(*spec)
		return res, termOut, joinErrors(finalErr, bErr)
	}
	if err := checkGraphMutationGuard(pf.snap.Graph(), nextGraph, finalPlan.AffectedNodeIDs, pf.planOpts.ActiveEnrollNodes, auth.Baseline()); err != nil {
		termOut, finalErr := compensateRefs(authCtx, auth, deps, spec, st.written, "", err)
		res, bErr := NewEnrollBatchResult(*spec)
		return res, termOut, joinErrors(finalErr, bErr)
	}
	status, newRev, out, reason, commitErr := credutil.CommitGraphCAS(authCtx, deps.Store, pf.snap.Revision(), nextGraph)
	if out.IsValid() {
		spec.Durability = algebraic.Some(out)
	}
	if newRev.IsValid() {
		spec.Revision = algebraic.Some(newRev)
	}
	switch status {
	case fsm.DurabilityCommitted:
		spec.Applied = true
		spec.EnrolledPasswords = st.enrolled
		spec.ReusedPasswords = st.reused
		termOut, postErr := gcReplacedOldRefs(authCtx, auth, deps, req.ExtraPending, st.replacedOld, spec)
		res, bErr := NewEnrollBatchResult(*spec)
		return res, termOut, joinErrors(postErr, bErr)
	case fsm.DurabilityNotApplied:
		termOut, finalErr := compensateRefs(authCtx, auth, deps, spec, st.written, reason, commitErr)
		res, bErr := NewEnrollBatchResult(*spec)
		return res, termOut, joinErrors(finalErr, bErr)
	case fsm.DurabilityAppliedNotDurable:
		spec.UncertainDurability = true
		spec.DoNotRetry = true
		termOut := credutil.ReportOutcomeUnknown(auth, "uncertain_durability", formatCommitDetail(commitErr, reason, "commit applied with uncertain durability"))
		res, bErr := NewEnrollBatchResult(*spec)
		return res, termOut, joinErrors(credutil.WrapSagaTerminalError(deps.ErrUncertainDurability, reason, commitErr), bErr)
	default:
		spec.DoNotRetry = true
		termOut := credutil.ReportOutcomeUnknown(auth, "saga_uncertain", formatCommitDetail(commitErr, reason, "commit outcome unknown"))
		res, bErr := NewEnrollBatchResult(*spec)
		return res, termOut, joinErrors(credutil.WrapSagaTerminalError(deps.ErrSagaUncertain, reason, commitErr), bErr)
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
