package gate

import (
	"context"
	"errors"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/ports"
)

func (g *Gate) evaluateAndAudit(ctx context.Context, req rawGateRequest) (issuedPermit, error) {
	if g == nil || !g.initialized {
		return issuedPermit{}, ErrGateNotInitialized
	}
	if err := g.haltedErr(); err != nil {
		return issuedPermit{}, err
	}
	if err := ctx.Err(); err != nil {
		return issuedPermit{}, err
	}
	traceID, err := g.resolveTraceID(ctx, req.traceID)
	if err != nil {
		return issuedPermit{}, err
	}
	approved, rej := g.evaluatePolicyAndApproval(ctx, traceID, req)
	if err := g.haltedErr(); err != nil {
		return issuedPermit{}, err
	}
	if rej != nil {
		if errors.Is(rej.err, ErrGateHalted) {
			return issuedPermit{}, rej.err
		}
		return issuedPermit{}, g.recordDeniedAudit(ctx, traceID, req, rej)
	}
	if err := ctx.Err(); err != nil {
		return issuedPermit{}, err
	}
	return g.stageAndAuthorize(ctx, traceID, req, approved)
}

//xops:syncclosure
func (g *Gate) runSubAudit(
	ctx context.Context,
	traceID security.TraceID,
	risk security.RiskLevel,
	decision security.DecisionKind,
	binding security.OperationBinding,
	reason string,
	fn func(context.Context) error,
) error {
	if err := g.validateSubAuditInputs(ctx, traceID, risk, decision, binding, fn); err != nil {
		return err
	}
	subOpID, err := trace.NewOpIDFrom(g.entropy)
	if err != nil {
		return domi18n.WrapSentinel(ErrAuditPreWriteFailed, err)
	}
	approved := approvalOutcome{
		opID:           subOpID,
		binding:        binding,
		risk:           risk,
		reason:         sanitizeReason(reason, "sub_audit"),
		approvedViaChg: decision == security.DecisionKindNeedApproval,
	}
	permit, err := g.stageAndAuthorize(ctx, traceID, rawGateRequest{
		binding:      binding,
		scopeSummary: buildScopeSummary(reason, binding),
	}, approved)
	if err != nil {
		return err
	}
	subCtx, traceErr := trace.WithTrace(ctx, traceID, subOpID)
	if traceErr != nil {
		permit.revoke()
		return g.finalizeAudit(ctx, permit, traceErr)
	}
	return g.executeSubAuditScope(ctx, subCtx, permit, fn)
}

//xops:syncclosure
func (g *Gate) runBaselineSubAudit(
	ctx context.Context,
	baseline AuthorizedBaseline,
	spec SubAuditSpec,
	fn func(context.Context) error,
) error {
	if err := g.validateBaselineSubAudit(ctx, baseline, spec, fn); err != nil {
		return err
	}
	rawReq := rawGateRequest{
		binding:      spec.Binding,
		scopeSummary: buildScopeSummary(spec.Summary, spec.Binding),
		auditCommand: spec.AuditCommand,
		commandTexts: spec.CommandTexts,
	}
	if err := g.haltedErr(); err != nil {
		return err
	}
	if len(spec.CommandTexts) > 0 && g.policy.MatchesBlockedCommands(spec.CommandTexts) {
		return g.recordDeniedAudit(ctx, baseline.TraceID(), rawReq, &policyRejection{
			err: ErrAuthorizationDenied, decision: security.DecisionKindDeny, risk: baseline.Risk(),
			binding: spec.Binding, errorCode: blockedCommandDenyCode, reason: blockedCommandDenyReason,
		})
	}
	if err := g.haltedErr(); err != nil {
		return err
	}
	subOpID, err := trace.NewOpIDFrom(g.entropy)
	if err != nil {
		return domi18n.WrapSentinel(ErrAuditPreWriteFailed, err)
	}
	approved := approvalOutcome{
		opID: subOpID, binding: spec.Binding, risk: baseline.Risk(),
		reason: sanitizeReason(spec.Reason, "sub_audit"), approvedViaChg: baseline.Decision() == security.DecisionKindNeedApproval,
	}
	permit, err := g.stageAndAuthorize(ctx, baseline.TraceID(), rawReq, approved)
	if err != nil {
		return err
	}
	subCtx, traceErr := trace.WithTrace(ctx, baseline.TraceID(), subOpID)
	if traceErr != nil {
		permit.revoke()
		return g.finalizeAudit(ctx, permit, traceErr)
	}
	return g.executeSubAuditScope(ctx, subCtx, permit, fn)
}

func (g *Gate) validateBaselineSubAudit(ctx context.Context, baseline AuthorizedBaseline, spec SubAuditSpec, fn func(context.Context) error) error {
	if err := g.validateSubAuditInputs(ctx, baseline.TraceID(), baseline.Risk(), baseline.Decision(), spec.Binding, fn); err != nil {
		return err
	}
	if !baseline.IsValid() || !baseline.Policy().Digest().Equal(g.policy.Digest()) {
		return ErrInvalidRequest
	}
	if spec.Binding.Capability() != baseline.Binding().Capability() {
		return ErrCapabilityMismatch
	}
	if spec.Binding.NodeID() != baseline.Binding().NodeID() {
		return ErrAuthorizationDenied
	}
	return nil
}

func (g *Gate) validateSubAuditInputs(
	ctx context.Context,
	traceID security.TraceID,
	risk security.RiskLevel,
	decision security.DecisionKind,
	binding security.OperationBinding,
	fn func(context.Context) error,
) error {
	if g == nil || !g.initialized {
		return ErrGateNotInitialized
	}
	if ctx == nil {
		return ErrNilContext
	}
	if fn == nil {
		return ErrNilCallback
	}
	if err := g.haltedErr(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !traceID.IsValid() || !risk.IsValid() || !binding.IsValid() || !decision.IsValid() || decision == security.DecisionKindDeny {
		return ErrInvalidRequest
	}
	return nil
}

//xops:syncclosure
func (g *Gate) executeSubAuditScope(parentCtx, subCtx context.Context, permit issuedPermit, fn func(context.Context) error) error {
	completed := false
	defer func() {
		if completed {
			return
		}
		r := recover()
		permit.revoke()
		var abortErr error
		if r != nil {
			abortErr = newOperationPanicError(r, debug.Stack())
		} else {
			abortErr = ErrOperationAborted
		}
		_ = g.finalizeAudit(parentCtx, permit, abortErr)
		if r != nil {
			panic(r)
		}
	}()
	runErr := fn(subCtx)
	completed = true
	permit.revoke()
	return g.finalizeAudit(parentCtx, permit, runErr)
}

type operationRetainer interface {
	RetainOperation(opID security.OperationID)
}

func (g *Gate) stageAndAuthorize(
	ctx context.Context,
	traceID security.TraceID,
	req rawGateRequest,
	approved approvalOutcome,
) (issuedPermit, error) {
	startedMono := g.clock.Now()
	startedAt := startedMono.UTC().Round(0)
	if !isValidRFC3339Time(startedAt) {
		return issuedPermit{}, domi18n.EF(ErrInvalidConfig, domi18n.KeyGateInvalidClockTime)
	}
	if !approved.isApprovalActive(g.clock, startedAt) {
		return issuedPermit{}, g.recordExpiredApprovalDenied(ctx, traceID, req, approved)
	}
	if err := g.sink.StageOperation(ctx, approved.opID); err != nil {
		return issuedPermit{}, domi18n.WrapSentinel(ErrAuditStageFailed, err)
	}
	authMono := g.clock.Now()
	authAt := authMono.UTC().Round(0)
	if !isValidRFC3339Time(authAt) {
		_ = g.sink.UnstageOperation(context.WithoutCancel(ctx), approved.opID)
		return issuedPermit{}, domi18n.EF(ErrInvalidConfig, domi18n.KeyGateInvalidClockTime)
	}
	if !approved.isApprovalActive(g.clock, authAt) {
		unstageErr := g.sink.UnstageOperation(context.WithoutCancel(ctx), approved.opID)
		denErr := g.recordExpiredApprovalDenied(ctx, traceID, req, approved)
		if unstageErr != nil {
			return issuedPermit{}, errors.Join(denErr, domi18n.WrapSentinel(ErrAuditUnstageFailed, unstageErr))
		}
		return issuedPermit{}, denErr
	}
	decision := approvalDecisionKind(approved.approvedViaChg)
	auditSum, auditCmd := g.formatAuditTexts(approved.binding, req)
	authEntry, err := ports.NewAuditEntry(ports.AuditEntrySpec{
		ProcessID:   g.procID,
		TraceID:     traceID,
		OperationID: approved.opID,
		Phase:       ports.AuditPhaseAuthorized,
		Outcome:     ports.AuditOutcomePending,
		Risk:        approved.risk,
		Decision:    decision,
		Binding:     approved.binding,
		Timestamp:   authAt,
		Reason:      approved.reason,
		Summary:     auditSum,
		Command:     auditCmd,
	})
	if err != nil {
		_ = g.sink.UnstageOperation(context.WithoutCancel(ctx), approved.opID)
		return issuedPermit{}, domi18n.WrapSentinel(ErrAuditPreWriteFailed, err)
	}
	if err := g.sink.Record(ctx, authEntry); err != nil {
		unstageErr := g.sink.UnstageOperation(context.WithoutCancel(ctx), approved.opID)
		preErr := domi18n.WrapSentinel(ErrAuditPreWriteFailed, err)
		if unstageErr != nil {
			return issuedPermit{}, errors.Join(preErr, domi18n.WrapSentinel(ErrAuditUnstageFailed, unstageErr))
		}
		return issuedPermit{}, preErr
	}
	g.authorizedCount.Add(1)
	return g.registerIssuedPermit(ctx, traceID, req, approved, decision, authAt, authMono, auditSum, auditCmd)
}

func (g *Gate) recordExpiredApprovalDenied(
	ctx context.Context,
	traceID security.TraceID,
	req rawGateRequest,
	approved approvalOutcome,
) error {
	return g.recordDeniedAudit(ctx, traceID, req, needApprovalRejectionWithReason(
		ErrApprovalExpired, approved.opID, approved.binding, approved.risk,
		"approval_expired", "approval expired",
	))
}

func (g *Gate) formatAuditTexts(binding security.OperationBinding, req rawGateRequest) (string, string) {
	hasCmd := req.auditCommand != "" || len(req.commandTexts) > 0 || binding.CommandDigest().IsSome()
	return formatAuditTexts(g.policy.AuditCommandMode(), req.scopeSummary, req.auditCommand, hasCmd)
}

func (g *Gate) registerIssuedPermit(
	ctx context.Context,
	traceID security.TraceID,
	req rawGateRequest,
	approved approvalOutcome,
	decision security.DecisionKind,
	startedAt time.Time,
	startedMono time.Time,
	auditSum, auditCmd string,
) (issuedPermit, error) {
	revoked := &atomic.Bool{}
	permit := issuedPermit{
		traceID:     traceID,
		opID:        approved.opID,
		binding:     approved.binding,
		profile:     g.profile,
		risk:        approved.risk,
		decision:    decision,
		startedAt:   startedAt,
		startedMono: startedMono,
		summary:     auditSum,
		command:     auditCmd,
		revoked:     revoked,
		recorder:    &outcomeRecorder{},
		opStream:    req.opStream,
		valid:       true,
	}

	g.mu.Lock()
	if g.halted {
		haltErr := g.haltedErrLocked()
		g.mu.Unlock()
		revoked.Store(true)
		return issuedPermit{}, g.finalizeAudit(ctx, permit, haltErr)
	}
	g.nextHandleSeq++
	permit.handleSeq = g.nextHandleSeq
	g.activeHandles[permit.handleSeq] = revoked
	g.mu.Unlock()
	return permit, nil
}

func (g *Gate) finalizeAudit(ctx context.Context, permit issuedPermit, runErr error) error {
	if g == nil || !g.initialized {
		return ErrGateNotInitialized
	}
	permit.revoke()
	if permit.handleSeq != 0 {
		g.mu.Lock()
		delete(g.activeHandles, permit.handleSeq)
		g.mu.Unlock()
	}
	if !permit.valid {
		return ErrInvalidPermit
	}

	auditCtx := context.WithoutCancel(ctx)
	finalEntry, buildErr := g.buildFinalizedAuditEntry(permit, runErr)
	if buildErr != nil {
		if r, ok := g.sink.(operationRetainer); ok {
			r.RetainOperation(permit.opID)
		}
		return g.handlePostWriteFailure(permit.opID, runErr, buildErr)
	}
	if writeErr := g.sink.Record(auditCtx, finalEntry); writeErr != nil {
		return g.handlePostWriteFailure(permit.opID, runErr, writeErr)
	}
	g.finalizedCount.Add(1)

	if unstageErr := g.sink.UnstageOperation(auditCtx, permit.opID); unstageErr != nil {
		g.emitDiagnostic(algebraic.Some(permit.opID), events.SeverityWarn, "audit_unstage_failed", unstageErr.Error(), nil)
		if errors.Is(unstageErr, ports.ErrAuditPostWrite) && g.profile.HaltsOnAuditPostWriteError() {
			g.triggerHalt(algebraic.Some(permit.opID), "audit_unstage_post_write_failed", unstageErr)
		}
		return joinRunAndAuditErr(runErr, domi18n.WrapSentinel(ErrAuditUnstageFailed, unstageErr))
	}
	return runErr
}

func (g *Gate) buildFinalizedAuditEntry(permit issuedPermit, runErr error) (ports.AuditEntry, error) {
	now := g.clock.Now().UTC().Round(0)
	if !isValidRFC3339Time(now) {
		return algebraic.Zero[ports.AuditEntry](), domi18n.EF(ErrInvalidConfig, domi18n.KeyGateInvalidClockTime)
	}
	elapsedBase := permit.startedMono
	if elapsedBase.IsZero() {
		elapsedBase = permit.startedAt
	}
	elapsed := g.clock.Since(elapsedBase)
	if elapsed < 0 {
		elapsed = 0
	}
	effOutcome := selectEffectiveOutcome(permit.recorder.sealAndLoad(), extractErrorOutcome(runErr))
	auditOutcome, errCode, reason := classifyFinalAuditOutcome(effOutcome, runErr)
	return ports.NewAuditEntry(ports.AuditEntrySpec{
		ProcessID:   g.procID,
		TraceID:     permit.traceID,
		OperationID: permit.opID,
		Phase:       ports.AuditPhaseFinalized,
		Outcome:     auditOutcome,
		Risk:        permit.risk,
		Decision:    permit.decision,
		Binding:     permit.binding,
		Timestamp:   now,
		Duration:    algebraic.Some(algebraic.FromStdDuration(elapsed)),
		ErrorCode:   errCode,
		Reason:      reason,
		Summary:     permit.summary,
		Command:     permit.command,
	})
}

func (g *Gate) handlePostWriteFailure(opID security.OperationID, runErr, writeErr error) error {
	g.postWriteErrorCount.Add(1)
	postErr := ensureAuditPostWriteError(opID, writeErr)
	if g.profile.HaltsOnAuditPostWriteError() {
		g.triggerHalt(algebraic.Some(opID), "audit_post_write_failed", postErr)
	} else {
		g.emitDiagnostic(algebraic.Some(opID), events.SeverityError, "audit_post_write_failed", postErr.Error(), map[string]string{
			"profile": g.profile.String(),
			"halted":  "false",
		})
	}
	return joinRunAndAuditErr(runErr, postErr)
}

func (g *Gate) recordDeniedAudit(ctx context.Context, traceID security.TraceID, req rawGateRequest, rej *policyRejection) error {
	if err := g.haltedErr(); err != nil {
		return err
	}
	opID := rej.opID
	if !opID.IsValid() {
		genID, err := security.NewOperationIDFrom(g.entropy)
		if err != nil {
			return errors.Join(rej.err, domi18n.WrapSentinel(ErrAuditPreWriteFailed, err))
		}
		opID = genID
	}
	now := g.clock.Now().UTC().Round(0)
	if !isValidRFC3339Time(now) || !rej.binding.IsValid() || !rej.risk.IsValid() {
		return errors.Join(rej.err, domi18n.WrapSentinel(ErrAuditPreWriteFailed, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "audit_meta"))))
	}
	auditSum, auditCmd := g.formatAuditTexts(rej.binding, req)
	entry, err := ports.NewAuditEntry(ports.AuditEntrySpec{
		ProcessID:   g.procID,
		TraceID:     traceID,
		OperationID: opID,
		Phase:       ports.AuditPhaseDenied,
		Outcome:     ports.AuditOutcomeDenied,
		Risk:        rej.risk,
		Decision:    rej.decision,
		Binding:     rej.binding,
		Timestamp:   now,
		ErrorCode:   normalizeAuditErrorCode(rej.errorCode, "authorization_denied"),
		Reason:      sanitizeReason(rej.reason, "authorization denied"),
		Summary:     auditSum,
		Command:     auditCmd,
	})
	if err != nil {
		return errors.Join(rej.err, domi18n.WrapSentinel(ErrAuditPreWriteFailed, err))
	}
	g.deniedWriteMu.RLock()
	if err := g.haltedErr(); err != nil {
		g.deniedWriteMu.RUnlock()
		return err
	}
	writeErr := g.sink.Record(context.WithoutCancel(ctx), entry)
	if writeErr == nil {
		g.deniedCount.Add(1)
	}
	g.deniedWriteMu.RUnlock()
	if writeErr != nil {
		if errors.Is(writeErr, ports.ErrAuditPostWrite) && g.profile.HaltsOnAuditPostWriteError() {
			g.triggerHalt(algebraic.Some(opID), "audit_denied_post_write_failed", writeErr)
		}
		return errors.Join(rej.err, domi18n.WrapSentinel(ErrAuditPreWriteFailed, writeErr))
	}
	return rej.err
}

func (g *Gate) resolveTraceID(ctx context.Context, explicit algebraic.Option[security.TraceID]) (security.TraceID, error) {
	if tid, ok := explicit.Get(); ok {
		return tid, nil
	}
	if tid, ok := trace.TraceIDFromContext(ctx); ok {
		return tid, nil
	}
	return trace.NewTraceIDFrom(g.entropy)
}

func (g *Gate) resolveFreshOperationID(explicit algebraic.Option[security.OperationID]) (security.OperationID, error) {
	if opID, ok := explicit.Get(); ok {
		return opID, nil
	}
	return trace.NewOpIDFrom(g.entropy)
}

func extractErrorOutcome(err error) execution.ExecutionOutcome {
	if err == nil {
		return nil
	}
	if carrier, ok := errors.AsType[OutcomeCarrier](err); ok && carrier != nil {
		return carrier.ExecutionOutcome()
	}
	return nil
}

type outcomeRecorder struct {
	mu      sync.Mutex
	outcome execution.ExecutionOutcome
	sealed  bool
}

func (r *outcomeRecorder) record(out execution.ExecutionOutcome) error {
	if r == nil || out == nil || !out.IsValid() {
		return ErrInvalidOutcome
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sealed {
		return nil
	}
	if r.outcome != nil {
		if r.outcome.Kind() == execution.OutcomeKindUnknown {
			return nil
		}
		if outcomeSeverityRank(out) < outcomeSeverityRank(r.outcome) {
			return nil
		}
	}
	r.outcome = out
	return nil
}

func (r *outcomeRecorder) sealAndLoad() execution.ExecutionOutcome {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	r.sealed = true
	out := r.outcome
	r.mu.Unlock()
	return out
}
